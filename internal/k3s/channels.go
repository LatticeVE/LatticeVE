package k3s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const DefaultChannelsURL = "https://update.k3s.io/v1-release/channels"

type K3sSemver struct {
	Major  int
	Minor  int
	Patch  int
	K3sRev int
}

type VersionError struct {
	Message string
}

func (e *VersionError) Error() string {
	return e.Message
}

func parseK3sVersion(v string) (K3sSemver, error) {
	invalid := func() (K3sSemver, error) {
		return K3sSemver{}, &VersionError{Message: fmt.Sprintf("invalid k3s version %q", v)}
	}
	if len(v) < 8 || len(v) > 64 || v[0] != 'v' {
		return invalid()
	}
	base, revStr, ok := strings.Cut(v[1:], "+k3s")
	if !ok || revStr == "" || strings.ContainsAny(revStr, "+-") {
		return invalid()
	}
	parts := strings.Split(base, ".")
	if len(parts) != 3 {
		return invalid()
	}
	parsePart := func(s string) (int, bool) {
		if s == "" || len(s) > 9 {
			return 0, false
		}
		for _, r := range s {
			if r < '0' || r > '9' {
				return 0, false
			}
		}
		n, err := strconv.Atoi(s)
		return n, err == nil
	}
	major, ok1 := parsePart(parts[0])
	minor, ok2 := parsePart(parts[1])
	patch, ok3 := parsePart(parts[2])
	rev, ok4 := parsePart(revStr)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return invalid()
	}
	return K3sSemver{Major: major, Minor: minor, Patch: patch, K3sRev: rev}, nil
}

func ParseK3sVersion(v string) (K3sSemver, error) {
	v = strings.TrimSpace(v)
	parsed, err := parseK3sVersion(v)
	if err != nil {
		return K3sSemver{}, &VersionError{Message: fmt.Sprintf("invalid k3s version %q", v)}
	}
	return parsed, nil
}

// ValidateK3sUpgrade enforces Kubernetes version skew compatibility:
// no downgrades, no major jumps, and at most +1 minor version per upgrade.
func ValidateK3sUpgrade(current, target string) error {
	cur, err := ParseK3sVersion(current)
	if err != nil {
		return err
	}
	tgt, err := ParseK3sVersion(target)
	if err != nil {
		return err
	}
	if strings.TrimSpace(current) == strings.TrimSpace(target) {
		return nil
	}
	if tgt.Major != cur.Major {
		return &VersionError{Message: fmt.Sprintf("k3s upgrade cannot change major version (%s -> %s)", current, target)}
	}
	if tgt.Minor < cur.Minor ||
		(tgt.Minor == cur.Minor && tgt.Patch < cur.Patch) ||
		(tgt.Minor == cur.Minor && tgt.Patch == cur.Patch && tgt.K3sRev < cur.K3sRev) {
		return &VersionError{Message: fmt.Sprintf("k3s downgrade is not supported (%s -> %s)", current, target)}
	}
	if tgt.Minor-cur.Minor > 1 {
		return &VersionError{Message: fmt.Sprintf("k3s upgrade cannot skip minor versions (%s -> %s); upgrade at most one minor version at a time", current, target)}
	}
	return nil
}

func ValidUpgradeChannel(ch string) bool {
	switch ch {
	case "stable", "latest", "patch":
		return true
	default:
		return false
	}
}

type AutoUpgradeClusterState struct {
	ID                 string
	ProjectID          string
	Name               string
	State              string
	K3sVersion         string
	UpgradeChannel     string
	DesiredGeneration  int64
	ObservedGeneration int64
	AutoUpgradeEnabled bool
	AllNodesRunning    bool
}

type AutoUpgradeStore interface {
	ListK3sClustersForAutoUpgrade(ctx context.Context) ([]AutoUpgradeClusterState, error)
	ApplyK3sAutoUpgrade(ctx context.Context, clusterID, expectedVersion, targetVersion, reason string) error
}

type ChannelFeed struct {
	URL        string
	HTTPClient *http.Client
	TTL        time.Duration

	mu        sync.Mutex
	cached    map[string]string
	fetchedAt time.Time
}

func NewChannelFeed() *ChannelFeed {
	return &ChannelFeed{
		URL:        DefaultChannelsURL,
		HTTPClient: &http.Client{Timeout: 8 * time.Second},
		TTL:        time.Hour,
	}
}

func (f *ChannelFeed) FetchChannels(ctx context.Context) (map[string]string, error) {
	if f == nil {
		return nil, errors.New("channel feed is nil")
	}
	endpoint := strings.TrimSpace(os.Getenv("LATTICEVE_K3S_CHANNELS_URL"))
	if endpoint == "" {
		endpoint = strings.TrimSpace(f.URL)
	}
	if endpoint == "" || endpoint == "off" || endpoint == "disabled" {
		return nil, nil
	}

	ttl := f.TTL
	if ttl <= 0 {
		ttl = time.Hour
	}

	f.mu.Lock()
	if f.cached != nil && time.Since(f.fetchedAt) < ttl {
		out := make(map[string]string, len(f.cached))
		for k, v := range f.cached {
			out[k] = v
		}
		f.mu.Unlock()
		return out, nil
	}
	f.mu.Unlock()

	client := f.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("k3s channels endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var payload struct {
		Data []struct {
			ID     string `json:"id"`
			Latest string `json:"latest"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	channels := make(map[string]string, len(payload.Data))
	for _, ch := range payload.Data {
		id := strings.TrimSpace(ch.ID)
		latest := strings.TrimSpace(ch.Latest)
		if id != "" && ValidK3sVersion(latest) {
			channels[id] = latest
		}
	}

	f.mu.Lock()
	f.cached = channels
	f.fetchedAt = time.Now()
	out := make(map[string]string, len(channels))
	for k, v := range channels {
		out[k] = v
	}
	f.mu.Unlock()
	return out, nil
}

// EvaluateAutoUpgrade computes whether a ready cluster with auto-upgrade enabled
// should advance to a newer release in its configured channel.
func EvaluateAutoUpgrade(c AutoUpgradeClusterState, channels map[string]string) (string, string, bool) {
	if !c.AutoUpgradeEnabled || c.State != "ready" || c.ObservedGeneration < c.DesiredGeneration || !c.AllNodesRunning || len(channels) == 0 {
		return "", "", false
	}
	cur, err := ParseK3sVersion(c.K3sVersion)
	if err != nil {
		return "", "", false
	}
	chName := strings.TrimSpace(c.UpgradeChannel)
	if chName == "" {
		chName = "stable"
	}
	if !ValidUpgradeChannel(chName) {
		return "", "", false
	}

	var target string
	if chName == "patch" {
		target = channels[fmt.Sprintf("v%d.%d", cur.Major, cur.Minor)]
	} else {
		target = channels[chName]
		if parsed, parseErr := ParseK3sVersion(target); parseErr == nil && parsed.Major == cur.Major && parsed.Minor > cur.Minor+1 {
			// Step +1 minor at a time to preserve Kubernetes version skew safety.
			nextMinorKey := fmt.Sprintf("v%d.%d", cur.Major, cur.Minor+1)
			if nextVer := channels[nextMinorKey]; nextVer != "" {
				target = nextVer
			} else {
				return "", "", false
			}
		}
	}

	if target == "" || target == c.K3sVersion {
		return "", "", false
	}
	if err := ValidateK3sUpgrade(c.K3sVersion, target); err != nil {
		return "", "", false
	}
	reason := fmt.Sprintf("auto-upgrade channel %s: %s -> %s", chName, c.K3sVersion, target)
	return target, reason, true
}
