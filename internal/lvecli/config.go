package lvecli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const DefaultContextName = "default"

// ContextConfig stores connection and auth defaults for one named controller.
type ContextConfig struct {
	Endpoint  string `json:"endpoint"`
	APIKey    string `json:"api_key"`
	ProjectID string `json:"project_id,omitempty"`
	CAFile    string `json:"ca_file,omitempty"`
	Insecure  bool   `json:"insecure,omitempty"`
	AllowHTTP bool   `json:"allow_http,omitempty"`
}

// Config holds named LatticeVE CLI contexts.
type Config struct {
	CurrentContext string                    `json:"current_context"`
	Contexts       map[string]*ContextConfig `json:"contexts"`
}

// GlobalFlags holds global flag overrides parsed from the command line.
type GlobalFlags struct {
	ConfigPath string
	Context    string
	Endpoint   string
	APIKey     string
	Project    string
	CAFile     string
	Insecure   bool
	HasInsec   bool
	AllowHTTP  bool
	JSON       bool
}

// EffectiveOptions holds resolved connection options after merging CLI flags,
// environment variables, and the active saved context.
type EffectiveOptions struct {
	ConfigPath  string
	ContextName string
	Endpoint    string
	APIKey      string
	Project     string
	CAFile      string
	Insecure    bool
	AllowHTTP   bool
	JSON        bool
}

// ConfigPath returns the path to the CLI config file.
func ConfigPath() string {
	if p := strings.TrimSpace(os.Getenv("LVE_CONFIG")); p != "" {
		return p
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "latticeve", "config.json")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", ".latticeve-config.json")
	}
	return filepath.Join(home, ".config", "latticeve", "config.json")
}

// LoadConfig loads the CLI configuration from path, returning an empty Config
// when the file does not exist.
func LoadConfig(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		path = ConfigPath()
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{Contexts: make(map[string]*ContextConfig)}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Contexts == nil {
		cfg.Contexts = make(map[string]*ContextConfig)
	}
	return &cfg, nil
}

// SaveConfig writes cfg atomically with 0600 permissions inside a 0700 parent dir.
func SaveConfig(path string, cfg *Config) error {
	if strings.TrimSpace(path) == "" {
		path = ConfigPath()
	}
	if cfg == nil {
		return errors.New("config is nil")
	}
	if cfg.Contexts == nil {
		cfg.Contexts = make(map[string]*ContextConfig)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

// ResolveOptions merges flags > environment variables > active saved context.
func ResolveOptions(cfg *Config, flags GlobalFlags) EffectiveOptions {
	cfgPath := strings.TrimSpace(flags.ConfigPath)
	if cfgPath == "" {
		cfgPath = ConfigPath()
	}
	opts := EffectiveOptions{
		ConfigPath: cfgPath,
		JSON:       flags.JSON,
	}
	ctxName := strings.TrimSpace(flags.Context)
	if ctxName == "" {
		ctxName = firstEnv("LVE_CONTEXT")
	}
	if ctxName == "" && cfg != nil {
		ctxName = cfg.CurrentContext
	}
	opts.ContextName = ctxName

	var saved *ContextConfig
	if cfg != nil && ctxName != "" {
		saved = cfg.Contexts[ctxName]
	}
	if saved != nil {
		opts.Endpoint = saved.Endpoint
		opts.APIKey = saved.APIKey
		opts.Project = saved.ProjectID
		opts.CAFile = saved.CAFile
		opts.Insecure = saved.Insecure
		opts.AllowHTTP = saved.AllowHTTP
	}

	if v := firstEnv("LVE_ENDPOINT", "LATTICEVE_ENDPOINT"); v != "" {
		opts.Endpoint = v
	}
	if v := firstEnv("LVE_API_KEY", "LATTICEVE_API_KEY"); v != "" {
		opts.APIKey = v
	}
	if v := firstEnv("LVE_PROJECT"); v != "" {
		opts.Project = v
	}
	if v := firstEnv("LVE_CA_FILE", "LATTICEVE_CA_FILE"); v != "" {
		opts.CAFile = v
	}
	if v := firstEnv("LVE_INSECURE", "LATTICEVE_INSECURE"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			opts.Insecure = b
		}
	}
	if v := firstEnv("LVE_ALLOW_HTTP", "LATTICEVE_ALLOW_HTTP"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			opts.AllowHTTP = b
		}
	}

	if v := strings.TrimSpace(flags.Endpoint); v != "" {
		opts.Endpoint = v
	}
	if v := strings.TrimSpace(flags.APIKey); v != "" {
		opts.APIKey = v
	}
	if v := strings.TrimSpace(flags.Project); v != "" {
		opts.Project = v
	}
	if v := strings.TrimSpace(flags.CAFile); v != "" {
		opts.CAFile = v
	}
	if flags.HasInsec {
		opts.Insecure = flags.Insecure
	}
	if flags.AllowHTTP {
		opts.AllowHTTP = true
	}
	opts.Endpoint = strings.TrimRight(strings.TrimSpace(opts.Endpoint), "/")
	return opts
}

func (c *Config) SortedContextNames() []string {
	if c == nil || len(c.Contexts) == 0 {
		return nil
	}
	names := make([]string, 0, len(c.Contexts))
	for name := range c.Contexts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
