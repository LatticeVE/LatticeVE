package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	consoleTicketTTL              = 30 * time.Second
	consoleTicketLimit            = 4096
	consoleTicketPrincipalLimit   = 16
	consoleTicketProjectLimit     = 128
	consoleIdlePerHost            = 4
	consoleMaxMessageBytes        = 1 << 20
	consoleAgentWait              = 8 * time.Second
	consoleReadyTimeout           = 8 * time.Second
	consoleAssignTimeout          = 3 * time.Second
	consoleSessionLimit           = 512
	consoleSessionsPerPrincipal   = 4
	consoleSessionsPerProject     = 16
	consoleSessionsPerHostProject = 4
)

var (
	errConsoleNoAgent      = errors.New("no console agent is connected for the VM host")
	errConsoleHubClosed    = errors.New("console relay is shutting down")
	errConsoleTicketLimit  = errors.New("console ticket capacity is exhausted")
	errConsoleSessionLimit = errors.New("console session capacity is exhausted")
	errConsoleProtocol     = errors.New("console protocol violation")
)

func consolePrincipalKey(issuer, subject string) string {
	return strings.ToLower(issuer) + "\x00" + strings.ToLower(subject)
}

type consoleTicket struct {
	issuer       string
	subject      string
	principalKey string
	projectID    string
	vmID         string
	hostID       string
	expiresAt    time.Time
}

// ConsoleHub holds short-lived single-use console tickets and the outbound
// console channels opened by host agents. State is process-local: tickets are
// bound to this controller instance and are never persisted.
type idleAgentConn struct {
	conn        *websocket.Conn
	fingerprint [sha256.Size]byte
	hasFP       bool
}

type ConsoleHub struct {
	mu           sync.Mutex
	now          func() time.Time
	agentWait    time.Duration
	hostVerifier func(context.Context, string, []byte) error
	tickets      map[[sha256.Size]byte]consoleTicket
	idle         map[string][]idleAgentConn
	sessions     map[*consoleSession]struct{}
	notify       chan struct{}
	done         chan struct{}
	closed       bool
}

type consoleSession struct {
	browser          *websocket.Conn
	agent            *websocket.Conn
	agentFingerprint [sha256.Size]byte
	hasAgentFP       bool
	principalKey     string
	projectID        string
	hostID           string
}

func NewConsoleHub() *ConsoleHub {
	return &ConsoleHub{
		now:       time.Now,
		agentWait: consoleAgentWait,
		tickets:   make(map[[sha256.Size]byte]consoleTicket),
		idle:      make(map[string][]idleAgentConn),
		sessions:  make(map[*consoleSession]struct{}),
		notify:    make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
}

func (h *ConsoleHub) SetHostVerifier(verify func(context.Context, string, []byte) error) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.hostVerifier = verify
	h.mu.Unlock()
}

// Close stops accepting tickets and releases every idle agent channel and
// active browser relay with a going-away close frame.
func (h *ConsoleHub) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	close(h.done)
	var idle []*websocket.Conn
	for host, list := range h.idle {
		for _, entry := range list {
			idle = append(idle, entry.conn)
		}
		delete(h.idle, host)
	}
	type closingPair struct {
		browser *websocket.Conn
		agent   *websocket.Conn
	}
	pairs := make([]closingPair, 0, len(h.sessions))
	for s := range h.sessions {
		pairs = append(pairs, closingPair{browser: s.browser, agent: s.agent})
	}
	h.mu.Unlock()
	var closeWG sync.WaitGroup
	for _, conn := range idle {
		closeWG.Add(1)
		go func(c *websocket.Conn) {
			defer closeWG.Done()
			_ = c.Close(websocket.StatusGoingAway, "controller shutting down")
		}(conn)
	}
	for _, pair := range pairs {
		closeWG.Add(1)
		go func(p closingPair) {
			defer closeWG.Done()
			if p.agent != nil {
				_ = p.agent.Close(websocket.StatusGoingAway, "controller shutting down")
			}
			if p.browser != nil {
				_ = p.browser.Close(websocket.StatusGoingAway, "controller shutting down")
			}
		}(pair)
	}
	done := make(chan struct{})
	go func() {
		closeWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func (h *ConsoleHub) IssueTicket(principal authn.Principal, projectID, vmID, hostID string) (string, time.Time, error) {
	if h == nil {
		return "", time.Time{}, errConsoleHubClosed
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", time.Time{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	hash := sha256.Sum256([]byte(token))
	now := h.now()
	expiresAt := now.Add(consoleTicketTTL)
	principalKey := consolePrincipalKey(principal.Issuer, principal.Subject)
	projectKey := strings.ToLower(projectID)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return "", time.Time{}, errConsoleHubClosed
	}
	for key, ticket := range h.tickets {
		if !now.Before(ticket.expiresAt) {
			delete(h.tickets, key)
		}
	}
	if len(h.tickets) >= consoleTicketLimit {
		return "", time.Time{}, errConsoleTicketLimit
	}
	var principalCount, projectCount int
	for _, ticket := range h.tickets {
		if ticket.principalKey == principalKey {
			principalCount++
		}
		if ticket.projectID == projectKey {
			projectCount++
		}
	}
	if principalCount >= consoleTicketPrincipalLimit || projectCount >= consoleTicketProjectLimit {
		return "", time.Time{}, errConsoleTicketLimit
	}
	h.tickets[hash] = consoleTicket{
		issuer:       principal.Issuer,
		subject:      principal.Subject,
		principalKey: principalKey,
		projectID:    projectKey,
		vmID:         vmID,
		hostID:       strings.ToLower(hostID),
		expiresAt:    expiresAt,
	}
	return token, expiresAt, nil
}

// RedeemTicket consumes a ticket. A ticket is deleted on first presentation,
// even when it is expired or presented for a different project or VM.
func (h *ConsoleHub) RedeemTicket(token, projectID, vmID string) (consoleTicket, bool) {
	if h == nil || token == "" || len(token) > 256 {
		return consoleTicket{}, false
	}
	hash := sha256.Sum256([]byte(token))
	h.mu.Lock()
	ticket, ok := h.tickets[hash]
	if ok {
		delete(h.tickets, hash)
	}
	now := h.now()
	h.mu.Unlock()
	if !ok || !now.Before(ticket.expiresAt) {
		return consoleTicket{}, false
	}
	if !strings.EqualFold(ticket.projectID, projectID) || !strings.EqualFold(ticket.vmID, vmID) {
		return consoleTicket{}, false
	}
	return ticket, true
}

// RegisterAgent stores an idle outbound console channel for a host.
func (h *ConsoleHub) RegisterAgent(hostID string, conn *websocket.Conn, fingerprint ...[]byte) {
	if h == nil || conn == nil {
		return
	}
	hostID = strings.ToLower(hostID)
	entry := idleAgentConn{conn: conn}
	if len(fingerprint) > 0 && len(fingerprint[0]) == sha256.Size {
		copy(entry.fingerprint[:], fingerprint[0])
		entry.hasFP = true
	}
	var overflow []*websocket.Conn
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = conn.Close(websocket.StatusGoingAway, "controller shutting down")
		return
	}
	list := append(h.idle[hostID], entry)
	for len(list) > consoleIdlePerHost {
		overflow = append(overflow, list[0].conn)
		list = list[1:]
	}
	h.idle[hostID] = list
	h.mu.Unlock()
	for _, old := range overflow {
		_ = old.Close(websocket.StatusGoingAway, "idle console channel replaced")
	}
	select {
	case h.notify <- struct{}{}:
	default:
	}
}

// EvictInvalidAgents disconnects any idle agent channels and active console
// sessions whose host certificate fails verification (for example after CA retirement).
func (h *ConsoleHub) EvictInvalidAgents(ctx context.Context, verify func(context.Context, string, []byte) error) {
	if h == nil || verify == nil {
		return
	}
	type idleCandidate struct {
		hostID string
		entry  idleAgentConn
	}
	type sessionCandidate struct {
		session *consoleSession
		hostID  string
		fp      [sha256.Size]byte
		agent   *websocket.Conn
		browser *websocket.Conn
	}
	h.mu.Lock()
	var idles []idleCandidate
	for hostID, list := range h.idle {
		for _, entry := range list {
			if entry.hasFP {
				idles = append(idles, idleCandidate{hostID: hostID, entry: entry})
			}
		}
	}
	var sessions []sessionCandidate
	for s := range h.sessions {
		if s.hasAgentFP && s.agent != nil {
			sessions = append(sessions, sessionCandidate{
				session: s,
				hostID:  s.hostID,
				fp:      s.agentFingerprint,
				agent:   s.agent,
				browser: s.browser,
			})
		}
	}
	h.mu.Unlock()

	var toCloseIdle []*websocket.Conn
	for _, cand := range idles {
		checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := verify(checkCtx, cand.hostID, cand.entry.fingerprint[:])
		cancel()
		if err == nil {
			continue
		}
		h.mu.Lock()
		list := h.idle[cand.hostID]
		filtered := list[:0]
		for _, entry := range list {
			if entry.conn == cand.entry.conn {
				toCloseIdle = append(toCloseIdle, entry.conn)
				continue
			}
			filtered = append(filtered, entry)
		}
		if len(filtered) == 0 {
			delete(h.idle, cand.hostID)
		} else {
			h.idle[cand.hostID] = filtered
		}
		h.mu.Unlock()
	}
	for _, conn := range toCloseIdle {
		_ = conn.Close(websocket.StatusPolicyViolation, "host certificate revoked")
	}
	for _, cand := range sessions {
		checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := verify(checkCtx, cand.hostID, cand.fp[:])
		cancel()
		if err == nil {
			continue
		}
		_ = cand.agent.Close(websocket.StatusPolicyViolation, "host certificate revoked")
		if cand.browser != nil {
			_ = cand.browser.Close(websocket.StatusGoingAway, "host certificate revoked")
		}
	}
}

func (h *ConsoleHub) popIdle(hostID string) (idleAgentConn, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := h.idle[hostID]
	if len(list) == 0 {
		return idleAgentConn{}, false
	}
	entry := list[0]
	list = list[1:]
	if len(list) == 0 {
		delete(h.idle, hostID)
	} else {
		h.idle[hostID] = list
	}
	return entry, true
}

func (h *ConsoleHub) reserveSession(projectID, principalKey, hostID string) (*consoleSession, error) {
	projectKey := strings.ToLower(projectID)
	hostKey := strings.ToLower(hostID)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errConsoleHubClosed
	}
	if len(h.sessions) >= consoleSessionLimit {
		return nil, errConsoleSessionLimit
	}
	var principalCount, projectCount, hostProjectCount int
	for session := range h.sessions {
		if session.principalKey == principalKey {
			principalCount++
		}
		if session.projectID == projectKey {
			projectCount++
		}
		if session.projectID == projectKey && session.hostID == hostKey {
			hostProjectCount++
		}
	}
	if principalCount >= consoleSessionsPerPrincipal ||
		projectCount >= consoleSessionsPerProject ||
		hostProjectCount >= consoleSessionsPerHostProject {
		return nil, errConsoleSessionLimit
	}
	session := &consoleSession{principalKey: principalKey, projectID: projectKey, hostID: hostKey}
	h.sessions[session] = struct{}{}
	return session, nil
}

func (h *ConsoleHub) setSessionBrowser(session *consoleSession, conn *websocket.Conn) {
	h.mu.Lock()
	session.browser = conn
	h.mu.Unlock()
}

func (h *ConsoleHub) setSessionAgent(session *consoleSession, entry idleAgentConn) {
	h.mu.Lock()
	session.agent = entry.conn
	session.agentFingerprint = entry.fingerprint
	session.hasAgentFP = entry.hasFP
	h.mu.Unlock()
}

func (h *ConsoleHub) removeSession(session *consoleSession) {
	h.mu.Lock()
	delete(h.sessions, session)
	h.mu.Unlock()
}

// openAgentSession assigns vmID to an idle agent channel and waits for its
// ready acknowledgement, waiting up to consoleAgentWait for a channel to
// become available.
func (h *ConsoleHub) openAgentSession(hostID, vmID string) (idleAgentConn, websocket.StatusCode, error) {
	hostID = strings.ToLower(hostID)
	wait := h.agentWait
	if wait <= 0 {
		wait = consoleAgentWait
	}
	deadline := time.Now().Add(wait)
	waitTimer := time.NewTimer(wait)
	defer waitTimer.Stop()
	for {
		select {
		case <-h.done:
			return idleAgentConn{}, websocket.StatusGoingAway, errConsoleHubClosed
		default:
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return idleAgentConn{}, websocket.StatusInternalError, errConsoleNoAgent
		}
		if entry, ok := h.popIdle(hostID); ok {
			conn := entry.conn
			h.mu.Lock()
			verifier := h.hostVerifier
			h.mu.Unlock()
			if verifier != nil && entry.hasFP {
				checkCtx, cancel := context.WithTimeout(context.Background(), min(consoleAssignTimeout, remaining))
				err := verifier(checkCtx, hostID, entry.fingerprint[:])
				cancel()
				if err != nil {
					_ = conn.Close(websocket.StatusPolicyViolation, "host certificate revoked")
					continue
				}
			}
			assignTimeout := min(consoleAssignTimeout, remaining)
			if err := consoleWriteMessage(conn, websocket.MessageText, []byte(vmID), assignTimeout); err != nil {
				_ = conn.CloseNow()
				continue
			}
			stopWatch := make(chan struct{})
			go func() {
				select {
				case <-h.done:
					_ = conn.CloseNow()
				case <-stopWatch:
				}
			}()
			remaining = time.Until(deadline)
			if remaining <= 0 {
				close(stopWatch)
				_ = conn.CloseNow()
				return idleAgentConn{}, websocket.StatusInternalError, errConsoleNoAgent
			}
			typ, data, err := consoleReadMessage(conn, min(consoleReadyTimeout, remaining))
			close(stopWatch)
			if err == nil && typ == websocket.MessageText && string(data) == "ready" {
				return entry, 0, nil
			}
			_ = conn.CloseNow()
			if err != nil {
				status := websocket.CloseStatus(err)
				if status == websocket.StatusInternalError || status == websocket.StatusPolicyViolation {
					return idleAgentConn{}, status, errConsoleNoAgent
				}
			}
			continue
		}
		select {
		case <-h.notify:
		case <-h.done:
			return idleAgentConn{}, websocket.StatusGoingAway, errConsoleHubClosed
		case <-waitTimer.C:
			return idleAgentConn{}, websocket.StatusInternalError, errConsoleNoAgent
		}
	}
}

// consoleRunIO bounds a single handshake operation without cancelling a
// context passed to the connection (cancelling a WebSocket operation context
// closes the whole connection). A completion flag ensures a timer that fires
// just as the operation succeeds cannot close an otherwise healthy channel.
func consoleRunIO(conn *websocket.Conn, timeout time.Duration, fn func() error) error {
	if timeout <= 0 {
		return context.DeadlineExceeded
	}
	var (
		mu            sync.Mutex
		done          bool
		closedByTimer bool
		timerDone     = make(chan struct{})
	)
	timer := time.AfterFunc(timeout, func() {
		defer close(timerDone)
		mu.Lock()
		if !done {
			closedByTimer = true
			_ = conn.CloseNow()
		}
		mu.Unlock()
	})
	err := fn()
	mu.Lock()
	done = true
	mu.Unlock()
	if !timer.Stop() {
		<-timerDone
		mu.Lock()
		closed := closedByTimer
		mu.Unlock()
		if closed {
			return context.DeadlineExceeded
		}
	}
	return err
}

func consoleWriteMessage(conn *websocket.Conn, typ websocket.MessageType, data []byte, timeout time.Duration) error {
	return consoleRunIO(conn, timeout, func() error {
		return conn.Write(context.Background(), typ, data)
	})
}

func consoleReadMessage(conn *websocket.Conn, timeout time.Duration) (websocket.MessageType, []byte, error) {
	var (
		typ  websocket.MessageType
		data []byte
	)
	err := consoleRunIO(conn, timeout, func() error {
		var readErr error
		typ, data, readErr = conn.Read(context.Background())
		return readErr
	})
	if err != nil {
		return 0, nil, err
	}
	return typ, data, nil
}

func findVM(ctx context.Context, projects catalog.Projects, projectID, vmID string) (catalog.VM, error) {
	vms, err := projects.ListVMs(ctx, projectID)
	if err != nil {
		return catalog.VM{}, err
	}
	for _, vm := range vms {
		if strings.EqualFold(vm.ID, vmID) {
			return vm, nil
		}
	}
	return catalog.VM{}, catalog.ErrNotFound
}

func issueConsoleTicket(projects catalog.Projects, hub *ConsoleHub) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, principal authn.Principal) {
		w.Header().Set("Cache-Control", "no-store")
		if projects == nil || hub == nil {
			writeProblem(w, "VM console is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		vmID := r.PathValue("vmID")
		if !catalog.ValidUUID(vmID) {
			writeProblem(w, "vmID must be a UUID", http.StatusBadRequest)
			return
		}
		vm, err := findVM(r.Context(), projects, projectID, vmID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VM not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "VM catalog unavailable", http.StatusInternalServerError)
			return
		}
		if vm.Runtime != "libvirt" && vm.Runtime != "firecracker" {
			writeProblem(w, "VM runtime does not support a console", http.StatusUnprocessableEntity)
			return
		}
		if vm.State != "running" {
			writeProblem(w, "VM must be running to open a console", http.StatusConflict)
			return
		}
		if vm.HostID == "" {
			writeProblem(w, "VM has no host placement", http.StatusConflict)
			return
		}
		token, expiresAt, err := hub.IssueTicket(principal, projectID, vm.ID, vm.HostID)
		if errors.Is(err, errConsoleTicketLimit) || errors.Is(err, errConsoleHubClosed) {
			writeProblem(w, "VM console is temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "console ticket could not be issued", http.StatusInternalServerError)
			return
		}
		protocol := "vnc"
		if vm.Runtime == "firecracker" {
			protocol = "serial"
		}
		writeJSON(w, http.StatusOK, struct {
			WSURL     string `json:"wsUrl"`
			Token     string `json:"token"`
			ExpiresAt string `json:"expiresAt"`
			Protocol  string `json:"protocol"`
		}{
			WSURL:     "/api/v1/projects/" + projectID + "/vms/" + vm.ID + "/console/ws",
			Token:     token,
			ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
			Protocol:  protocol,
		})
	}
}

func consoleWebSocket(projects catalog.Projects, authorizer AccountAuthorizer, hub *ConsoleHub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if projects == nil || hub == nil || authorizer == nil {
			writeProblem(w, "VM console is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		vmID := r.PathValue("vmID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) {
			writeProblem(w, "projectID and vmID must be UUIDs", http.StatusBadRequest)
			return
		}
		token := r.URL.Query().Get("token")
		if token == "" || len(token) > 256 {
			writeProblem(w, "console ticket is required", http.StatusUnauthorized)
			return
		}
		ticket, ok := hub.RedeemTicket(token, projectID, vmID)
		if !ok {
			writeProblem(w, "console ticket is invalid or expired", http.StatusUnauthorized)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		vm, err := findVM(ctx, projects, projectID, vmID)
		if err == nil {
			var allowed bool
			allowed, err = authorizer.ProjectAccess(ctx, ticket.issuer, ticket.subject, projectID, authz.Operate)
			if err == nil && !allowed {
				err = errConsoleAccessDenied
			}
		}
		cancel()
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VM not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, errConsoleAccessDenied) {
			writeProblem(w, "project access is no longer allowed", http.StatusForbidden)
			return
		}
		if err != nil {
			writeProblem(w, "VM catalog unavailable", http.StatusInternalServerError)
			return
		}
		if vm.Runtime != "libvirt" && vm.Runtime != "firecracker" {
			writeProblem(w, "VM runtime does not support a console", http.StatusUnprocessableEntity)
			return
		}
		if vm.State != "running" {
			writeProblem(w, "VM must be running to open a console", http.StatusConflict)
			return
		}
		if vm.HostID == "" || !strings.EqualFold(vm.HostID, ticket.hostID) {
			writeProblem(w, "VM placement changed; request a new console ticket", http.StatusConflict)
			return
		}
		session, err := hub.reserveSession(projectID, ticket.principalKey, vm.HostID)
		if errors.Is(err, errConsoleSessionLimit) {
			writeProblem(w, "VM console capacity is exhausted", http.StatusServiceUnavailable)
			return
		}
		if errors.Is(err, errConsoleHubClosed) {
			writeProblem(w, "VM console is temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "VM console session could not be reserved", http.StatusInternalServerError)
			return
		}
		defer hub.removeSession(session)
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			Subprotocols:    []string{"binary"},
			CompressionMode: websocket.CompressionDisabled,
		})
		if err != nil {
			return
		}
		if conn.Subprotocol() != "binary" {
			_ = conn.Close(websocket.StatusPolicyViolation, "binary subprotocol required")
			return
		}
		conn.SetReadLimit(consoleMaxMessageBytes)
		hub.setSessionBrowser(session, conn)
		agentEntry, code, err := hub.openAgentSession(vm.HostID, vm.ID)
		if err != nil {
			if code == 0 {
				code = websocket.StatusInternalError
			}
			_ = conn.Close(code, "display unavailable")
			return
		}
		hub.setSessionAgent(session, agentEntry)
		proxyConsole(conn, agentEntry.conn)
	}
}

var errConsoleAccessDenied = errors.New("console access denied")

func proxyConsole(browser, agent *websocket.Conn) {
	type pumpResult struct {
		fromBrowser bool
		err         error
	}
	results := make(chan pumpResult, 2)
	pump := func(src, dst *websocket.Conn, fromBrowser bool) {
		for {
			typ, data, err := src.Read(context.Background())
			if err != nil {
				results <- pumpResult{fromBrowser, err}
				return
			}
			if typ != websocket.MessageBinary {
				results <- pumpResult{fromBrowser, errConsoleProtocol}
				return
			}
			if err := dst.Write(context.Background(), websocket.MessageBinary, data); err != nil {
				results <- pumpResult{fromBrowser, err}
				return
			}
		}
	}
	go pump(browser, agent, true)
	go pump(agent, browser, false)
	first := <-results
	code := consoleCloseCode(first.err, first.fromBrowser)
	if first.fromBrowser {
		_ = agent.Close(code, "")
		_ = browser.CloseNow()
	} else {
		_ = browser.Close(code, "")
		_ = agent.CloseNow()
	}
	select {
	case <-results:
	case <-time.After(2 * time.Second):
	}
	_ = browser.CloseNow()
	_ = agent.CloseNow()
}

func consoleCloseCode(err error, fromBrowser bool) websocket.StatusCode {
	if errors.Is(err, errConsoleProtocol) {
		return websocket.StatusPolicyViolation
	}
	switch status := websocket.CloseStatus(err); status {
	case websocket.StatusNormalClosure, websocket.StatusGoingAway, websocket.StatusPolicyViolation, websocket.StatusInternalError:
		return status
	}
	if fromBrowser {
		// Abnormal browser loss releases the display channel without blaming
		// the host agent.
		return websocket.StatusGoingAway
	}
	return websocket.StatusInternalError
}

func consoleAgentWebSocket(tasks catalog.HostTasks, hub *ConsoleHub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if tasks == nil || hub == nil {
			writeProblem(w, "host console relay is not configured", http.StatusServiceUnavailable)
			return
		}
		hostID, fingerprint, ok := requireHostCertificate(w, r)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		err := tasks.VerifyHostCertificate(ctx, hostID, fingerprint)
		cancel()
		if mapHostTaskError(w, err) {
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			Subprotocols:    []string{"binary"},
			CompressionMode: websocket.CompressionDisabled,
		})
		if err != nil {
			return
		}
		if conn.Subprotocol() != "binary" {
			_ = conn.Close(websocket.StatusPolicyViolation, "binary subprotocol required")
			return
		}
		conn.SetReadLimit(consoleMaxMessageBytes)
		hub.RegisterAgent(hostID, conn, fingerprint)
	}
}
