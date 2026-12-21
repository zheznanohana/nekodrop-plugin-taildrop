package taildrop

import (
	"fmt"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/zheznanohana/nekodrop-plugin-taildrop/internal/npp"
)

type mockWatcher struct {
	ch     chan ipn.Notify
	closed chan struct{}
	once   sync.Once
}

func newMockWatcher() *mockWatcher {
	return &mockWatcher{
		ch:     make(chan ipn.Notify, 16),
		closed: make(chan struct{}),
	}
}

func (w *mockWatcher) Next() (ipn.Notify, error) {
	select {
	case n, ok := <-w.ch:
		if !ok {
			return ipn.Notify{}, io.EOF
		}
		return n, nil
	case <-w.closed:
		return ipn.Notify{}, context.Canceled
	}
}

func (w *mockWatcher) Close() error {
	w.once.Do(func() { close(w.closed) })
	return nil
}

type pushRecord struct {
	target tailcfg.StableNodeID
	name   string
	data   []byte
}

type mockClient struct {
	mu           sync.Mutex
	status       *ipnstate.Status
	targets      []apitype.FileTarget
	targetsErr   error
	waiting      []apitype.WaitingFile
	waitingData  map[string][]byte
	deleted      []string
	pushes       []pushRecord
	pushDelay    time.Duration
	pushErr      error
	watcher      *mockWatcher
	awaitCh      chan []apitype.WaitingFile
	loginCalls   int
}

func newMockClient() *mockClient {
	return &mockClient{
		status:      &ipnstate.Status{BackendState: "Running", Peer: map[key.NodePublic]*ipnstate.PeerStatus{}},
		waitingData: make(map[string][]byte),
		watcher:     newMockWatcher(),
		awaitCh:     make(chan []apitype.WaitingFile, 8),
	}
}

func (m *mockClient) Status(ctx context.Context) (*ipnstate.Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status, nil
}

func (m *mockClient) FileTargets(ctx context.Context) ([]apitype.FileTarget, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.targetsErr != nil {
		return nil, m.targetsErr
	}
	return append([]apitype.FileTarget(nil), m.targets...), nil
}

func (m *mockClient) PushFile(ctx context.Context, target tailcfg.StableNodeID, size int64, name string, r io.Reader) error {
	if m.pushDelay > 0 {
		select {
		case <-time.After(m.pushDelay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if m.pushErr != nil {
		return m.pushErr
	}
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 4)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n, err := r.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.pushes = append(m.pushes, pushRecord{target: target, name: name, data: buf})
	m.mu.Unlock()
	return nil
}

func (m *mockClient) AwaitWaitingFiles(ctx context.Context, d time.Duration) ([]apitype.WaitingFile, error) {
	m.mu.Lock()
	if len(m.waiting) > 0 {
		out := append([]apitype.WaitingFile(nil), m.waiting...)
		m.mu.Unlock()
		return out, nil
	}
	m.mu.Unlock()

	select {
	case files := <-m.awaitCh:
		m.mu.Lock()
		m.waiting = append([]apitype.WaitingFile(nil), files...)
		m.mu.Unlock()
		return files, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *mockClient) GetWaitingFile(ctx context.Context, baseName string) (io.ReadCloser, int64, error) {
	m.mu.Lock()
	data, ok := m.waitingData[baseName]
	m.mu.Unlock()
	if !ok {
		return nil, 0, errors.New("waiting file not found")
	}
	return io.NopCloser(bytes.NewReader(data)), int64(len(data)), nil
}

func (m *mockClient) DeleteWaitingFile(ctx context.Context, baseName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleted = append(m.deleted, baseName)
	delete(m.waitingData, baseName)
	var kept []apitype.WaitingFile
	for _, wf := range m.waiting {
		if wf.Name != baseName {
			kept = append(kept, wf)
		}
	}
	m.waiting = kept
	return nil
}

func (m *mockClient) StartLoginInteractive(ctx context.Context) error {
	m.mu.Lock()
	m.loginCalls++
	m.mu.Unlock()
	return nil
}

func (m *mockClient) WatchIPNBus(ctx context.Context, mask ipn.NotifyWatchOpt) (IPNWatcher, error) {
	return m.watcher, nil
}

type testHarness struct {
	svc      *Service
	inW      *io.PipeWriter
	events   chan map[string]any
	errLog   *bytes.Buffer
	saveDir  string
	dataDir  string
	done     chan error
}

func newHarness(t *testing.T, starter NodeStarter) *testHarness {
	t.Helper()
	saveDir := filepath.Join(t.TempDir(), "save")
	dataDir := filepath.Join(t.TempDir(), "data")
	_ = os.MkdirAll(saveDir, 0o755)
	_ = os.MkdirAll(dataDir, 0o755)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf syncBuffer

	redactor := npp.NewSecretRedactor()
	logger := npp.NewLogger(&errBuf, redactor)
	bridge := npp.NewBridge(inR, outW, logger)
	opts := Options{
		Address:    "192.168.1.50",
		DeviceName: "My Test PC!",
		SaveFolder: saveDir,
		Prefix:     24,
		DataFolder: dataDir,
	}
	svc := NewService(opts, bridge, logger, redactor, starter)

	events := make(chan map[string]any, 64)
	go func() {
		dec := json.NewDecoder(outR)
		for {
			var m map[string]any
			if err := dec.Decode(&m); err != nil {
				close(events)
				return
			}
			events <- m
		}
	}()

	done := make(chan error, 1)
	go func() {
		done <- svc.Run(context.Background())
		_ = outW.Close()
	}()

	t.Cleanup(func() {
		_ = inW.Close()
		svc.Shutdown()
	})

	return &testHarness{
		svc:     svc,
		inW:     inW,
		events:  events,
		saveDir: saveDir,
		dataDir: dataDir,
		done:    done,
		errLog:  &errBuf.buf,
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (h *testHarness) sendCmd(t *testing.T, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal cmd: %v", err)
	}
	b = append(b, '\n')
	if _, err := h.inW.Write(b); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
}

func (h *testHarness) nextEvent(t *testing.T, timeout time.Duration) map[string]any {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case ev, ok := <-h.events:
			if !ok {
				t.Fatal("stdout closed unexpectedly")
			}
			if call, _ := ev["call"].(string); call == "set_bar" || call == "set_menu" {
				if seq, ok := ev["seq"].(float64); ok {
					h.sendCmd(t, map[string]any{"do": "reply", "seq": int64(seq), "ok": true})
				}
				continue
			}
			return ev
		case <-deadline:
			t.Fatalf("timed out waiting for stdout event")
			return nil
		}
	}
}

func (h *testHarness) nextRawEvent(t *testing.T, timeout time.Duration) map[string]any {
	t.Helper()
	select {
	case ev, ok := <-h.events:
		if !ok {
			t.Fatal("stdout closed unexpectedly")
		}
		return ev
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for stdout event")
		return nil
	}
}

func TestConfigHelpersAndEnvHygiene(t *testing.T) {
	if got := SanitizeHostname("", "Zhe's Desktop PC"); got != "zhe-s-desktop-pc" {
		t.Fatalf("SanitizeHostname fallback = %q", got)
	}
	if got := SanitizeHostname("Custom-Node_01", "Ignored"); got != "custom-node-01" {
		t.Fatalf("SanitizeHostname override = %q", got)
	}
	if got := SanitizeHostname("!!!", "???"); got != "nekodrop-pc" {
		t.Fatalf("SanitizeHostname empty fallback = %q", got)
	}

	cfg := ParseConfig(map[string]any{
		"hostname":    "office-box",
		"authKey":     "tskey-auth-secret",
		"controlUrl":  "https://headscale.example.com",
		"ephemeral":   true,
		"showOffline": true,
		"pollSeconds": float64(1), // clamped to min 2
	})
	if cfg.PollSeconds != 2 || !cfg.Ephemeral || !cfg.ShowOffline || cfg.ControlURL != "https://headscale.example.com" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	t.Setenv("TS_AUTHKEY", "leaked-env-key")
	t.Setenv("TS_AUTH_KEY", "leaked-env-key-2")
	dataDir := filepath.Join(t.TempDir(), "appdata")
	if err := PrepareAppContainerEnv(dataDir); err != nil {
		t.Fatalf("PrepareAppContainerEnv: %v", err)
	}
	if v := os.Getenv("TS_AUTHKEY"); v != "" {
		t.Fatalf("expected TS_AUTHKEY unset, got %q", v)
	}
	if v := os.Getenv("TS_AUTH_KEY"); v != "" {
		t.Fatalf("expected TS_AUTH_KEY unset, got %q", v)
	}
	if !strings.HasPrefix(os.Getenv("LOCALAPPDATA"), dataDir) {
		t.Fatalf("LOCALAPPDATA not redirected inside dataDir: %q", os.Getenv("LOCALAPPDATA"))
	}
	if os.Getenv("TS_NO_LOGS_NO_SUPPORT") != "true" {
		t.Fatalf("expected TS_NO_LOGS_NO_SUPPORT=true")
	}
}

func TestAuthDialogDeduplicationAndOpenURL(t *testing.T) {
	mc := newMockClient()
	h := newHarness(t, func(ctx context.Context, cfg Config, opts Options, logf func(string, ...any)) (TailnetClient, io.Closer, error) {
		return mc, io.NopCloser(strings.NewReader("")), nil
	})

	h.sendCmd(t, map[string]any{
		"do": "config",
		"values": map[string]any{
			"authKey":     "",
			"pollSeconds": 60,
		},
	})

	needsLogin := ipn.NeedsLogin
	url1 := "https://login.tailscale.com/a/abc123"
	mc.watcher.ch <- ipn.Notify{State: &needsLogin, BrowseToURL: &url1}
	// Duplicate notifications with the same URL must NOT produce a second dialog.
	mc.watcher.ch <- ipn.Notify{State: &needsLogin, BrowseToURL: &url1}
	mc.watcher.ch <- ipn.Notify{BrowseToURL: &url1}

	ev := h.nextEvent(t, 5*time.Second)
	if ev["call"] != "show_dialog" {
		t.Fatalf("expected show_dialog, got %v", ev)
	}
	seq := int64(ev["seq"].(float64))

	// User dismisses with "closed" -> must NOT re-prompt in a loop.
	h.sendCmd(t, map[string]any{
		"do":     "reply",
		"seq":    seq,
		"ok":     false,
		"error":  "closed",
		"text":   nil,
		"button": nil,
	})

	// Wait briefly ensuring no second dialog fires (ignoring set_bar/set_menu UI updates).
	deadline := time.After(150 * time.Millisecond)
	for {
		select {
		case extra := <-h.events:
			if call, _ := extra["call"].(string); call == "set_bar" || call == "set_menu" {
				if s, ok := extra["seq"].(float64); ok {
					h.sendCmd(t, map[string]any{"do": "reply", "seq": int64(s), "ok": true})
				}
				continue
			}
			t.Fatalf("unexpected extra event after closed dialog: %v", extra)
		case <-deadline:
			goto afterClosedWait
		}
	}
afterClosedWait:

	// Running resets lastPromptedAuthURL, allowing a new auth prompt later.
	running := ipn.Running
	mc.watcher.ch <- ipn.Notify{State: &running}
	time.Sleep(50 * time.Millisecond)

	url2 := "https://login.tailscale.com/a/def456"
	mc.watcher.ch <- ipn.Notify{State: &needsLogin, BrowseToURL: &url2}

	ev2 := h.nextEvent(t, 5*time.Second)
	if ev2["call"] != "show_dialog" {
		t.Fatalf("expected second show_dialog after Running reset, got %v", ev2)
	}
	seq2 := int64(ev2["seq"].(float64))
	h.sendCmd(t, map[string]any{
		"do":     "reply",
		"seq":    seq2,
		"ok":     true,
		"error":  nil,
		"text":   nil,
		"button": 1,
	})

	openEv := h.nextEvent(t, 5*time.Second)
	if openEv["call"] != "open_url" || openEv["url"] != url2 {
		t.Fatalf("expected open_url for %q, got %v", url2, openEv)
	}
	h.sendCmd(t, map[string]any{
		"do":  "reply",
		"seq": int64(openEv["seq"].(float64)),
		"ok":  true,
	})
}

func TestPeerDiscoverySendAndCancel(t *testing.T) {
	mc := newMockClient()
	mc.status.Self = &ipnstate.PeerStatus{ID: "self-node"}
	k1 := key.NewNode().Public()
	k2 := key.NewNode().Public()
	mc.targets = []apitype.FileTarget{
		{Node: &tailcfg.Node{Key: k1, StableID: "node-mac-1", Name: "macbook.tailnet.ts.net."}},
		{Node: &tailcfg.Node{Key: k2, StableID: "node-win-offline", Name: "desktop.tailnet.ts.net."}},
	}
	mc.status.Peer[k1] = &ipnstate.PeerStatus{ID: "node-mac-1", PublicKey: k1, Online: true, OS: "darwin", DNSName: "macbook.tailnet.ts.net."}
	mc.status.Peer[k2] = &ipnstate.PeerStatus{ID: "node-win-offline", PublicKey: k2, Online: false, OS: "windows", DNSName: "desktop.tailnet.ts.net."}

	secret := "tskey-auth-supersecret-99999"
	h := newHarness(t, func(ctx context.Context, cfg Config, opts Options, logf func(string, ...any)) (TailnetClient, io.Closer, error) {
		logf("starting with %s", secret)
		return mc, io.NopCloser(strings.NewReader("")), nil
	})

	h.sendCmd(t, map[string]any{
		"do": "config",
		"values": map[string]any{
			"authKey":     secret,
			"showOffline": false,
			"pollSeconds": 60,
		},
	})

	ev := h.nextEvent(t, 5*time.Second)
	if ev["presence"] != "online" || len(fmt.Sprint(ev["stableScope"])) != 64 || ev["event"] != "peer" || ev["id"] != "node-mac-1" || ev["name"] != "macbook" || ev["model"] != "Taildrop · macOS" {
		t.Fatalf("unexpected peer event: %v", ev)
	}

	// Remove peer and trigger `look: true` for immediate refresh -> peer_gone.
	mc.mu.Lock()
	mc.targets = nil
	mc.mu.Unlock()
	h.sendCmd(t, map[string]any{"do": "look", "on": true})

	gone := h.nextEvent(t, 5*time.Second)
	if gone["event"] != "peer_gone" || gone["id"] != "node-mac-1" {
		t.Fatalf("expected peer_gone, got %v", gone)
	}

	// Outgoing send streaming.
	srcFile := filepath.Join(t.TempDir(), "notes.txt")
	payload := []byte("hello taildrop bridge payload!")
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	h.sendCmd(t, map[string]any{
		"do":    "send",
		"id":    "tx1",
		"peer":  "node-mac-1",
		"files": []string{srcFile},
	})

	var gotSent bool
	for !gotSent {
		sev := h.nextEvent(t, 5*time.Second)
		if sev["event"] == "send" && sev["id"] == "tx1" && sev["state"] == "sent" {
			gotSent = true
			if int64(sev["done"].(float64)) != int64(len(payload)) {
				t.Fatalf("sent done=%v, want %d", sev["done"], len(payload))
			}
		}
	}

	// Cancel in-flight send.
	mc.mu.Lock()
	mc.pushDelay = 2 * time.Second
	mc.mu.Unlock()
	h.sendCmd(t, map[string]any{
		"do":    "send",
		"id":    "tx2",
		"peer":  "node-mac-1",
		"files": []string{srcFile},
	})
	// Wait for initial sending event, then cancel.
	for {
		sev := h.nextEvent(t, 5*time.Second)
		if sev["event"] == "send" && sev["id"] == "tx2" && sev["state"] == "sending" {
			break
		}
	}
	h.sendCmd(t, map[string]any{"do": "cancel", "id": "tx2"})
	for {
		sev := h.nextEvent(t, 5*time.Second)
		if sev["event"] == "send" && sev["id"] == "tx2" {
			if sev["state"] == "cancelled" {
				break
			}
			if sev["state"] != "sending" {
				t.Fatalf("expected cancelled state, got %v", sev)
			}
		}
	}

	// Secret redaction check.
	if strings.Contains(h.errLog.String(), secret) {
		t.Fatalf("secret leaked to stderr log: %q", h.errLog.String())
	}

	h.sendCmd(t, map[string]any{"do": "network", "address": "10.1.2.3", "prefix": 16})
	h.sendCmd(t, map[string]any{"do": "quit"})
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatalf("Run after quit returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("plugin did not exit within 1s on quit")
	}
}

func TestIncomingReceiveDeclineAndTraversalRejection(t *testing.T) {
	mc := newMockClient()
	h := newHarness(t, func(ctx context.Context, cfg Config, opts Options, logf func(string, ...any)) (TailnetClient, io.Closer, error) {
		return mc, io.NopCloser(strings.NewReader("")), nil
	})
	h.sendCmd(t, map[string]any{"do": "config", "values": map[string]any{"pollSeconds": 60}})

	// Pre-create collision file in saveDir.
	if err := os.WriteFile(filepath.Join(h.saveDir, "photo.png"), []byte("existing"), 0o644); err != nil {
		t.Fatalf("seed collision file: %v", err)
	}

	// 1) Accept incoming file with traversal path -> sanitized & collision deduplicated.
	mc.mu.Lock()
	mc.waitingData["../../dir/photo.png"] = []byte("new-image-bytes")
	mc.mu.Unlock()
	mc.awaitCh <- []apitype.WaitingFile{{Name: "../../dir/photo.png", Size: 15}}

	asked := h.nextEvent(t, 5*time.Second)
	if asked["event"] != "asked" || asked["sender"] != "Taildrop" || asked["model"] != "Tailscale" || asked["peer"] != "" || asked["waits"] != true {
		t.Fatalf("unexpected asked event: %v", asked)
	}
	reqID := asked["id"].(string)

	h.sendCmd(t, map[string]any{"do": "answer", "id": reqID, "accept": true})
	var stored map[string]any
	for {
		ev := h.nextEvent(t, 5*time.Second)
		if ev["event"] == "stored" {
			stored = ev
			break
		}
	}
	names := stored["names"].([]any)
	if len(names) != 1 || names[0] != "photo (1).png" {
		t.Fatalf("expected [photo (1).png], got %v", names)
	}
	gotBytes, err := os.ReadFile(filepath.Join(h.saveDir, "photo (1).png"))
	if err != nil || string(gotBytes) != "new-image-bytes" {
		t.Fatalf("stored content mismatch: %q err=%v", string(gotBytes), err)
	}

	// 2) Decline incoming file -> DeleteWaitingFile + lost("declined").
	mc.mu.Lock()
	mc.waitingData["doc.pdf"] = []byte("pdf")
	mc.mu.Unlock()
	mc.awaitCh <- []apitype.WaitingFile{{Name: "doc.pdf", Size: 3}}

	asked2 := h.nextEvent(t, 5*time.Second)
	reqID2 := asked2["id"].(string)
	h.sendCmd(t, map[string]any{"do": "answer", "id": reqID2, "accept": false})
	lost := h.nextEvent(t, 5*time.Second)
	if lost["event"] != "lost" || lost["id"] != reqID2 || lost["reason"] != "declined" {
		t.Fatalf("expected lost(declined), got %v", lost)
	}

	// 3) Reserved Windows device name -> rejected cleanly with lost, no crash.
	mc.mu.Lock()
	mc.waitingData["CON.txt"] = []byte("bad")
	mc.mu.Unlock()
	mc.awaitCh <- []apitype.WaitingFile{{Name: "CON.txt", Size: 3}}

	asked3 := h.nextEvent(t, 5*time.Second)
	reqID3 := asked3["id"].(string)
	h.sendCmd(t, map[string]any{"do": "answer", "id": reqID3, "accept": true})
	var lost3 map[string]any
	for {
		ev := h.nextEvent(t, 5*time.Second)
		if ev["event"] == "lost" && ev["id"] == reqID3 {
			lost3 = ev
			break
		}
	}
	if !strings.Contains(lost3["reason"].(string), "reserved") {
		t.Fatalf("expected reserved filename error, got %v", lost3)
	}

	// 4) Cancel pending incoming batch -> lost("cancelled") & DeleteWaitingFile called.
	mc.mu.Lock()
	mc.waitingData["pending.bin"] = []byte("12345")
	mc.mu.Unlock()
	mc.awaitCh <- []apitype.WaitingFile{{Name: "pending.bin", Size: 5}}

	asked4 := h.nextEvent(t, 5*time.Second)
	reqID4 := asked4["id"].(string)
	h.sendCmd(t, map[string]any{"do": "cancel", "id": reqID4})
	lost4 := h.nextEvent(t, 5*time.Second)
	if lost4["event"] != "lost" || lost4["id"] != reqID4 || lost4["reason"] != "cancelled" {
		t.Fatalf("expected lost(cancelled), got %v", lost4)
	}
}

func TestRealTSNetInitAndShutdownSmoke(t *testing.T) {
	origLocalAppData := os.Getenv("LOCALAPPDATA")
	origAppData := os.Getenv("APPDATA")
	origUserProfile := os.Getenv("USERPROFILE")
	origHome := os.Getenv("HOME")
	origLogs := os.Getenv("TS_LOGS_DIR")
	t.Cleanup(func() {
		_ = os.Setenv("LOCALAPPDATA", origLocalAppData)
		_ = os.Setenv("APPDATA", origAppData)
		_ = os.Setenv("USERPROFILE", origUserProfile)
		_ = os.Setenv("HOME", origHome)
		_ = os.Setenv("TS_LOGS_DIR", origLogs)
	})

	dataDir := filepath.Join(t.TempDir(), "tsnet-data")
	var logBuf syncBuffer
	redactor := npp.NewSecretRedactor("tskey-auth-smoke-secret")
	logger := npp.NewLogger(&logBuf, redactor)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	client, closer, err := StartTSNetNode(ctx, Config{
		Hostname:    "nekodrop-smoke",
		PollSeconds: 5,
	}, Options{
		DeviceName: "SmokeTest",
		DataFolder: dataDir,
		SaveFolder: t.TempDir(),
	}, logger.Printf)
	if err != nil {
		t.Fatalf("StartTSNetNode: %v\nlogs:\n%s", err, logBuf.buf.String())
	}
	defer func() {
		if err := closer.Close(); err != nil {
			t.Errorf("closer.Close: %v", err)
		}
	}()

	st, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("LocalClient.Status: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil Status")
	}

	// Verify AwaitWaitingFiles returns cleanly when context cancels (proves taildrop feature is linked).
	awaitCtx, awaitCancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer awaitCancel()
	_, awaitErr := client.AwaitWaitingFiles(awaitCtx, 100*time.Millisecond)
	if awaitErr != nil && !errors.Is(awaitErr, context.DeadlineExceeded) && !errors.Is(awaitErr, context.Canceled) {
		// On NeedsLogin / unauthenticated node, localapi /files may return an error or empty; must NOT be "feature not compiled in" or 501.
		if strings.Contains(strings.ToLower(awaitErr.Error()), "not implemented") {
			t.Fatalf("taildrop feature appears unregistered: %v", awaitErr)
		}
	}

	logs := logBuf.buf.String()
	if strings.Contains(logs, "Access is denied") {
		t.Fatalf("unexpected Access is denied in tsnet logs: %s", logs)
	}
}

func TestAppContainerStateStoreRoundTripAndDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsnet", "tailscaled.state")
	st, err := newAppContainerStateStore(path)
	if err != nil {
		t.Fatalf("newAppContainerStateStore: %v", err)
	}
	if _, err := st.ReadState("missing"); !errors.Is(err, ipn.ErrStateNotExist) {
		t.Fatalf("expected ErrStateNotExist, got %v", err)
	}
	if err := st.WriteState("k1", []byte("val1")); err != nil {
		t.Fatalf("WriteState(k1): %v", err)
	}
	// Overwrite existing key (writes over existing tailscaled.state file).
	if err := st.WriteState("k1", []byte("val2")); err != nil {
		t.Fatalf("WriteState(k1 overwrite): %v", err)
	}

	// Reload from disk.
	st2, err := newAppContainerStateStore(path)
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	got, err := st2.ReadState("k1")
	if err != nil || string(got) != "val2" {
		t.Fatalf("ReadState(k1) = %q, err=%v", string(got), err)
	}

	// Delete key with nil slice.
	if err := st2.WriteState("k1", nil); err != nil {
		t.Fatalf("WriteState(k1 delete): %v", err)
	}
	if _, err := st2.ReadState("k1"); !errors.Is(err, ipn.ErrStateNotExist) {
		t.Fatalf("expected ErrStateNotExist after delete, got %v", err)
	}
}

func TestRapidConfigSerialization(t *testing.T) {
	var mu sync.Mutex
	var active int
	var maxActive int
	var starts int

	h := newHarness(t, func(ctx context.Context, cfg Config, opts Options, logf func(string, ...any)) (TailnetClient, io.Closer, error) {
		mu.Lock()
		active++
		starts++
		if active > maxActive {
			maxActive = active
		}
		mu.Unlock()

		mc := newMockClient()
		closer := &trackingCloser{
			onClose: func() {
				time.Sleep(30 * time.Millisecond)
				mu.Lock()
				active--
				mu.Unlock()
			},
		}
		return mc, closer, nil
	})

	for i := 0; i < 4; i++ {
		h.sendCmd(t, map[string]any{
			"do": "config",
			"values": map[string]any{
				"hostname":    "rapid",
				"pollSeconds": 60,
			},
		})
	}

	time.Sleep(250 * time.Millisecond)
	h.sendCmd(t, map[string]any{"do": "quit"})
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for quit")
	}

	mu.Lock()
	defer mu.Unlock()
	if maxActive > 1 {
		t.Fatalf("rapid config started %d concurrent nodes (want <= 1)", maxActive)
	}
	if starts == 0 {
		t.Fatal("expected at least 1 node start")
	}
}

type trackingCloser struct {
	once    sync.Once
	onClose func()
}

func (c *trackingCloser) Close() error {
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return nil
}
