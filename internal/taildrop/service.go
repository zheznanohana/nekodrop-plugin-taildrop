package taildrop

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"

	"github.com/zheznanohana/nekodrop-plugin-taildrop/internal/npp"
)

type peerSnapshot struct {
	Name, Model, Presence, Scope string
}

type incomingState int

const (
	incomingPending incomingState = iota
	incomingReceiving
	incomingDone
)

type incomingBatch struct {
	id     string
	files  []apitype.WaitingFile
	total  int64
	state  incomingState
	cancel context.CancelFunc
}

// Service implements the NPP-User v3 Taildrop bridge lifecycle.
type Service struct {
	opts     Options
	bridge   *npp.Bridge
	logger   *npp.Logger
	redactor *npp.SecretRedactor
	storage  *npp.SafeStorage
	starter  NodeStarter

	rootCtx    context.Context
	rootCancel context.CancelFunc

	mu          sync.Mutex
	cfg         Config
	nodeGen     uint64
	nodeCancel  context.CancelFunc
	readyCh     chan struct{}
	client      TailnetClient
	closer      io.Closer
	startErr    error
	nodeDoneCh  chan struct{}
	activeSends map[string]context.CancelFunc

	authMu              sync.Mutex
	lastPromptedAuthURL string
	currentAuthURL      string
	backendState        string

	peersMu      sync.Mutex
	emittedPeers map[string]peerSnapshot

	incomingMu   sync.Mutex
	incoming     map[string]*incomingBatch
	trackedFiles map[string]bool
	reqSeq       atomic.Int64

	refreshCh chan struct{}
	quitOnce  sync.Once
	wg        sync.WaitGroup
}

// NewService constructs a Service. If starter is nil, StartTSNetNode is used.
func NewService(opts Options, bridge *npp.Bridge, logger *npp.Logger, redactor *npp.SecretRedactor, starter NodeStarter) *Service {
	if starter == nil {
		starter = StartTSNetNode
	}
	return &Service{
		opts:         opts,
		bridge:       bridge,
		logger:       logger,
		redactor:     redactor,
		storage:      npp.NewSafeStorage(opts.SaveFolder),
		starter:      starter,
		activeSends:  make(map[string]context.CancelFunc),
		emittedPeers: make(map[string]peerSnapshot),
		incoming:     make(map[string]*incomingBatch),
		trackedFiles: make(map[string]bool),
		refreshCh:    make(chan struct{}, 1),
	}
}

// Run reads commands from the bridge until quit, EOF, or context cancellation.
func (s *Service) Run(ctx context.Context) error {
	s.rootCtx, s.rootCancel = context.WithCancel(ctx)
	defer s.Shutdown()

	err := s.bridge.ReadCommands(s.rootCtx, func(cmd npp.HostCommand) {
		s.HandleCommand(cmd)
	})
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// HandleCommand processes one NPP-User v3 host command.
func (s *Service) HandleCommand(cmd npp.HostCommand) {
	switch cmd.Do {
	case "config":
		cfg := ParseConfig(cmd.Values)
		s.redactor.SetSecrets(cfg.AuthKey)
		ClearAuthKeyEnv()
		s.resetAuthPrompt()
		s.startNode(cfg)

	case "look":
		if cmd.On {
			s.triggerPeerRefresh()
		}

	case "network":
		s.mu.Lock()
		s.opts.Address = cmd.Address
		s.opts.Prefix = cmd.Prefix
		s.mu.Unlock()
		s.logger.Printf("network updated: address=%q prefix=%d", cmd.Address, cmd.Prefix)
		s.triggerPeerRefresh()

	case "send":
		s.startSend(cmd.ID, cmd.Peer, cmd.Files)

	case "answer":
		s.handleAnswer(cmd.ID, cmd.Accept)

	case "cancel":
		s.handleCancel(cmd.ID)

	case "ui_action":
		go s.handleUIAction(cmd.Source, cmd.ID, cmd.Peer)

	case "quit":
		s.Shutdown()

	default:
		// Ignore unknown future NPP-User commands safely.
	}
}

// Shutdown cancels all active operations and closes the embedded node cleanly.
func (s *Service) Shutdown() {
	s.quitOnce.Do(func() {
		if s.rootCancel != nil {
			s.rootCancel()
		}

		s.mu.Lock()
		if s.nodeCancel != nil {
			s.nodeCancel()
		}
		closer := s.closer
		doneCh := s.nodeDoneCh
		s.closer = nil
		s.client = nil
		s.mu.Unlock()

		if closer != nil {
			closeDone := make(chan struct{})
			go func() {
				_ = closer.Close()
				close(closeDone)
			}()
			select {
			case <-closeDone:
			case <-time.After(750 * time.Millisecond):
			}
		}

		if doneCh != nil {
			select {
			case <-doneCh:
			case <-time.After(200 * time.Millisecond):
			}
		}
	})
}

func (s *Service) startNode(cfg Config) {
	s.mu.Lock()
	prevCancel := s.nodeCancel
	prevCloser := s.closer
	prevDone := s.nodeDoneCh

	s.nodeGen++
	gen := s.nodeGen
	nodeCtx, nodeCancel := context.WithCancel(s.rootCtx)
	readyCh := make(chan struct{})
	doneCh := make(chan struct{})

	s.cfg = cfg
	s.nodeCancel = nodeCancel
	s.readyCh = readyCh
	s.client = nil
	s.closer = nil
	s.startErr = nil
	s.nodeDoneCh = doneCh
	optsCopy := s.opts
	s.mu.Unlock()

	if prevCancel != nil {
		prevCancel()
	}
	if prevCloser != nil {
		_ = prevCloser.Close()
	}

	s.clearEmittedPeers()
	s.setUIState("Starting", "")
	go s.publishUI()

	go s.runNodeGeneration(gen, nodeCtx, cfg, optsCopy, prevDone, readyCh, doneCh)
}

func (s *Service) runNodeGeneration(gen uint64, nodeCtx context.Context, cfg Config, opts Options, prevDone, readyCh, doneCh chan struct{}) {
	defer close(doneCh)

	if prevDone != nil {
		<-prevDone
	}
	if nodeCtx.Err() != nil {
		close(readyCh)
		return
	}

	logf := func(format string, args ...any) {
		s.logger.Printf(format, args...)
	}

	client, closer, err := s.starter(nodeCtx, cfg, opts, logf)

	s.mu.Lock()
	isCurrent := s.nodeGen == gen && nodeCtx.Err() == nil
	if isCurrent {
		s.client = client
		s.closer = closer
		s.startErr = err
	}
	s.mu.Unlock()
	close(readyCh)

	if !isCurrent {
		if closer != nil {
			_ = closer.Close()
		}
		return
	}
	if err != nil {
		s.logger.Printf("taildrop node failed to start: %v", err)
		s.setUIState("Error", "")
		go s.publishUI()
		return
	}

	var loops sync.WaitGroup
	loops.Add(3)
	go func() {
		defer loops.Done()
		s.watchIPNLoop(nodeCtx, client, cfg)
	}()
	go func() {
		defer loops.Done()
		s.pollPeersLoop(nodeCtx, client, cfg)
	}()
	go func() {
		defer loops.Done()
		s.awaitIncomingLoop(nodeCtx, client)
	}()

	<-nodeCtx.Done()

	s.mu.Lock()
	if s.nodeGen == gen && s.closer != nil {
		c := s.closer
		s.closer = nil
		s.client = nil
		s.mu.Unlock()
		_ = c.Close()
	} else {
		s.mu.Unlock()
	}

	loops.Wait()
}

func (s *Service) awaitClient(ctx context.Context) (TailnetClient, Config, error) {
	s.mu.Lock()
	readyCh := s.readyCh
	cfg := s.cfg
	s.mu.Unlock()

	if readyCh == nil {
		return nil, cfg, errors.New("taildrop node is not configured")
	}

	select {
	case <-readyCh:
	case <-ctx.Done():
		return nil, cfg, ctx.Err()
	}

	s.mu.Lock()
	client := s.client
	startErr := s.startErr
	cfg = s.cfg
	s.mu.Unlock()

	if startErr != nil {
		return nil, cfg, startErr
	}
	if client == nil {
		return nil, cfg, errors.New("taildrop client is unavailable")
	}
	return client, cfg, nil
}

func (s *Service) resetAuthPrompt() {
	s.authMu.Lock()
	s.lastPromptedAuthURL = ""
	s.currentAuthURL = ""
	s.authMu.Unlock()
}

func (s *Service) setUIState(backendState, authURL string) {
	s.authMu.Lock()
	if backendState != "" {
		s.backendState = backendState
	}
	if authURL != "" {
		s.currentAuthURL = authURL
	} else if backendState == "Running" {
		s.currentAuthURL = ""
	}
	s.authMu.Unlock()
}

func (s *Service) publishUI() {
	ctx := s.rootCtx
	if ctx == nil || ctx.Err() != nil {
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	s.authMu.Lock()
	state := s.backendState
	authURL := s.currentAuthURL
	s.authMu.Unlock()

	s.peersMu.Lock()
	peerCount := len(s.emittedPeers)
	s.peersMu.Unlock()

	var bar npp.BarRequest
	var menu npp.MenuRequest
	menu.Peer = []npp.MenuItem{
		{ID: "peer_info", Label: "Tailnet node details"},
	}

	switch {
	case state == "Running":
		text := fmt.Sprintf("Connected (%d peer(s))", peerCount)
		if peerCount == 0 {
			text = "Connected (no online peers)"
		}
		bar = npp.BarRequest{
			Visible: true,
			Text:    text,
			Tone:    "ok",
			Actions: []npp.BarAction{
				{ID: "refresh", Label: "Refresh"},
				{ID: "status", Label: "Status"},
			},
		}
		menu.Tray = []npp.MenuItem{
			{ID: "refresh", Label: "Refresh Tailnet peers"},
			{ID: "status", Label: "Tailnet status", Checked: true},
		}
	case state == "NeedsLogin" || authURL != "":
		bar = npp.BarRequest{
			Visible: true,
			Text:    "Sign in to join Tailnet",
			Tone:    "warn",
			Actions: []npp.BarAction{
				{ID: "login", Label: "Sign in", Primary: true},
				{ID: "status", Label: "Status"},
			},
		}
		menu.Tray = []npp.MenuItem{
			{ID: "login", Label: "Sign in to Tailscale…"},
			{ID: "status", Label: "Tailnet status"},
		}
	case state == "Error":
		bar = npp.BarRequest{
			Visible: true,
			Text:    "Tailnet connection error",
			Tone:    "error",
			Actions: []npp.BarAction{
				{ID: "status", Label: "Details"},
				{ID: "refresh", Label: "Retry"},
			},
		}
		menu.Tray = []npp.MenuItem{
			{ID: "status", Label: "Tailnet status"},
			{ID: "refresh", Label: "Retry connection"},
		}
	default:
		bar = npp.BarRequest{
			Visible: true,
			Text:    "Connecting to Tailnet…",
			Tone:    "neutral",
			Actions: []npp.BarAction{
				{ID: "status", Label: "Status"},
			},
		}
		menu.Tray = []npp.MenuItem{
			{ID: "status", Label: "Tailnet status"},
		}
	}

	_ = s.bridge.SetBar(callCtx, bar)
	_ = s.bridge.SetMenu(callCtx, menu)
}

func (s *Service) handleUIAction(source, id, peer string) {
	ctx := s.rootCtx
	if ctx == nil || ctx.Err() != nil {
		return
	}
	switch id {
	case "login":
		s.authMu.Lock()
		authURL := s.currentAuthURL
		s.authMu.Unlock()
		if authURL != "" {
			s.promptInteractiveLogin(ctx, authURL)
			return
		}
		_, _ = s.bridge.ShowDialog(ctx, npp.DialogRequest{
			Title:   "Tailscale Sign-in",
			Text:    "Waiting for Tailscale login URL, or enter a tskey-auth-... key in Settings -> Plugins -> Tailscale Taildrop.",
			Buttons: []string{"OK"},
		})
	case "refresh":
		s.triggerPeerRefresh()
		s.publishUI()
	case "status":
		s.authMu.Lock()
		state := s.backendState
		hasAuthURL := s.currentAuthURL != ""
		s.authMu.Unlock()
		s.mu.Lock()
		cfg := s.cfg
		startErr := s.startErr
		s.mu.Unlock()
		s.peersMu.Lock()
		peerCount := len(s.emittedPeers)
		s.peersMu.Unlock()
		if state == "" {
			state = "Starting"
		}
		lines := []string{
			fmt.Sprintf("State: %s", state),
			fmt.Sprintf("Visible Taildrop peers: %d", peerCount),
		}
		if cfg.ControlURL != "" {
			lines = append(lines, fmt.Sprintf("Control URL: %s", cfg.ControlURL))
		}
		if startErr != nil {
			lines = append(lines, fmt.Sprintf("Error: %s", s.logger.Redact(startErr.Error())))
		} else if hasAuthURL {
			lines = append(lines, "Browser authorization is pending. Click Sign in to open the login link.")
		}
		_, _ = s.bridge.ShowDialog(ctx, npp.DialogRequest{
			Title:   "Tailscale Taildrop Status",
			Text:    strings.Join(lines, "\n"),
			Buttons: []string{"OK"},
		})
	case "peer_info":
		s.peersMu.Lock()
		snap, ok := s.emittedPeers[peer]
		s.peersMu.Unlock()
		if !ok {
			return
		}
		_, _ = s.bridge.ShowDialog(ctx, npp.DialogRequest{
			Title:   snap.Name,
			Text:    fmt.Sprintf("Model: %s\nNode ID: %s\nSource: %s", snap.Model, peer, source),
			Buttons: []string{"OK"},
		})
	}
}

func (s *Service) claimAuthPrompt(url string) bool {
	if url == "" {
		return false
	}
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.lastPromptedAuthURL == url {
		return false
	}
	s.lastPromptedAuthURL = url
	return true
}

func (s *Service) watchIPNLoop(ctx context.Context, client TailnetClient, cfg Config) {
	for {
		if ctx.Err() != nil {
			return
		}
		watcher, err := client.WatchIPNBus(ctx, ipn.NotifyInitialState)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.logger.Printf("watch ipn bus error: %v", err)
			if !sleepCtx(ctx, 2*time.Second) {
				return
			}
			continue
		}

		for {
			n, err := watcher.Next()
			if err != nil {
				_ = watcher.Close()
				if ctx.Err() != nil {
					return
				}
				s.logger.Printf("ipn bus next error: %v", err)
				if !sleepCtx(ctx, time.Second) {
					return
				}
				break
			}

			if n.State != nil {
				s.setUIState(n.State.String(), "")
				if *n.State == ipn.Running {
					s.resetAuthPrompt()
					s.triggerPeerRefresh()
				}
				go s.publishUI()
			}

			if n.BrowseToURL != nil && cfg.AuthKey == "" {
				authURL := strings.TrimSpace(*n.BrowseToURL)
				if authURL != "" {
					s.setUIState("NeedsLogin", authURL)
					go s.publishUI()
					if s.claimAuthPrompt(authURL) {
						go s.promptInteractiveLogin(ctx, authURL)
					}
				}
			}
		}
	}
}

func (s *Service) promptInteractiveLogin(ctx context.Context, authURL string) {
	rep, err := s.bridge.ShowDialog(ctx, npp.DialogRequest{
		Title:   "Sign in to Tailscale",
		Text:    "Authorize this device in your browser to join your Tailnet and enable Taildrop.\n\n" + authURL,
		Buttons: []string{"Later", "Sign in via Browser"},
	})
	if err != nil {
		if ctx.Err() == nil {
			s.logger.Printf("login dialog cancelled/failed: %v", err)
		}
		return
	}
	if !rep.Ok {
		s.logger.Printf("login dialog dismissed: %s", rep.Error)
		return
	}
	if rep.Button == 1 {
		if err := s.bridge.OpenURL(ctx, authURL); err != nil {
			s.logger.Printf("open_url failed: %v", err)
		}
	}
}

func (s *Service) triggerPeerRefresh() {
	select {
	case s.refreshCh <- struct{}{}:
	default:
	}
}

func (s *Service) pollPeersLoop(ctx context.Context, client TailnetClient, cfg Config) {
	s.refreshPeers(ctx, client, cfg)

	ticker := time.NewTicker(cfg.PollInterval())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.refreshPeers(ctx, client, cfg)
		case <-s.refreshCh:
			s.refreshPeers(ctx, client, cfg)
		}
	}
}

func (s *Service) refreshPeers(ctx context.Context, client TailnetClient, cfg Config) {
	targets, err := client.FileTargets(ctx)
	if err != nil {
		st, stErr := client.Status(ctx)
		if stErr == nil && st != nil && st.BackendState != "Running" {
			s.clearEmittedPeers()
		}
		return
	}

	status, _ := client.Status(ctx)
	scope := ""
	if status != nil && status.Self != nil && status.Self.ID != "" {
		scope = fmt.Sprintf("%x", sha256.Sum256([]byte(status.Self.ID)))
	}
	next := make(map[string]peerSnapshot, len(targets))

	for _, t := range targets {
		if t.Node == nil || t.Node.StableID == "" {
			continue
		}

		var dnsName, hostName, osName string
		online := true
		hasOnline := false

		if status != nil && status.Peer != nil {
			if ps, ok := status.Peer[t.Node.Key]; ok && ps != nil {
				online = ps.Online
				hasOnline = true
				dnsName = ps.DNSName
				hostName = ps.HostName
				osName = ps.OS
			}
		}

		if !hasOnline && t.Node.Online != nil {
			online = *t.Node.Online
			hasOnline = true
		}
		if !cfg.ShowOffline && !online {
			continue
		}

		if dnsName == "" {
			dnsName = t.Node.Name
		}
		if hostName == "" {
			if t.Node.ComputedName != "" {
				hostName = t.Node.ComputedName
			} else if t.Node.Hostinfo.Valid() {
				hostName = t.Node.Hostinfo.Hostname()
			}
		}
		if osName == "" && t.Node.Hostinfo.Valid() {
			osName = t.Node.Hostinfo.OS()
		}

		id := string(t.Node.StableID)
		presence := "unknown"
		if hasOnline {
			if online {
				presence = "online"
			} else {
				presence = "offline"
			}
		}
		next[id] = peerSnapshot{
			Presence: presence,
			Scope:    scope,
			Name:     ShortPeerName(dnsName, hostName, id),
			Model:    formatModel(osName),
		}
	}

	s.peersMu.Lock()
	defer s.peersMu.Unlock()

	changed := false
	for id := range s.emittedPeers {
		if _, ok := next[id]; !ok {
			delete(s.emittedPeers, id)
			_ = s.bridge.EmitPeerGone(id)
			changed = true
		}
	}
	for id, snap := range next {
		prev, ok := s.emittedPeers[id]
		if !ok || prev != snap {
			s.emittedPeers[id] = snap
			_ = s.bridge.EmitLinkedPeer(id, snap.Name, snap.Model, snap.Presence, snap.Scope)
			changed = true
		}
	}
	if changed {
		go s.publishUI()
	}
}

func (s *Service) clearEmittedPeers() {
	s.peersMu.Lock()
	defer s.peersMu.Unlock()
	for id := range s.emittedPeers {
		delete(s.emittedPeers, id)
		_ = s.bridge.EmitPeerGone(id)
	}
}

func (s *Service) startSend(id, peer string, files []string) {
	if id == "" {
		return
	}
	txCtx, cancel := context.WithCancel(s.rootCtx)

	s.mu.Lock()
	if prev, ok := s.activeSends[id]; ok {
		prev()
	}
	s.activeSends[id] = cancel
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			cancel()
			s.mu.Lock()
			delete(s.activeSends, id)
			s.mu.Unlock()
		}()
		s.executeSend(txCtx, id, peer, files)
	}()
}

func (s *Service) executeSend(ctx context.Context, id, peer string, files []string) {
	if peer == "" || len(files) == 0 {
		_ = s.bridge.EmitSend(id, "failed", 0, 0, "missing peer or files")
		return
	}

	client, _, err := s.awaitClient(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			_ = s.bridge.EmitSend(id, "cancelled", 0, 0, "")
		} else {
			_ = s.bridge.EmitSend(id, "failed", 0, 0, s.logger.RedactError(err))
		}
		return
	}

	type fileMeta struct {
		path string
		name string
		size int64
	}
	metas := make([]fileMeta, 0, len(files))
	var total int64
	for _, p := range files {
		info, statErr := os.Stat(p)
		if statErr != nil {
			_ = s.bridge.EmitSend(id, "failed", 0, total, s.logger.RedactError(statErr))
			return
		}
		if info.IsDir() {
			_ = s.bridge.EmitSend(id, "failed", 0, total, "directories cannot be sent directly")
			return
		}
		metas = append(metas, fileMeta{
			path: p,
			name: filepath.Base(p),
			size: info.Size(),
		})
		total += info.Size()
	}

	_ = s.bridge.EmitSend(id, "sending", 0, total, "")

	var sentSoFar int64
	tracker := newProgressTracker(total, func(done int64) {
		_ = s.bridge.EmitSend(id, "sending", done, total, "")
	})

	for _, fm := range metas {
		if ctx.Err() != nil {
			_ = s.bridge.EmitSend(id, "cancelled", sentSoFar, total, "")
			return
		}
		err := s.pushSingleFile(ctx, client, tailcfg.StableNodeID(peer), fm.path, fm.name, fm.size, func(n int64) {
			sentSoFar += n
			tracker.Add(n)
		})
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				_ = s.bridge.EmitSend(id, "cancelled", sentSoFar, total, "")
			} else {
				_ = s.bridge.EmitSend(id, "failed", sentSoFar, total, s.logger.RedactError(err))
			}
			return
		}
	}

	_ = s.bridge.EmitSend(id, "sent", total, total, "")
}

func (s *Service) pushSingleFile(
	ctx context.Context,
	client TailnetClient,
	target tailcfg.StableNodeID,
	path, name string,
	size int64,
	onBytes func(int64),
) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	cr := &countingReader{
		r:       f,
		onBytes: onBytes,
	}
	return client.PushFile(ctx, target, size, name, cr)
}

func (s *Service) awaitIncomingLoop(ctx context.Context, client TailnetClient) {
	for {
		if ctx.Err() != nil {
			return
		}
		waiting, err := client.AwaitWaitingFiles(ctx, 30*time.Second)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.logger.Printf("await waiting files: %v", err)
			if !sleepCtx(ctx, 2*time.Second) {
				return
			}
			continue
		}
		if len(waiting) == 0 {
			continue
		}

		newBatch := s.stageIncomingBatch(waiting)
		if newBatch == nil {
			// All currently waiting files are already pending/receiving; avoid tight loop.
			if !sleepCtx(ctx, 500*time.Millisecond) {
				return
			}
			continue
		}

		entries := make([]npp.FileEntry, 0, len(newBatch.files))
		for _, wf := range newBatch.files {
			entries = append(entries, npp.FileEntry{
				Name: wf.Name,
				Type: detectMimeType(wf.Name),
			})
		}
		_ = s.bridge.EmitAsked(newBatch.id, "Taildrop", "Tailscale", "", entries, newBatch.total)
	}
}

func (s *Service) stageIncomingBatch(waiting []apitype.WaitingFile) *incomingBatch {
	s.incomingMu.Lock()
	defer s.incomingMu.Unlock()

	var untracked []apitype.WaitingFile
	var total int64
	for _, wf := range waiting {
		if wf.Name == "" || s.trackedFiles[wf.Name] {
			continue
		}
		s.trackedFiles[wf.Name] = true
		untracked = append(untracked, wf)
		if wf.Size > 0 {
			total += wf.Size
		}
	}
	if len(untracked) == 0 {
		return nil
	}

	reqID := fmt.Sprintf("td-%d", s.reqSeq.Add(1))
	batch := &incomingBatch{
		id:    reqID,
		files: untracked,
		total: total,
		state: incomingPending,
	}
	s.incoming[reqID] = batch
	return batch
}

func (s *Service) handleAnswer(id string, accept bool) {
	s.incomingMu.Lock()
	batch, ok := s.incoming[id]
	if !ok || batch.state != incomingPending {
		s.incomingMu.Unlock()
		return
	}
	if !accept {
		batch.state = incomingDone
		delete(s.incoming, id)
		s.incomingMu.Unlock()

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.declineBatch(batch)
		}()
		return
	}

	txCtx, cancel := context.WithCancel(s.rootCtx)
	batch.state = incomingReceiving
	batch.cancel = cancel
	s.incomingMu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer cancel()
		s.receiveBatch(txCtx, batch)
	}()
}

func (s *Service) handleCancel(id string) {
	if id == "" {
		return
	}

	// Cancel outgoing send if active.
	s.mu.Lock()
	sendCancel, hasSend := s.activeSends[id]
	s.mu.Unlock()
	if hasSend && sendCancel != nil {
		sendCancel()
	}

	// Cancel incoming batch if pending or actively receiving.
	s.incomingMu.Lock()
	batch, hasIncoming := s.incoming[id]
	if !hasIncoming {
		s.incomingMu.Unlock()
		return
	}
	if batch.state == incomingPending {
		batch.state = incomingDone
		delete(s.incoming, id)
		s.incomingMu.Unlock()

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.deleteWaitingBatch(batch)
			s.untrackBatch(batch)
			_ = s.bridge.EmitLost(batch.id, "cancelled")
		}()
		return
	}
	cancel := batch.cancel
	s.incomingMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Service) declineBatch(batch *incomingBatch) {
	s.deleteWaitingBatch(batch)
	s.untrackBatch(batch)
	_ = s.bridge.EmitLost(batch.id, "declined")
}

func (s *Service) deleteWaitingBatch(batch *incomingBatch) {
	s.mu.Lock()
	client := s.client
	s.mu.Unlock()
	if client == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, wf := range batch.files {
		if err := client.DeleteWaitingFile(ctx, wf.Name); err != nil {
			s.logger.Printf("delete waiting file %q: %v", wf.Name, err)
		}
	}
}

func (s *Service) untrackBatch(batch *incomingBatch) {
	s.incomingMu.Lock()
	for _, wf := range batch.files {
		delete(s.trackedFiles, wf.Name)
	}
	delete(s.incoming, batch.id)
	s.incomingMu.Unlock()
}

func (s *Service) receiveBatch(ctx context.Context, batch *incomingBatch) {
	defer func() {
		s.incomingMu.Lock()
		batch.state = incomingDone
		delete(s.incoming, batch.id)
		s.incomingMu.Unlock()
	}()

	s.mu.Lock()
	client := s.client
	s.mu.Unlock()
	if client == nil {
		s.untrackBatch(batch)
		_ = s.bridge.EmitLost(batch.id, "taildrop node is not ready")
		return
	}

	type downloadedFile struct {
		rawName  string
		tempPath string
	}
	var tempFiles []downloadedFile
	cleanupTemps := func() {
		for _, df := range tempFiles {
			_ = os.Remove(df.tempPath)
		}
	}

	_ = s.bridge.EmitIncoming(batch.id, 0, batch.total)
	tracker := newProgressTracker(batch.total, func(done int64) {
		_ = s.bridge.EmitIncoming(batch.id, done, batch.total)
	})

	for _, wf := range batch.files {
		if ctx.Err() != nil {
			cleanupTemps()
			s.deleteWaitingBatch(batch)
			s.untrackBatch(batch)
			_ = s.bridge.EmitLost(batch.id, "cancelled")
			return
		}

		// Validate filename early before downloading large payloads.
		if _, err := npp.SanitizeFilename(wf.Name); err != nil {
			cleanupTemps()
			s.deleteWaitingBatch(batch)
			s.untrackBatch(batch)
			_ = s.bridge.EmitLost(batch.id, s.logger.RedactError(err))
			return
		}

		rc, _, err := client.GetWaitingFile(ctx, wf.Name)
		if err != nil {
			cleanupTemps()
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				s.deleteWaitingBatch(batch)
				s.untrackBatch(batch)
				_ = s.bridge.EmitLost(batch.id, "cancelled")
			} else {
				s.untrackBatch(batch)
				_ = s.bridge.EmitLost(batch.id, s.logger.RedactError(err))
			}
			return
		}

		tmpFile, tmpPath, err := s.storage.CreateTemp()
		if err != nil {
			_ = rc.Close()
			cleanupTemps()
			s.untrackBatch(batch)
			_ = s.bridge.EmitLost(batch.id, s.logger.RedactError(err))
			return
		}

		_, copyErr := io.Copy(tmpFile, &countingReader{
			r: rc,
			onBytes: func(n int64) {
				tracker.Add(n)
			},
		})
		closeErr := tmpFile.Close()
		_ = rc.Close()
		tempFiles = append(tempFiles, downloadedFile{rawName: wf.Name, tempPath: tmpPath})

		if copyErr != nil || closeErr != nil {
			cleanupTemps()
			if ctx.Err() != nil || errors.Is(copyErr, context.Canceled) {
				s.deleteWaitingBatch(batch)
				s.untrackBatch(batch)
				_ = s.bridge.EmitLost(batch.id, "cancelled")
			} else {
				errOut := copyErr
				if errOut == nil {
					errOut = closeErr
				}
				s.untrackBatch(batch)
				_ = s.bridge.EmitLost(batch.id, s.logger.RedactError(errOut))
			}
			return
		}
	}

	if ctx.Err() != nil {
		cleanupTemps()
		s.deleteWaitingBatch(batch)
		s.untrackBatch(batch)
		_ = s.bridge.EmitLost(batch.id, "cancelled")
		return
	}

	storedNames := make([]string, 0, len(tempFiles))
	for _, df := range tempFiles {
		finalName, err := s.storage.CommitTemp(df.tempPath, df.rawName)
		if err != nil {
			cleanupTemps()
			if errors.Is(err, npp.ErrInvalidFilename) || errors.Is(err, npp.ErrPathEscape) {
				s.deleteWaitingBatch(batch)
			}
			s.untrackBatch(batch)
			_ = s.bridge.EmitLost(batch.id, s.logger.RedactError(err))
			return
		}
		storedNames = append(storedNames, finalName)
	}

	s.deleteWaitingBatch(batch)
	s.untrackBatch(batch)
	_ = s.bridge.EmitStored(batch.id, storedNames)
}

func detectMimeType(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	if ext != "" {
		if t := mime.TypeByExtension(ext); t != "" {
			if semi := strings.IndexByte(t, ';'); semi >= 0 {
				return strings.TrimSpace(t[:semi])
			}
			return t
		}
	}
	return "application/octet-stream"
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type countingReader struct {
	r       io.Reader
	onBytes func(int64)
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 && c.onBytes != nil {
		c.onBytes(int64(n))
	}
	return n, err
}

type progressTracker struct {
	total    int64
	done     int64
	lastEmit time.Time
	lastPct  int64
	emit     func(done int64)
}

func newProgressTracker(total int64, emit func(done int64)) *progressTracker {
	return &progressTracker{
		total:    total,
		lastEmit: time.Now(),
		lastPct:  0,
		emit:     emit,
	}
}

func (p *progressTracker) Add(n int64) {
	if n <= 0 || p.emit == nil {
		return
	}
	p.done += n
	now := time.Now()
	pct := int64(0)
	if p.total > 0 {
		pct = (p.done * 100) / p.total
	}
	if now.Sub(p.lastEmit) >= 200*time.Millisecond || pct > p.lastPct {
		p.lastEmit = now
		p.lastPct = pct
		p.emit(p.done)
	}
}
