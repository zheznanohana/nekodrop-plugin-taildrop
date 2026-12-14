package taildrop

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	_ "tailscale.com/feature/taildrop" // Register Taildrop extension on tsnet.Server.
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// IPNWatcher abstracts *local.IPNBusWatcher for testing.
type IPNWatcher interface {
	Next() (ipn.Notify, error)
	Close() error
}

// TailnetClient abstracts *local.Client methods used by the Taildrop bridge.
type TailnetClient interface {
	Status(ctx context.Context) (*ipnstate.Status, error)
	FileTargets(ctx context.Context) ([]apitype.FileTarget, error)
	PushFile(ctx context.Context, target tailcfg.StableNodeID, size int64, name string, r io.Reader) error
	AwaitWaitingFiles(ctx context.Context, d time.Duration) ([]apitype.WaitingFile, error)
	GetWaitingFile(ctx context.Context, baseName string) (io.ReadCloser, int64, error)
	DeleteWaitingFile(ctx context.Context, baseName string) error
	StartLoginInteractive(ctx context.Context) error
	WatchIPNBus(ctx context.Context, mask ipn.NotifyWatchOpt) (IPNWatcher, error)
}

type localClientAdapter struct {
	lc *local.Client
}

func (a *localClientAdapter) Status(ctx context.Context) (*ipnstate.Status, error) {
	return a.lc.Status(ctx)
}

func (a *localClientAdapter) FileTargets(ctx context.Context) ([]apitype.FileTarget, error) {
	return a.lc.FileTargets(ctx)
}

func (a *localClientAdapter) PushFile(ctx context.Context, target tailcfg.StableNodeID, size int64, name string, r io.Reader) error {
	return a.lc.PushFile(ctx, target, size, name, r)
}

func (a *localClientAdapter) AwaitWaitingFiles(ctx context.Context, d time.Duration) ([]apitype.WaitingFile, error) {
	return a.lc.AwaitWaitingFiles(ctx, d)
}

func (a *localClientAdapter) GetWaitingFile(ctx context.Context, baseName string) (io.ReadCloser, int64, error) {
	return a.lc.GetWaitingFile(ctx, baseName)
}

func (a *localClientAdapter) DeleteWaitingFile(ctx context.Context, baseName string) error {
	return a.lc.DeleteWaitingFile(ctx, baseName)
}

func (a *localClientAdapter) StartLoginInteractive(ctx context.Context) error {
	return a.lc.StartLoginInteractive(ctx)
}

func (a *localClientAdapter) WatchIPNBus(ctx context.Context, mask ipn.NotifyWatchOpt) (IPNWatcher, error) {
	return a.lc.WatchIPNBus(ctx, mask)
}

// NodeStarter starts an embedded Tailscale node and returns its TailnetClient and closer.
type NodeStarter func(ctx context.Context, cfg Config, opts Options, logf func(string, ...any)) (TailnetClient, io.Closer, error)

// StartTSNetNode initializes and starts an in-process tsnet.Server with Taildrop enabled.
func StartTSNetNode(_ context.Context, cfg Config, opts Options, logf func(string, ...any)) (TailnetClient, io.Closer, error) {
	if err := PrepareAppContainerEnv(opts.DataFolder); err != nil {
		return nil, nil, err
	}

	tsnetDir := filepath.Join(opts.DataFolder, "tsnet")
	stateStore, err := newAppContainerStateStore(filepath.Join(tsnetDir, "tailscaled.state"))
	if err != nil {
		return nil, nil, fmt.Errorf("tsnet state store: %w", err)
	}

	hostname := SanitizeHostname(cfg.Hostname, opts.DeviceName)
	srv := &tsnet.Server{
		Dir:        tsnetDir,
		Store:      stateStore,
		Hostname:   hostname,
		AuthKey:    cfg.AuthKey,
		ControlURL: cfg.ControlURL,
		Ephemeral:  cfg.Ephemeral,
		Logf:       logf,
		UserLogf:   logf,
	}

	if err := srv.Start(); err != nil {
		_ = srv.Close()
		return nil, nil, fmt.Errorf("tsnet start: %w", err)
	}

	lc, err := srv.LocalClient()
	if err != nil {
		_ = srv.Close()
		return nil, nil, fmt.Errorf("tsnet local client: %w", err)
	}

	return &localClientAdapter{lc: lc}, srv, nil
}
