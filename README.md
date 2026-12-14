# NekoDrop Tailscale Taildrop Plugin (`io.github.zheznanohana.taildrop`)

A standalone native Windows `.exe` plugin (`api: 3`) for [NekoDrop](https://github.com/zheznanohana/nekodrop) that bridges [Tailscale Taildrop](https://tailscale.com/kb/1106/taildrop) using Tailscale's embedded [`tsnet`](https://pkg.go.dev/tailscale.com/tsnet) library (`tailscale.com/feature/taildrop`).

## Features

- **Zero local `tailscaled` dependency**: Embeds `tsnet.Server` directly inside NekoDrop's Windows AppContainer sandbox — no local Tailscale desktop client or `\\.\pipe\...\tailscaled` Named Pipe required.
- **Auth Key & Interactive Browser Login**: Join your Tailnet using an optional DPAPI-encrypted `authKey` (`tskey-auth-...`), custom `controlUrl` (Headscale supported), or interactive browser login (`show_dialog` + `open_url`).
- **Bidirectional Taildrop Transfers**:
  - Discover online (or optionally offline) Taildrop-capable Tailnet peers.
  - Stream outgoing files via `PushFile` with throttled progress and per-transfer cancellation.
  - Receive incoming Taildrop files via `AwaitWaitingFiles` with NekoDrop Accept/Decline prompts, path-traversal sanitization, collision deduplication, and atomic writes.

## Build

```powershell
$env:GOOS = "windows"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-s -w" -o nekodrop-taildrop.exe ./cmd/nekodrop-taildrop
```

## Test

```powershell
go test -v ./...
```
