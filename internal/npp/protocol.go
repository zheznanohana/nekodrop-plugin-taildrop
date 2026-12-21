package npp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
)

// HostCommand represents an incoming NPP-User v3 command from stdin.
type HostCommand struct {
	Do      string         `json:"do"`
	Values  map[string]any `json:"values,omitempty"`
	On      bool           `json:"on,omitempty"`
	Address string         `json:"address,omitempty"`
	Prefix  int            `json:"prefix,omitempty"`
	ID      string         `json:"id,omitempty"`
	Source  string         `json:"source,omitempty"`
	Peer    string         `json:"peer,omitempty"`
	Files   []string       `json:"files,omitempty"`
	URLs    []string       `json:"urls,omitempty"`
	Accept  bool           `json:"accept,omitempty"`

	// Reply fields (explicit JSON null from nekodrop-core is tolerated by pointer types).
	Seq    int64   `json:"seq,omitempty"`
	Ok     bool    `json:"ok,omitempty"`
	Error  *string `json:"error,omitempty"`
	Text   *string `json:"text,omitempty"`
	Button *int    `json:"button,omitempty"`
}

// FileEntry describes a file in an outgoing `asked` event.
type FileEntry struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// DialogInput describes an optional text box in `show_dialog`.
type DialogInput struct {
	Label     string `json:"label"`
	Value     string `json:"value,omitempty"`
	MaxLength int    `json:"maxLength,omitempty"`
}

// BarAction describes one button in a `set_bar` call.
type BarAction struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Primary bool   `json:"primary,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
}

// BarRequest configures a `set_bar` call (permission `ui-bar`).
type BarRequest struct {
	Visible bool        `json:"visible"`
	Text    string      `json:"text,omitempty"`
	Tone    string      `json:"tone,omitempty"`
	Actions []BarAction `json:"actions,omitempty"`
}

// MenuItem describes one entry in a `set_menu` call (permission `ui-menu`).
type MenuItem struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Checked bool   `json:"checked,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
}

// MenuRequest configures a `set_menu` call.
type MenuRequest struct {
	Tray []MenuItem `json:"tray,omitempty"`
	Peer []MenuItem `json:"peer,omitempty"`
}

// DialogRequest configures a `show_dialog` RPC call.
type DialogRequest struct {
	Title   string       `json:"title"`
	Text    string       `json:"text"`
	Buttons []string     `json:"buttons,omitempty"`
	Input   *DialogInput `json:"input,omitempty"`
}

// CallReply holds the response to an outgoing RPC call (`notify`, `open_url`, `show_dialog`).
type CallReply struct {
	Ok     bool
	Error  string
	Text   string
	Button int
	HasBtn bool
}

// Bridge reads NPP-User v3 commands from stdin and writes events/calls to stdout.
type Bridge struct {
	in     io.Reader
	out    io.Writer
	logger *Logger

	writeMu sync.Mutex
	seq     atomic.Int64

	pendingMu sync.Mutex
	pending   map[int64]chan CallReply
}

// NewBridge constructs a Bridge over in/out streams.
func NewBridge(in io.Reader, out io.Writer, logger *Logger) *Bridge {
	return &Bridge{
		in:      in,
		out:     out,
		logger:  logger,
		pending: make(map[int64]chan CallReply),
	}
}

func (b *Bridge) writeJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	b.writeMu.Lock()
	_, err = b.out.Write(data)
	b.writeMu.Unlock()
	return err
}

// EmitPeer emits a `peer` event.
func (b *Bridge) EmitLinkedPeer(id, name, model, presence, scope string) error {
	data := map[string]string{"event": "peer", "id": truncateRunes(id, 200), "name": name, "model": model, "presence": presence}
	if scope != "" {
		data["stableScope"] = scope
	}
	return b.writeJSON(data)
}

func (b *Bridge) EmitPeer(id, name, model string) error {
	return b.writeJSON(struct {
		Event string `json:"event"`
		ID    string `json:"id"`
		Name  string `json:"name"`
		Model string `json:"model"`
	}{
		Event: "peer",
		ID:    truncateRunes(id, 200),
		Name:  name,
		Model: model,
	})
}

// EmitPeerGone emits a `peer_gone` event.
func (b *Bridge) EmitPeerGone(id string) error {
	return b.writeJSON(struct {
		Event string `json:"event"`
		ID    string `json:"id"`
	}{
		Event: "peer_gone",
		ID:    truncateRunes(id, 200),
	})
}

// EmitSend emits a `send` progress or terminal state event.
func (b *Bridge) EmitSend(id, state string, done, total int64, reason string) error {
	payload := struct {
		Event  string `json:"event"`
		ID     string `json:"id"`
		State  string `json:"state"`
		Done   int64  `json:"done"`
		Total  int64  `json:"total"`
		Reason string `json:"reason,omitempty"`
	}{
		Event:  "send",
		ID:     id,
		State:  state,
		Done:   done,
		Total:  total,
		Reason: b.logger.Redact(reason),
	}
	return b.writeJSON(payload)
}

// EmitAsked emits an `asked` incoming transfer request event.
// Note: `peer` is always emitted (never omitempty) so empty string `""` is preserved.
func (b *Bridge) EmitAsked(id, sender, model, peer string, files []FileEntry, total int64) error {
	return b.writeJSON(struct {
		Event  string      `json:"event"`
		ID     string      `json:"id"`
		Sender string      `json:"sender"`
		Model  string      `json:"model"`
		Peer   string      `json:"peer"`
		Files  []FileEntry `json:"files"`
		Total  int64       `json:"total"`
		Waits  bool        `json:"waits"`
	}{
		Event:  "asked",
		ID:     id,
		Sender: sender,
		Model:  model,
		Peer:   peer,
		Files:  files,
		Total:  total,
		Waits:  true,
	})
}

// EmitIncoming emits an `incoming` progress event.
func (b *Bridge) EmitIncoming(id string, done, total int64) error {
	return b.writeJSON(struct {
		Event string `json:"event"`
		ID    string `json:"id"`
		Done  int64  `json:"done"`
		Total int64  `json:"total"`
	}{
		Event: "incoming",
		ID:    id,
		Done:  done,
		Total: total,
	})
}

// EmitStored emits a `stored` completion event with basenames inside --folder.
func (b *Bridge) EmitStored(id string, names []string) error {
	return b.writeJSON(struct {
		Event string   `json:"event"`
		ID    string   `json:"id"`
		Names []string `json:"names"`
	}{
		Event: "stored",
		ID:    id,
		Names: names,
	})
}

// EmitLost emits a `lost` termination event for an incoming transfer.
func (b *Bridge) EmitLost(id, reason string) error {
	return b.writeJSON(struct {
		Event  string `json:"event"`
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}{
		Event:  "lost",
		ID:     id,
		Reason: b.logger.Redact(reason),
	})
}

func (b *Bridge) call(ctx context.Context, buildPayload func(seq int64) any) (CallReply, error) {
	seq := b.seq.Add(1)
	ch := make(chan CallReply, 1)

	b.pendingMu.Lock()
	b.pending[seq] = ch
	b.pendingMu.Unlock()

	cleanup := func() {
		b.pendingMu.Lock()
		delete(b.pending, seq)
		b.pendingMu.Unlock()
	}

	if err := b.writeJSON(buildPayload(seq)); err != nil {
		cleanup()
		return CallReply{}, err
	}

	select {
	case rep := <-ch:
		return rep, nil
	case <-ctx.Done():
		cleanup()
		return CallReply{}, ctx.Err()
	}
}

// DeliverReply resolves a pending RPC call by sequence number.
func (b *Bridge) DeliverReply(cmd HostCommand) {
	b.pendingMu.Lock()
	ch, ok := b.pending[cmd.Seq]
	if ok {
		delete(b.pending, cmd.Seq)
	}
	b.pendingMu.Unlock()
	if !ok {
		return
	}
	rep := CallReply{Ok: cmd.Ok}
	if cmd.Error != nil {
		rep.Error = *cmd.Error
	}
	if cmd.Text != nil {
		rep.Text = *cmd.Text
	}
	if cmd.Button != nil {
		rep.Button = *cmd.Button
		rep.HasBtn = true
	}
	ch <- rep
}

// Notify sends a `notify` call and ignores benign rate-limit / permission / not-shown errors.
func (b *Bridge) Notify(ctx context.Context, title, text string) error {
	rep, err := b.call(ctx, func(seq int64) any {
		return struct {
			Call  string `json:"call"`
			Seq   int64  `json:"seq"`
			Title string `json:"title"`
			Text  string `json:"text"`
		}{
			Call:  "notify",
			Seq:   seq,
			Title: truncateRunes(b.logger.Redact(title), 64),
			Text:  truncateRunes(b.logger.Redact(text), 256),
		}
	})
	if err != nil {
		return err
	}
	if !rep.Ok {
		if IsIgnorableNotifyError(rep.Error) {
			return nil
		}
		return errors.New(rep.Error)
	}
	return nil
}

// IsIgnorableNotifyError reports whether a `notify` error is non-fatal per NPP-User v3.
func IsIgnorableNotifyError(errMsg string) bool {
	return errMsg == "too often" ||
		strings.HasPrefix(errMsg, "permission: notify") ||
		strings.HasPrefix(errMsg, "not shown:")
}

// SetBar sends a `set_bar` call (best-effort, non-fatal if permission is denied).
func (b *Bridge) SetBar(ctx context.Context, req BarRequest) error {
	rep, err := b.call(ctx, func(seq int64) any {
		return struct {
			Call    string      `json:"call"`
			Seq     int64       `json:"seq"`
			Visible bool        `json:"visible"`
			Text    string      `json:"text,omitempty"`
			Tone    string      `json:"tone,omitempty"`
			Actions []BarAction `json:"actions,omitempty"`
		}{
			Call:    "set_bar",
			Seq:     seq,
			Visible: req.Visible,
			Text:    truncateRunes(b.logger.Redact(req.Text), 80),
			Tone:    req.Tone,
			Actions: req.Actions,
		}
	})
	if err != nil {
		return err
	}
	if !rep.Ok && !strings.HasPrefix(rep.Error, "permission:") {
		return errors.New(rep.Error)
	}
	return nil
}

// SetMenu sends a `set_menu` call (best-effort, non-fatal if permission is denied).
func (b *Bridge) SetMenu(ctx context.Context, req MenuRequest) error {
	rep, err := b.call(ctx, func(seq int64) any {
		return struct {
			Call string     `json:"call"`
			Seq  int64      `json:"seq"`
			Tray []MenuItem `json:"tray,omitempty"`
			Peer []MenuItem `json:"peer,omitempty"`
		}{
			Call: "set_menu",
			Seq:  seq,
			Tray: req.Tray,
			Peer: req.Peer,
		}
	})
	if err != nil {
		return err
	}
	if !rep.Ok && !strings.HasPrefix(rep.Error, "permission:") {
		return errors.New(rep.Error)
	}
	return nil
}

// OpenURL sends an `open_url` call.
func (b *Bridge) OpenURL(ctx context.Context, rawURL string) error {
	if len(rawURL) > 2048 || (!strings.HasPrefix(rawURL, "https://") && !strings.HasPrefix(rawURL, "http://")) {
		return fmt.Errorf("invalid url for open_url")
	}
	rep, err := b.call(ctx, func(seq int64) any {
		return struct {
			Call string `json:"call"`
			Seq  int64  `json:"seq"`
			URL  string `json:"url"`
		}{
			Call: "open_url",
			Seq:  seq,
			URL:  rawURL,
		}
	})
	if err != nil {
		return err
	}
	if !rep.Ok {
		return errors.New(rep.Error)
	}
	return nil
}

// ShowDialog sends a `show_dialog` call and returns the structured reply.
func (b *Bridge) ShowDialog(ctx context.Context, req DialogRequest) (CallReply, error) {
	buttons := make([]string, 0, len(req.Buttons))
	for i, btn := range req.Buttons {
		if i >= 3 {
			break
		}
		buttons = append(buttons, truncateRunes(btn, 24))
	}
	if len(buttons) == 0 {
		buttons = []string{"OK"}
	}
	var input *DialogInput
	if req.Input != nil {
		ml := req.Input.MaxLength
		if ml < 1 || ml > 200 {
			ml = 200
		}
		input = &DialogInput{
			Label:     truncateRunes(req.Input.Label, 64),
			Value:     req.Input.Value,
			MaxLength: ml,
		}
	}
	return b.call(ctx, func(seq int64) any {
		return struct {
			Call    string       `json:"call"`
			Seq     int64        `json:"seq"`
			Title   string       `json:"title"`
			Text    string       `json:"text"`
			Buttons []string     `json:"buttons"`
			Input   *DialogInput `json:"input,omitempty"`
		}{
			Call:    "show_dialog",
			Seq:     seq,
			Title:   truncateRunes(b.logger.Redact(req.Title), 64),
			Text:    truncateRunes(b.logger.Redact(req.Text), 1000),
			Buttons: buttons,
			Input:   input,
		}
	})
}

// ReadCommands reads NDJSON commands from stdin until EOF, error, or ctx cancellation.
// `reply` commands are routed directly to DeliverReply.
func (b *Bridge) ReadCommands(ctx context.Context, handle func(HostCommand)) error {
	type scanMsg struct {
		line string
		err  error
		eof  bool
	}
	ch := make(chan scanMsg, 16)

	go func() {
		scanner := bufio.NewScanner(b.in)
		scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(scanner.Text()), "\ufeff"))
			msg := scanMsg{line: line}
			select {
			case ch <- msg:
			case <-ctx.Done():
				return
			}
		}
		err := scanner.Err()
		select {
		case ch <- scanMsg{err: err, eof: err == nil}:
		case <-ctx.Done():
		}
	}()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg := <-ch:
			if msg.eof {
				return nil
			}
			if msg.err != nil {
				return msg.err
			}
			if msg.line == "" {
				continue
			}
			var cmd HostCommand
			if err := json.Unmarshal([]byte(msg.line), &cmd); err != nil {
				b.logger.Printf("ignoring malformed stdin json: %v", err)
				continue
			}
			if cmd.Do == "reply" {
				b.DeliverReply(cmd)
				continue
			}
			handle(cmd)
		}
	}
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}
