package npp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSanitizeFilename(t *testing.T) {
	cases := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"hello.txt", "hello.txt", false},
		{"../../etc/passwd", "passwd", false},
		{`..\..\evil\payload.bin`, "payload.bin", false},
		{`bad<name>:file|?.txt`, "bad_name__file__.txt", false},
		{"trailing.dot. ", "trailing.dot", false},
		{"", "", true},
		{".", "", true},
		{"..", "", true},
		{"../..", "", true},
		{"a\x00b.txt", "", true},
		{"CON", "", true},
		{"con.txt", "", true},
		{"PRN", "", true},
		{"AUX.log", "", true},
		{"NUL", "", true},
		{"COM1", "", true},
		{"lpt9.dat", "", true},
	}

	for _, tc := range cases {
		got, err := SanitizeFilename(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("SanitizeFilename(%q) = %q, expected error", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("SanitizeFilename(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("SanitizeFilename(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestSafeStorageCollisionAndAtomicity(t *testing.T) {
	dir := t.TempDir()
	st := NewSafeStorage(dir)

	for i, want := range []string{"report.txt", "report (1).txt", "report (2).txt"} {
		f, tmpPath, err := st.CreateTemp()
		if err != nil {
			t.Fatalf("CreateTemp #%d: %v", i, err)
		}
		if filepath.Dir(tmpPath) != dir {
			t.Fatalf("temp file %q not inside %q", tmpPath, dir)
		}
		_, _ = f.WriteString("payload")
		_ = f.Close()

		got, err := st.CommitTemp(tmpPath, "../../sub/report.txt")
		if err != nil {
			t.Fatalf("CommitTemp #%d: %v", i, err)
		}
		if got != want {
			t.Fatalf("CommitTemp #%d = %q, want %q", i, got, want)
		}
		if _, err := os.Stat(filepath.Join(dir, want)); err != nil {
			t.Fatalf("expected committed file %q: %v", want, err)
		}
	}
}

func TestSecretRedaction(t *testing.T) {
	r := NewSecretRedactor("my-super-secret-value")
	var buf bytes.Buffer
	l := NewLogger(&buf, r)

	l.Printf("auth failed for my-super-secret-value and tskey-auth-k12345678-abcdef")
	out := buf.String()
	if strings.Contains(out, "my-super-secret-value") {
		t.Fatalf("configured secret leaked in log: %q", out)
	}
	if strings.Contains(out, "tskey-auth-k12345678") {
		t.Fatalf("tskey leaked in log: %q", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholder in %q", out)
	}

	errMsg := l.RedactError(errors.New("bad key my-super-secret-value"))
	if strings.Contains(errMsg, "my-super-secret-value") {
		t.Fatalf("secret leaked in RedactError: %q", errMsg)
	}
}

func TestBridgeEventsAndNullReply(t *testing.T) {
	in := strings.NewReader(`{"do":"reply","seq":1,"ok":true,"error":null,"text":null,"button":1}` + "\n")
	var out bytes.Buffer
	redactor := NewSecretRedactor()
	logger := NewLogger(&bytes.Buffer{}, redactor)
	b := NewBridge(in, &out, logger)

	if err := b.EmitAsked("r1", "Taildrop", "Tailscale", "", []FileEntry{{Name: "a.txt", Type: "text/plain"}}, 12); err != nil {
		t.Fatalf("EmitAsked: %v", err)
	}
	var asked map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &asked); err != nil {
		t.Fatalf("unmarshal asked: %v", err)
	}
	if peer, exists := asked["peer"]; !exists || peer != "" {
		t.Fatalf("asked must contain explicit empty peer string, got exists=%v val=%v", exists, peer)
	}
	if asked["waits"] != true {
		t.Fatalf("asked waits=%v, want true", asked["waits"])
	}

	out.Reset()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan CallReply, 1)
	errCh := make(chan error, 1)
	go func() {
		rep, err := b.ShowDialog(ctx, DialogRequest{
			Title:   "Auth",
			Text:    "Sign in",
			Buttons: []string{"Later", "Sign in"},
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- rep
	}()

	// Wait for outgoing call line before feeding reply.
	deadline := time.Now().Add(time.Second)
	for out.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := b.ReadCommands(ctx, func(HostCommand) {}); err != nil {
		t.Fatalf("ReadCommands: %v", err)
	}

	select {
	case err := <-errCh:
		t.Fatalf("ShowDialog error: %v", err)
	case rep := <-done:
		if !rep.Ok || !rep.HasBtn || rep.Button != 1 || rep.Error != "" || rep.Text != "" {
			t.Fatalf("unexpected reply: %+v", rep)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for ShowDialog reply")
	}

	if err := b.OpenURL(ctx, "file:///etc/passwd"); err == nil {
		t.Fatal("expected OpenURL to reject non-http(s) URL")
	}
}

func TestReadCommandsStripsUTF8BOM(t *testing.T) {
	bomLine := "\ufeff" + `{"do":"config","values":{"hostname":"bom-pc"}}` + "\n" + `{"do":"quit"}` + "\n"
	in := strings.NewReader(bomLine)
	var out bytes.Buffer
	var errBuf bytes.Buffer
	logger := NewLogger(&errBuf, NewSecretRedactor())
	b := NewBridge(in, &out, logger)

	var got []string
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := b.ReadCommands(ctx, func(cmd HostCommand) {
		got = append(got, cmd.Do)
	}); err != nil {
		t.Fatalf("ReadCommands: %v", err)
	}
	if len(got) != 2 || got[0] != "config" || got[1] != "quit" {
		t.Fatalf("expected [config quit] with UTF-8 BOM stripped, got %v (stderr=%q)", got, errBuf.String())
	}
}
