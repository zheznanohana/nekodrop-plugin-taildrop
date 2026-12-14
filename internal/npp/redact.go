package npp

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
)

var tsKeyPattern = regexp.MustCompile(`tskey-[A-Za-z0-9_-]{8,}`)

// SecretRedactor scrubs configured secrets and Tailscale key tokens from logs and error strings.
type SecretRedactor struct {
	mu      sync.RWMutex
	secrets []string
}

// NewSecretRedactor creates a redactor with optional initial secret values.
func NewSecretRedactor(initial ...string) *SecretRedactor {
	r := &SecretRedactor{}
	r.SetSecrets(initial...)
	return r
}

// SetSecrets replaces the active set of sensitive literals to redact.
func (r *SecretRedactor) SetSecrets(values ...string) {
	if r == nil {
		return
	}
	var filtered []string
	seen := make(map[string]struct{}, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if len(v) < 4 {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		filtered = append(filtered, v)
	}
	r.mu.Lock()
	r.secrets = filtered
	r.mu.Unlock()
}

// Redact replaces known secret literals and Tailscale key patterns with [REDACTED].
func (r *SecretRedactor) Redact(s string) string {
	if s == "" {
		return s
	}
	if r != nil {
		r.mu.RLock()
		secrets := r.secrets
		r.mu.RUnlock()
		for _, sec := range secrets {
			if strings.Contains(s, sec) {
				s = strings.ReplaceAll(s, sec, "[REDACTED]")
			}
		}
	}
	s = tsKeyPattern.ReplaceAllString(s, "[REDACTED]")
	return s
}

// Logger writes sanitized diagnostic lines to stderr (or any io.Writer).
type Logger struct {
	mu       sync.Mutex
	w        io.Writer
	redactor *SecretRedactor
}

// NewLogger creates a synchronized, secret-redacting logger.
func NewLogger(w io.Writer, redactor *SecretRedactor) *Logger {
	return &Logger{w: w, redactor: redactor}
}

// Printf formats and writes a redacted log line.
func (l *Logger) Printf(format string, args ...any) {
	if l == nil || l.w == nil {
		return
	}
	msg := fmt.Sprintf(format, args...)
	msg = l.redactor.Redact(msg)
	msg = strings.TrimRight(msg, "\r\n")
	l.mu.Lock()
	_, _ = fmt.Fprintln(l.w, msg)
	l.mu.Unlock()
}

// Redact scrubs secrets using the logger's redactor (safe on nil Logger).
func (l *Logger) Redact(s string) string {
	if l == nil {
		return tsKeyPattern.ReplaceAllString(s, "[REDACTED]")
	}
	return l.redactor.Redact(s)
}

// RedactError returns a redacted error message string (or "" if err == nil).
func (l *Logger) RedactError(err error) string {
	if err == nil {
		return ""
	}
	return l.Redact(err.Error())
}
