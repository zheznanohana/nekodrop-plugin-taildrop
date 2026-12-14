package taildrop

import (
	"fmt"
	"strings"
	"time"
)

const (
	defaultHostname    = "nekodrop-pc"
	defaultPollSeconds = 5
	minPollSeconds     = 2
	maxPollSeconds     = 60
)

// Options holds CLI startup arguments passed by NekoDrop.
type Options struct {
	Address    string
	DeviceName string
	SaveFolder string
	Prefix     int
	DataFolder string
}

// Config holds the decoded plugin settings from NekoDrop's `config` command.
type Config struct {
	Hostname    string
	AuthKey     string
	ControlURL  string
	Ephemeral   bool
	ShowOffline bool
	PollSeconds int
}

// ParseConfig extracts plugin settings from a NPP-User `config.values` map.
func ParseConfig(values map[string]any) Config {
	cfg := Config{
		PollSeconds: defaultPollSeconds,
	}
	if values == nil {
		return cfg
	}

	if s, ok := values["hostname"].(string); ok {
		cfg.Hostname = strings.TrimSpace(s)
	}
	if s, ok := values["authKey"].(string); ok {
		cfg.AuthKey = strings.TrimSpace(s)
	}
	if s, ok := values["controlUrl"].(string); ok {
		cfg.ControlURL = strings.TrimSpace(s)
	}
	if b, ok := values["ephemeral"].(bool); ok {
		cfg.Ephemeral = b
	}
	if b, ok := values["showOffline"].(bool); ok {
		cfg.ShowOffline = b
	}

	switch v := values["pollSeconds"].(type) {
	case float64:
		cfg.PollSeconds = int(v)
	case int:
		cfg.PollSeconds = v
	case int64:
		cfg.PollSeconds = int(v)
	}
	if cfg.PollSeconds < minPollSeconds {
		if cfg.PollSeconds <= 0 {
			cfg.PollSeconds = defaultPollSeconds
		} else {
			cfg.PollSeconds = minPollSeconds
		}
	}
	if cfg.PollSeconds > maxPollSeconds {
		cfg.PollSeconds = maxPollSeconds
	}
	return cfg
}

// PollInterval returns the configured peer polling interval.
func (c Config) PollInterval() time.Duration {
	sec := c.PollSeconds
	if sec < minPollSeconds {
		sec = minPollSeconds
	}
	if sec > maxPollSeconds {
		sec = maxPollSeconds
	}
	return time.Duration(sec) * time.Second
}

// SanitizeHostname produces an RFC 1123 compatible Tailscale hostname label (1..63 chars).
func SanitizeHostname(override, fallbackName string) string {
	raw := strings.TrimSpace(override)
	if raw == "" {
		raw = strings.TrimSpace(fallbackName)
	}
	raw = strings.ToLower(raw)

	var b strings.Builder
	b.Grow(len(raw))
	lastDash := false
	for _, r := range raw {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		default:
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
		if b.Len() >= 63 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return defaultHostname
	}
	return out
}

// FormatOSName normalizes Tailscale OS identifiers for display in `Taildrop · <OS>`.
func FormatOSName(osName string) string {
	switch strings.ToLower(strings.TrimSpace(osName)) {
	case "":
		return "Tailnet"
	case "darwin", "macos", "mac os x", "osx":
		return "macOS"
	case "ios":
		return "iOS"
	case "ipados":
		return "iPadOS"
	case "windows", "win32":
		return "Windows"
	case "linux":
		return "Linux"
	case "android":
		return "Android"
	case "freebsd":
		return "FreeBSD"
	case "openbsd":
		return "OpenBSD"
	case "netbsd":
		return "NetBSD"
	default:
		trimmed := strings.TrimSpace(osName)
		if len(trimmed) == 0 {
			return "Tailnet"
		}
		return strings.ToUpper(trimmed[:1]) + trimmed[1:]
	}
}

// ShortPeerName picks a concise display name from DNSName, HostName, or StableID.
func ShortPeerName(dnsName, hostName, stableID string) string {
	dns := strings.TrimSuffix(strings.TrimSpace(dnsName), ".")
	if dns != "" {
		if dot := strings.IndexByte(dns, '.'); dot > 0 {
			return dns[:dot]
		}
		return dns
	}
	if h := strings.TrimSpace(hostName); h != "" {
		return h
	}
	if stableID != "" {
		return stableID
	}
	return "Tailnet Peer"
}

func formatModel(osName string) string {
	return fmt.Sprintf("Taildrop · %s", FormatOSName(osName))
}
