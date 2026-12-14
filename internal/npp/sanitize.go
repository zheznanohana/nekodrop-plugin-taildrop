package npp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
)

var (
	ErrInvalidFilename = errors.New("invalid incoming filename")
	ErrPathEscape      = errors.New("resolved path escapes save folder")
)

var windowsReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {},
	"COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {},
	"LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// SanitizeFilename strips directory components and normalizes an incoming filename for Windows.
// It rejects empty, ".", "..", NUL bytes, and Windows reserved device names, and replaces
// illegal Windows filename characters (<>:"/\|?* and control chars) with '_'.
func SanitizeFilename(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') {
		return "", ErrInvalidFilename
	}
	// Normalize both POSIX and Windows separators before taking the final element.
	normalized := strings.ReplaceAll(raw, "\\", "/")
	trimmed := strings.TrimRight(normalized, "/")
	if trimmed == "" {
		return "", ErrInvalidFilename
	}
	if idx := strings.LastIndexByte(trimmed, '/'); idx >= 0 {
		trimmed = trimmed[idx+1:]
	}
	base := filepath.Base(trimmed)
	if base == "" || base == "." || base == ".." {
		return "", ErrInvalidFilename
	}

	var b strings.Builder
	b.Grow(len(base))
	for _, r := range base {
		switch {
		case r < 0x20 || unicode.IsControl(r):
			b.WriteByte('_')
		case strings.ContainsRune(`<>:"/\|?*`, r):
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	cleaned := strings.TrimRight(b.String(), " .")
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return "", ErrInvalidFilename
	}

	// Reject Windows reserved device names (e.g. CON, CON.txt, NUL, COM1.log).
	stem := cleaned
	if dot := strings.IndexByte(cleaned, '.'); dot >= 0 {
		stem = cleaned[:dot]
	}
	if _, reserved := windowsReservedNames[strings.ToUpper(stem)]; reserved {
		return "", fmt.Errorf("%w: reserved device name %q", ErrInvalidFilename, stem)
	}

	return cleaned, nil
}

// ResolveInsideFolder ensures that joining folder and sanitizedName remains strictly inside folder.
func ResolveInsideFolder(folder, sanitizedName string) (string, error) {
	if folder == "" {
		return "", errors.New("save folder is not configured")
	}
	absFolder, err := filepath.Abs(folder)
	if err != nil {
		return "", fmt.Errorf("resolve save folder: %w", err)
	}
	candidate := filepath.Join(absFolder, sanitizedName)
	absCandidate, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve destination: %w", err)
	}
	rel, err := filepath.Rel(absFolder, absCandidate)
	if err != nil {
		return "", ErrPathEscape
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", ErrPathEscape
	}
	if strings.ContainsAny(rel, `/\`) {
		return "", ErrPathEscape
	}
	return absCandidate, nil
}

// SafeStorage handles atomic temporary writes and collision-safe renames inside a save folder.
type SafeStorage struct {
	mu     sync.Mutex
	folder string
}

// NewSafeStorage creates a SafeStorage rooted at folder.
func NewSafeStorage(folder string) *SafeStorage {
	return &SafeStorage{folder: folder}
}

// CreateTemp creates a hidden/temporary partial file inside the save folder.
func (s *SafeStorage) CreateTemp() (*os.File, string, error) {
	if s.folder == "" {
		return nil, "", errors.New("save folder is not configured")
	}
	if err := os.MkdirAll(s.folder, 0o755); err != nil {
		return nil, "", fmt.Errorf("create save folder: %w", err)
	}
	f, err := os.CreateTemp(s.folder, ".nekodrop-taildrop-*.tmp")
	if err != nil {
		return nil, "", fmt.Errorf("create temp file: %w", err)
	}
	return f, f.Name(), nil
}

// CommitTemp atomically renames tempPath to a unique, sanitized destination inside the save folder.
// It returns the resulting basename written inside the save folder.
func (s *SafeStorage) CommitTemp(tempPath, rawName string) (string, error) {
	cleaned, err := SanitizeFilename(rawName)
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ext := filepath.Ext(cleaned)
	stem := strings.TrimSuffix(cleaned, ext)

	for i := 0; i < 10000; i++ {
		candidateName := cleaned
		if i > 0 {
			candidateName = fmt.Sprintf("%s (%d)%s", stem, i, ext)
		}
		destPath, err := ResolveInsideFolder(s.folder, candidateName)
		if err != nil {
			return "", err
		}
		if _, statErr := os.Stat(destPath); errors.Is(statErr, os.ErrNotExist) {
			if err := os.Rename(tempPath, destPath); err != nil {
				return "", fmt.Errorf("rename temp file: %w", err)
			}
			return candidateName, nil
		} else if statErr != nil {
			return "", fmt.Errorf("check destination: %w", statErr)
		}
	}
	return "", fmt.Errorf("too many filename collisions for %q", cleaned)
}
