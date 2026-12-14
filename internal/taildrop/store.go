package taildrop

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"tailscale.com/ipn"
)

// appContainerStateStore implements ipn.StateStore using os.CreateTemp + os.Rename
// instead of Win32 ReplaceFileW (used by tailscale.com/atomicfile), because
// Windows AppContainer ACLs grant Modify|Synchronize without WRITE_DAC.
type appContainerStateStore struct {
	path  string
	mu    sync.RWMutex
	cache map[ipn.StateKey][]byte
}

func newAppContainerStateStore(path string) (*appContainerStateStore, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir %s: %w", dir, err)
	}

	bs, err := os.ReadFile(path)
	if err == nil && len(bs) == 0 {
		err = os.ErrNotExist
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if writeErr := writeFileAtomicNoReplace(path, []byte("{}")); writeErr != nil {
				return nil, writeErr
			}
			return &appContainerStateStore{
				path:  path,
				cache: make(map[ipn.StateKey][]byte),
			}, nil
		}
		return nil, err
	}

	cache := make(map[ipn.StateKey][]byte)
	if err := json.Unmarshal(bs, &cache); err != nil {
		return nil, fmt.Errorf("decode state file %s: %w", path, err)
	}
	return &appContainerStateStore{
		path:  path,
		cache: cache,
	}, nil
}

func (s *appContainerStateStore) String() string {
	return fmt.Sprintf("AppContainerStateStore(%q)", s.path)
}

func (s *appContainerStateStore) ReadState(id ipn.StateKey) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	bs, ok := s.cache[id]
	if !ok {
		return nil, ipn.ErrStateNotExist
	}
	return bytes.Clone(bs), nil
}

func (s *appContainerStateStore) WriteState(id ipn.StateKey, bs []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if bs == nil {
		if _, ok := s.cache[id]; !ok {
			return nil
		}
		delete(s.cache, id)
	} else {
		if existing, ok := s.cache[id]; ok && bytes.Equal(existing, bs) {
			return nil
		}
		s.cache[id] = bytes.Clone(bs)
	}

	encoded, err := json.MarshalIndent(s.cache, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomicNoReplace(s.path, encoded)
}

func writeFileAtomicNoReplace(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tailscaled.state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename state file: %w", err)
	}
	cleanup = false
	return nil
}
