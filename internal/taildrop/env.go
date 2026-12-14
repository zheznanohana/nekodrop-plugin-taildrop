package taildrop

import (
	"fmt"
	"os"
	"path/filepath"
)

// PrepareAppContainerEnv overrides Windows user profile and Tailscale logging
// environment variables in-process to writable subdirectories inside dataDir,
// disables log uploads, and clears TS_AUTHKEY/TS_AUTH_KEY so host environment
// variables cannot leak an auth key into tsnet.
func PrepareAppContainerEnv(dataDir string) error {
	if dataDir == "" {
		return fmt.Errorf("data directory is required")
	}

	localAppData := filepath.Join(dataDir, "env", "localappdata")
	appData := filepath.Join(dataDir, "env", "appdata")
	homeDir := filepath.Join(dataDir, "env", "home")
	logsDir := filepath.Join(dataDir, "logs")
	tsnetDir := filepath.Join(dataDir, "tsnet")

	for _, dir := range []string{localAppData, appData, homeDir, logsDir, tsnetDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("prepare directory %s: %w", dir, err)
		}
	}

	envUpdates := map[string]string{
		"LOCALAPPDATA":         localAppData,
		"APPDATA":              appData,
		"USERPROFILE":          homeDir,
		"HOME":                 homeDir,
		"TS_LOGS_DIR":          logsDir,
		"TS_NO_LOGS_NO_SUPPORT": "true",
	}
	for k, v := range envUpdates {
		if err := os.Setenv(k, v); err != nil {
			return fmt.Errorf("set %s: %w", k, err)
		}
	}

	ClearAuthKeyEnv()
	return nil
}

// ClearAuthKeyEnv removes TS_AUTHKEY and TS_AUTH_KEY from the process environment.
func ClearAuthKeyEnv() {
	_ = os.Unsetenv("TS_AUTHKEY")
	_ = os.Unsetenv("TS_AUTH_KEY")
}
