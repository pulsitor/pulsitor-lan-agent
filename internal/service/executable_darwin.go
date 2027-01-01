//go:build darwin

package service

import "os"

// InstalledExecutable reads the definition launchd will load on the next start.
func InstalledExecutable() (string, error) {
	raw, err := os.ReadFile(plistPath)
	if err != nil {
		return "", err
	}

	return launchdExecutable(raw)
}
