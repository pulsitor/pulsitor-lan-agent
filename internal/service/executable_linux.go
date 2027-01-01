//go:build linux

package service

import (
	"fmt"
	"os/exec"
)

// InstalledExecutable asks systemd for the effective command, including drop-ins.
func InstalledExecutable() (string, error) {
	output, err := exec.Command("systemctl", "show", "--property=ExecStart", Name+".service").Output()
	if err != nil {
		return "", fmt.Errorf("querying systemd for %s: %w", Name, err)
	}

	return systemdExecutable(string(output))
}
