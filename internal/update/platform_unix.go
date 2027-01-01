//go:build linux || darwin

package update

import (
	"fmt"
	"os"
)

func platformCheck() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("updating the agent needs root; re-run under sudo")
	}

	return nil
}

func removeBackup(path string) error {
	return os.Remove(path)
}
