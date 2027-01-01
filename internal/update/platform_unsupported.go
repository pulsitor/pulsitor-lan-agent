//go:build !linux && !darwin && !windows

package update

import "github.com/pulsitor/pulsitor-lan-agent/internal/service"

func platformCheck() error      { return service.ErrUnsupported }
func removeBackup(string) error { return service.ErrUnsupported }
