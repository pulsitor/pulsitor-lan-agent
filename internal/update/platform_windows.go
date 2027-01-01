//go:build windows

package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

func platformCheck() error {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("opening the process token: %w", err)
	}
	defer token.Close()

	var elevated, size uint32
	if err := syscall.GetTokenInformation(token, syscall.TokenElevation, (*byte)(unsafe.Pointer(&elevated)), uint32(unsafe.Sizeof(elevated)), &size); err != nil {
		return fmt.Errorf("checking administrator privileges: %w", err)
	}
	if elevated == 0 {
		return fmt.Errorf("updating the agent requires administrator rights, run from an elevated prompt")
	}
	return nil
}

// The updater can rename its own image, but Windows may keep it mapped until
// this process exits. Only schedule deletion of the unique, obsolete backup.
func removeBackup(path string) error {
	const (
		sharingViolation syscall.Errno = 32
		userMappedFile   syscall.Errno = 1224
		delayUntilReboot               = 0x4
	)
	err := os.Remove(path)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if !errors.Is(err, syscall.ERROR_ACCESS_DENIED) && !errors.Is(err, sharingViolation) && !errors.Is(err, userMappedFile) {
		return err
	}

	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	kernel := syscall.NewLazyDLL(filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll"))
	moveFile := kernel.NewProc("MoveFileExW")
	if err := moveFile.Find(); err != nil {
		return err
	}
	if ok, _, errno := moveFile.Call(uintptr(unsafe.Pointer(name)), 0, delayUntilReboot); ok == 0 {
		return fmt.Errorf("scheduling removal of %s at the next reboot: %w", path, errno)
	}
	return nil
}
