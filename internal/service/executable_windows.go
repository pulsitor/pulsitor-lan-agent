//go:build windows

package service

import (
	"fmt"
	"syscall"
	"unsafe"
)

var queryServiceConfig = advapi32.NewProc("QueryServiceConfigW")

// InstalledExecutable returns the executable the service manager will start next.
func InstalledExecutable() (string, error) {
	if err := available(queryServiceConfig); err != nil {
		return "", err
	}

	manager, err := openManager()
	if err != nil {
		return "", err
	}
	defer closeServiceHandle.Call(manager)

	handle, err := open(manager)
	if err != nil {
		return "", err
	}
	defer closeServiceHandle.Call(handle)

	// QueryServiceConfigW returns up to 8 KiB including strings. Only the
	// prefix of QUERY_SERVICE_CONFIGW through lpBinaryPathName is needed.
	const maxConfigSize = 8192
	var config struct {
		serviceType, startType, errorControl uint32
		command                              *uint16
		_                                    [maxConfigSize]byte
	}
	var needed uint32
	if ok, _, errno := queryServiceConfig.Call(handle, uintptr(unsafe.Pointer(&config)), maxConfigSize, uintptr(unsafe.Pointer(&needed))); ok == 0 {
		return "", fmt.Errorf("reading the service configuration: %w", errno)
	}

	// CommandLineToArgvW returns the caller's own path for an empty command.
	if config.command == nil || *config.command == 0 {
		return "", fmt.Errorf("the service has no executable")
	}
	var count int32
	args, err := syscall.CommandLineToArgv(config.command, &count)
	if err != nil {
		return "", fmt.Errorf("reading the service command line: %w", err)
	}
	defer syscall.LocalFree(syscall.Handle(unsafe.Pointer(args)))
	if count < 1 || args[0][0] == 0 {
		return "", fmt.Errorf("the service has no executable")
	}

	return syscall.UTF16ToString(args[0][:]), nil
}
