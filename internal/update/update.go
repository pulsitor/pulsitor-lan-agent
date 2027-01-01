// Package update replaces the agent in place without rewriting the service
// definition, reading its credentials or repeating enrollment.
package update

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/pulsitor/pulsitor-lan-agent/internal/service"
)

// Run updates the invoked binary. An installed service must point at this
// exact path. A separate download must never restart an unrelated installation.
func Run(ctx context.Context, current string, out io.Writer) error {
	executable, err := service.Executable()
	if err != nil {
		return err
	}
	u := updater{
		download: Download,
		verify:   verifyVersion,
		configured: func() (string, error) {
			if err := platformCheck(); err != nil {
				return "", err
			}
			return service.InstalledExecutable()
		},
		query: service.Query,
		stop:  service.Stop,
		start: service.Start,
	}
	return u.run(ctx, executable, current, out)
}

// Keep the real file operations in tests, substituting only processes and the
// release source. In particular a failed service start exercises real rollback.
type updater struct {
	download    func(context.Context, string, string) (string, string, error)
	verify      func(context.Context, string, string) error
	configured  func() (string, error)
	query       func() (service.Status, error)
	stop, start func() error
}

func (u updater) run(ctx context.Context, executable, current string, out io.Writer) error {
	before, err := u.inspect(executable)
	if err != nil {
		return err
	}
	// An exclusive directory both serializes updates and keeps the download
	// on the same filesystem as the installed binary for the final rename.
	stage := executable + ".update"
	if err := os.Mkdir(stage, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists; check for another update before removing it", stage)
		}
		return fmt.Errorf("creating update directory: %w", err)
	}
	defer os.RemoveAll(stage)

	fmt.Fprintf(out, "Checking for updates (installed %s)\n", current)
	candidate, latest, err := u.download(ctx, current, stage)
	if err != nil {
		return err
	}
	if candidate == "" {
		fmt.Fprintf(out, "No update needed (latest release %s)\n", latest)
		return nil
	}
	if err := u.verify(ctx, candidate, latest); err != nil {
		return err
	}

	// The operator could have stopped or reconfigured the service during
	// the download. Never start a service that was deliberately left stopped.
	now, err := u.inspect(executable)
	if err != nil {
		return err
	}
	if now.Installed != before.Installed || now.Running != before.Running {
		return fmt.Errorf("service state changed during download; run update again")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Once we stop the service, complete the switch or rollback even if the
	// user interrupts the command. No network operations beyond this point.
	fmt.Fprintf(out, "Verified %s, updating %s\n", latest, executable)
	if err := u.replace(executable, candidate, now.Running); err != nil {
		return err
	}
	fmt.Fprintf(out, "Updated %s from %s to %s\n", service.Name, current, latest)
	switch {
	case now.Running:
		fmt.Fprintln(out, "Service restarted and running")
	case now.Installed:
		fmt.Fprintln(out, "Service remains stopped")
	default:
		fmt.Fprintln(out, "Restart any manually started agents to use the new version")
	}
	return nil
}

func (u updater) inspect(executable string) (service.Status, error) {
	status, err := u.query()
	if err != nil || !status.Installed {
		return status, err
	}
	configured, err := u.configured()
	if err != nil {
		return status, err
	}
	if !status.Running && !status.Stopped() {
		return status, fmt.Errorf("cannot update while service state is %q; retry when running or stopped", status.Detail)
	}
	path, err := filepath.EvalSymlinks(configured)
	if err != nil {
		return status, fmt.Errorf("resolving service executable: %w", err)
	}
	// A hard link is a different installation: replacing it by rename would
	// leave the service pointing at the old binary.
	if path != executable && !(runtime.GOOS == "windows" && strings.EqualFold(path, executable)) {
		return status, fmt.Errorf("run update using the installed service binary at %s", configured)
	}
	return status, nil
}

// Run only after checksum verification. This also catches an executable built
// for the wrong architecture or stamped with a different tag before downtime.
func verifyVersion(ctx context.Context, path, want string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return fmt.Errorf("checking downloaded binary version: %w", err)
	}
	if got := strings.TrimSpace(string(output)); got != want {
		return fmt.Errorf("downloaded binary reports %q, expected %q", got, want)
	}
	return nil
}

func (u updater) replace(executable, candidate string, running bool) error {
	if running {
		if err := u.stop(); err != nil {
			// A supervisor may have accepted the stop even when the
			// command reporting its result was interrupted.
			failure := fmt.Errorf("stopping service before update: %w", err)
			status, queryErr := u.query()
			if queryErr != nil {
				return errors.Join(failure, queryErr)
			}
			return u.resume(status.Stopped(), failure)
		}
	}

	// On Unix a hard link preserves the original and the rename below is
	// atomic. Windows won't overwrite our mapped image but lets us rename
	// it out of the way. Keep backups outside the directory cleaned on exit.
	backup := executable + ".old-" + rand.Text()
	save := os.Link
	if runtime.GOOS == "windows" {
		save = os.Rename
	}
	if err := save(executable, backup); err != nil {
		return u.resume(running, fmt.Errorf("backing up installed binary: %w", err))
	}
	if err := os.Rename(candidate, executable); err != nil {
		failure := fmt.Errorf("installing update: %w", err)
		if runtime.GOOS == "windows" {
			return u.restore(backup, executable, running, failure)
		}
		return u.resume(running, errors.Join(failure, removeBackup(backup)))
	}

	if running {
		if err := u.startAndWait(); err != nil {
			failure := fmt.Errorf("starting updated service: %w", err)
			if stopErr := u.stop(); stopErr != nil {
				failure = errors.Join(failure, fmt.Errorf("could not stop updated service, check the running version: %w", stopErr))
			}
			return u.restore(backup, executable, true, failure)
		}
	}
	if err := removeBackup(backup); err != nil {
		return fmt.Errorf("update installed but could not remove %s: %w", backup, err)
	}
	return nil
}

func (u updater) restore(backup, executable string, running bool, failure error) error {
	err := os.Rename(backup, executable)
	// Windows may report STOPPED just before releasing the process image.
	if runtime.GOOS == "windows" && err != nil {
		deadline := time.Now().Add(3 * time.Second)
		for err != nil && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			err = os.Rename(backup, executable)
		}
	}
	if err != nil {
		return errors.Join(failure, fmt.Errorf("rollback failed, original binary retained at %s: %w", backup, err))
	}
	return u.resume(running, fmt.Errorf("%w (previous binary restored)", failure))
}

func (u updater) resume(running bool, failure error) error {
	if running {
		if err := u.startAndWait(); err != nil {
			return errors.Join(failure, fmt.Errorf("restarting previous service: %w", err))
		}
	}
	return failure
}

// Starting a service is asynchronous. Require it to stay running through
// startup, not just for the first status query before it loads its identity.
func (u updater) startAndWait() error {
	if err := u.start(); err != nil {
		return err
	}
	deadline := time.Now().Add(20 * time.Second)
	var runningSince time.Time
	for {
		status, err := u.query()
		if err != nil {
			return err
		}
		if status.Running {
			if runningSince.IsZero() {
				runningSince = time.Now()
			} else if time.Since(runningSince) >= 2*time.Second {
				return nil
			}
		} else if !runningSince.IsZero() || !status.Installed || time.Now().After(deadline) {
			return fmt.Errorf("service failed to stay running: %s", status)
		}
		time.Sleep(250 * time.Millisecond)
	}
}
