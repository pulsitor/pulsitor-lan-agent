//go:build windows

package update

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/pulsitor/pulsitor-lan-agent/internal/service"
)

// Keep a real Windows image mapped throughout the swap and rollback. Running a
// disposable copy avoids touching a service or registering a reboot operation.
func TestWindowsSwapRunningExecutable(t *testing.T) {
	const child = "PULSITOR_TEST_HOLD_IMAGE"
	if os.Getenv(child) == "1" {
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
		return
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "installed agent.exe")
	staged := filepath.Join(dir, "new.exe")
	source, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-test.run=^TestWindowsSwapRunningExecutable$")
	cmd.Env = append(os.Environ(), child+"=1")
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		input.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()

	rejected := errors.New("simulated failure starting the new service")
	starts := 0
	u := updater{
		stop: func() error { return nil },
		start: func() error {
			starts++
			if starts == 1 {
				if data, err := os.ReadFile(path); err != nil || string(data) != "new" {
					t.Fatal("expected the new binary before the first start")
				}
				return rejected
			}

			restored, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(original, restored) {
				t.Fatal("expected the original binary before the second start")
			}
			return nil
		},
		query: func() (service.Status, error) {
			return service.Status{Installed: true, Running: true}, nil
		},
	}
	if err := u.replace(path, staged, true); !errors.Is(err, rejected) || starts != 2 {
		t.Fatalf("expected rollback after one rejected start, got %d starts and %v", starts, err)
	}
}
