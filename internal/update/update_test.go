package update

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/pulsitor/pulsitor-lan-agent/internal/service"
)

// The test executable doubles as a release binary for the version probe.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println("v1.0.3")
		return
	}
	os.Exit(m.Run())
}

func TestVerifyVersion(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyVersion(t.Context(), path, "v1.0.3"); err != nil {
		t.Fatal(err)
	}
	if err := verifyVersion(t.Context(), path, "v1.0.4"); err == nil {
		t.Fatal("accepted a binary with the wrong stamp")
	}
	if err := verifyVersion(t.Context(), filepath.Join(t.TempDir(), "missing"), "v1.0.3"); err == nil {
		t.Fatal("accepted an unusable executable")
	}
}

type installation struct {
	updater
	path   string
	state  service.Status
	events []string
}

func newInstallation(t *testing.T) *installation {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	i := &installation{
		path:  filepath.Join(dir, "installed agent"),
		state: service.Status{Installed: true, Running: true},
	}
	if err := os.WriteFile(i.path, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	i.configured = func() (string, error) { return i.path, nil }
	i.query = func() (service.Status, error) { return i.state, nil }
	i.download = func(_ context.Context, current, dir string) (string, string, error) {
		i.events = append(i.events, "download")
		path := filepath.Join(dir, "candidate")
		return path, "v1.0.3", os.WriteFile(path, []byte("new"), 0o755)
	}
	i.verify = func(_ context.Context, path, tag string) error {
		i.events = append(i.events, "verify")
		if tag != "v1.0.3" || contents(t, path) != "new" {
			t.Fatalf("unexpected candidate %s, %s", path, tag)
		}
		return nil
	}
	i.stop = func() error {
		i.events = append(i.events, "stop "+contents(t, i.path))
		i.state.Running = false
		return nil
	}
	i.start = func() error {
		i.events = append(i.events, "start "+contents(t, i.path))
		i.state.Running = true
		return nil
	}
	return i
}

func contents(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (i *installation) check(t *testing.T, binary, events string) {
	t.Helper()
	if got := contents(t, i.path); got != binary {
		t.Errorf("installed binary = %q, want %q", got, binary)
	}
	if got := strings.Join(i.events, ", "); got != events {
		t.Errorf("events = %q, want %q", got, events)
	}
	if files, err := os.ReadDir(filepath.Dir(i.path)); err != nil || len(files) != 1 {
		t.Errorf("unexpected files after update: %v, %v", files, err)
	}
}

func TestUpdateService(t *testing.T) {
	for _, tc := range []struct {
		name            string
		state           service.Status
		events, message string
	}{
		{"running", service.Status{Installed: true, Running: true}, "download, verify, stop old, start new", "restarted"},
		{"stopped", service.Status{Installed: true, Detail: "inactive"}, "download, verify", "remains stopped"},
		{"standalone", service.Status{}, "download, verify", "manually"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				i := newInstallation(t)
				i.state = tc.state
				var output bytes.Buffer
				if err := i.run(t.Context(), i.path, "v1.0.2", &output); err != nil {
					t.Fatal(err)
				}
				i.check(t, "new", tc.events)
				if !strings.Contains(output.String(), tc.message) || i.state != tc.state {
					t.Fatalf("service state = %+v, output = %q", i.state, output.String())
				}
			})
		})
	}
}

func TestUpdateLeavesOriginalUntouched(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*installation)
		events string
	}{
		{"current", func(i *installation) {
			i.download = func(context.Context, string, string) (string, string, error) {
				return "", "v1.0.2", nil
			}
		}, ""},
		{"wrong path", func(i *installation) {
			i.configured = func() (string, error) { return filepath.Dir(i.path), nil }
		}, ""},
		{"pending start", func(i *installation) {
			i.state = service.Status{Installed: true, Detail: "START_PENDING"}
		}, ""},
		{"download failure", func(i *installation) {
			i.download = func(context.Context, string, string) (string, string, error) {
				return "", "", errors.New("checksum failed")
			}
		}, ""},
		{"bad stamp", func(i *installation) {
			i.verify = func(context.Context, string, string) error { return errors.New("wrong version") }
		}, "download"},
		{"concurrent stop", func(i *installation) {
			i.verify = func(context.Context, string, string) error {
				i.state.Running = false
				return nil
			}
		}, "download"},
		{"stop failed", func(i *installation) {
			i.stop = func() error { return errors.New("stop failed") }
		}, "download, verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := newInstallation(t)
			tc.change(i)
			err := i.run(t.Context(), i.path, "v1.0.2", io.Discard)
			if (err == nil) != (tc.name == "current") {
				t.Fatalf("unexpected result: %v", err)
			}
			i.check(t, "old", tc.events)
		})
	}
}

func TestUpdateDoesNotRemoveAnotherUpdatesDirectory(t *testing.T) {
	i := newInstallation(t)
	stage := i.path + ".update"
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := i.run(t.Context(), i.path, "v1.0.2", io.Discard); err == nil {
		t.Fatal("allowed concurrent update")
	}
	if _, err := os.Stat(stage); err != nil || len(i.events) != 0 {
		t.Fatalf("interfered with existing update: %v, %v", err, i.events)
	}
}

func TestRollbackAfterFailedStart(t *testing.T) {
	for _, failure := range []string{"start error", "early crash", "startup timeout", "rollback start failed"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				i := newInstallation(t)
				if failure == "early crash" {
					i.query = func() (service.Status, error) {
						state := i.state
						if contents(t, i.path) == "new" {
							i.state.Running = false
						}
						return state, nil
					}
				}
				start := i.start
				i.start = func() error {
					if err := start(); err != nil {
						return err
					}
					if contents(t, i.path) == "old" {
						if failure == "rollback start failed" {
							return errors.New("also failed")
						}
						return nil
					}
					switch failure {
					case "early crash":
						return nil
					case "startup timeout":
						i.state.Running = false
					default:
						return errors.New("start failed")
					}
					return nil
				}
				err := i.run(t.Context(), i.path, "v1.0.2", io.Discard)
				if err == nil || !strings.Contains(err.Error(), "previous binary restored") {
					t.Fatalf("missing rollback report: %v", err)
				}
				if strings.Contains(err.Error(), "also failed") != (failure == "rollback start failed") {
					t.Fatalf("incorrect recovery status: %v", err)
				}
				i.check(t, "old", "download, verify, stop old, start new, stop new, start old")
			})
		})
	}
}

func TestFailedReplacementRestartsOriginal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := newInstallation(t)
		if err := i.replace(i.path, i.path+".missing", true); err == nil {
			t.Fatal("installed a missing file")
		}
		i.check(t, "old", "stop old, start old")
	})
}

func TestStopErrorAfterServiceStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := newInstallation(t)
		failure := errors.New("stop interrupted")
		i.stop = func() error {
			i.state = service.Status{Installed: true, Detail: "STOPPED"}
			return failure
		}
		if err := i.run(t.Context(), i.path, "v1.0.2", io.Discard); !errors.Is(err, failure) {
			t.Fatalf("lost stop error: %v", err)
		}
		i.check(t, "old", "download, verify, start old")
	})
}
