package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRuntimeRequiresUniqueDeviceUUIDs(t *testing.T) {
	const uuid = "0194da2d-4400-7626-947b-690b2f3c4db0"
	target := Target{ID: uuid, IP: "192.168.1.10", IntervalSeconds: 15}
	config := Runtime{Targets: []Target{target}}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"", "41", strings.ToUpper(uuid), strings.ReplaceAll(uuid, "-", ""), uuid[:35] + "z", uuid} {
		config.Targets = []Target{target, {ID: id, IP: "192.168.1.20", IntervalSeconds: 60}}
		if err := config.Validate(); err == nil {
			t.Errorf("accepted invalid or duplicate ID %q", id)
		}
	}
}

func TestLoadKeepsIdentityAndReplacesNumericTargetCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	legacy := `{"server":"https://example.test","identity":{"agent_code":"test","agent_secret":"secret"},"runtime":{"targets":[{"id":41,"ip":"192.168.1.10","interval_seconds":15}]}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	state, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if state.Runtime != nil || state.Server != "https://example.test" || state.Identity.Code != "test" || state.Identity.Secret != "secret" {
		t.Fatal("expected to discard only the old schedule")
	}

	state.Runtime = &Runtime{Targets: []Target{
		{ID: "0194da2d-4400-7626-947b-690b2f3c4db0", IP: "192.168.1.10", IntervalSeconds: 15},
	}}
	if err := Save(path, state); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Runtime.Equal(state.Runtime) || *loaded.Identity != *state.Identity || loaded.Server != state.Server {
		t.Fatal("the UUID schedule or agent identity changed on restart")
	}
}

func TestSaveReplacesIdentityWithoutPartialReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	state := &State{Identity: &Identity{Code: "test", Secret: "permanent-secret"}}
	if err := Save(path, state); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		for {
			select {
			case <-done:
				result <- nil
				return
			default:
				loaded, err := Load(path)
				if err != nil {
					result <- err
					return
				}
				if loaded.Identity == nil || loaded.Identity.Secret != state.Identity.Secret {
					result <- os.ErrInvalid
					return
				}
			}
		}
	}()
	for i := 0; i < 40; i++ {
		update := &State{Identity: state.Identity, Runtime: &Runtime{CheckInIntervalSeconds: i + 15}}
		if err := Save(path, update); err != nil {
			close(done)
			<-result
			t.Fatal(err)
		}
	}
	close(done)
	if err := <-result; err != nil {
		t.Fatalf("reader saw a partial identity: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("secret permissions: %v", info.Mode())
	}
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".identity-*"))
	if err != nil || len(leftovers) > 0 {
		t.Fatalf("temporary secrets left behind: %v (%v)", leftovers, err)
	}
}

func TestFailedRenameLeavesDestinationUntouchedAndCleansTemporarySecret(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "identity.json")
	if err := os.Mkdir(destination, 0700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(destination, "existing")
	if err := os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	err := Save(destination, &State{Identity: &Identity{Code: "test", Secret: "secret"}})
	if err == nil {
		t.Fatal("expected rename to fail")
	}
	contents, err := os.ReadFile(sentinel)
	if err != nil || string(contents) != "keep" {
		t.Fatal("failed save damaged destination")
	}
	leftovers, err := filepath.Glob(filepath.Join(directory, ".identity-*"))
	if err != nil || len(leftovers) > 0 {
		t.Fatalf("temporary secrets left behind: %v (%v)", leftovers, err)
	}
}

// An enrollment token is good once, so the agent must find out that it cannot store an
// identity before it trades the token for one.
func TestEnsureWritableAcceptsAPathItCanCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "deeper", "identity.json")

	if err := EnsureWritable(path); err != nil {
		t.Fatalf("ensure: %v", err)
	}

	if _, err := os.Stat(filepath.Dir(path)); err != nil {
		t.Fatalf("the directory was not created: %v", err)
	}

	// The check must leave nothing behind for the real write to trip over.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}

	if len(entries) != 0 {
		t.Fatalf("the writability probe left %d file(s) behind", len(entries))
	}
}

func TestEnsureWritableRefusesADirectoryItCannotWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere, so there is nothing to refuse")
	}

	directory := filepath.Join(t.TempDir(), "readonly")

	if err := os.Mkdir(directory, 0o500); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	err := EnsureWritable(filepath.Join(directory, "identity.json"))
	if err == nil {
		t.Fatal("a read-only directory was accepted")
	}

	// The operator has two ways out and the message has to name them, or an
	// unprivileged first run is just "permission denied" and a guess.
	if !strings.Contains(err.Error(), "sudo") || !strings.Contains(err.Error(), "--state") {
		t.Fatalf("the error does not say how to fix it: %v", err)
	}
}
