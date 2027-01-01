package config

import (
	"github.com/pulsitor/pulsitor-lan-agent/internal/measurement"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMeasurementCredentialsNeverPersist(t *testing.T) {
	task := measurement.Task{RunID: "11111111-1111-4111-8111-111111111111", Kind: "http", URL: "http://localhost", Method: "GET", AuthType: "basic", Username: "user", Password: "internal-password", TimeoutSeconds: 5, ExpiresAt: time.Now().Add(time.Minute)}
	state := &State{Identity: &Identity{Code: "agent", Secret: "agent-secret"}, Runtime: &Runtime{Checks: []measurement.Task{task}}}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := Save(path, state); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "internal-password") || strings.Contains(string(raw), "checks") {
		t.Fatal("ephemeral credentials persisted")
	}
	if len(state.Runtime.Checks) != 1 {
		t.Fatal("saving mutated live tasks")
	}
}
