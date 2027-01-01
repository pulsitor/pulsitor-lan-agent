package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/pulsitor/pulsitor-lan-agent/internal/config"
	"github.com/pulsitor/pulsitor-lan-agent/internal/discover"
	"github.com/pulsitor/pulsitor-lan-agent/internal/report"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

type contractTransport func(*http.Request) (*http.Response, error)

func (f contractTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Opt-in cross-repository test. PHP hosts the actual Laravel kernel and supplies an
// ephemeral identity. Normal go test runs skip only this external integration fixture.
func TestCloudContract(t *testing.T) {
	filename := os.Getenv("PULSITOR_CONTRACT_FILE")
	if filename == "" {
		t.Skip("run from Pulsitor AgentWebsiteRoundTripTest")
	}
	raw, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	input := struct {
		Server string `json:"server"`
		Code   string `json:"code"`
		Secret string `json:"secret"`
		Ready  string `json:"ready"`
	}{}
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) <= 2 {
			w.WriteHeader(503)
			fmt.Fprint(w, "unavailable")
			return
		}
		fmt.Fprint(w, "healthy")
	}))
	defer target.Close()
	if err := os.WriteFile(input.Ready, []byte(target.URL), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	client := report.New(input.Server, "contract-test")
	client.HTTP.Transport = contractTransport(func(req *http.Request) (*http.Response, error) {
		response, err := http.DefaultTransport.RoundTrip(req)
		if err == nil && response.Header.Get("X-Contract-Done") == "true" {
			go func() { time.Sleep(100 * time.Millisecond); cancel() }()
		}
		return response, err
	})
	runner := Live(client, t.TempDir()+"/state.json")
	runner.Network = Network{
		Discover:   func([]string, time.Duration) (discover.Result, error) { return discover.Result{}, nil },
		Probe:      func([]net.IP, time.Duration) ([]net.IP, error) { return nil, nil },
		Neighbours: func() []discover.Neighbor { return nil },
	}
	// Waiting and discovery are irrelevant here; PHP owns the test schedule.
	runner.Clock.Sleep = func(d time.Duration) { time.Sleep(min(d, 50*time.Millisecond)) }
	runner.Backoff = func(int) time.Duration { return 0 }
	state := &config.State{Identity: &config.Identity{Code: input.Code, Secret: input.Secret}}
	if err := runner.Run(ctx, state, false); err != nil {
		t.Fatal(err)
	}
	if hits.Load() < 3 {
		t.Fatalf("only %d target requests", hits.Load())
	}
}
