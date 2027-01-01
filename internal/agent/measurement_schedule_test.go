package agent

import (
	"github.com/pulsitor/pulsitor-lan-agent/internal/config"
	"testing"
	"time"
)

func TestCloudTaskPollingHonoursFiveSecondInterval(t *testing.T) {
	now := time.Now()
	schedule := New(&config.Runtime{CheckInIntervalSeconds: 5}, now, 0)
	schedule.CompletedCheckIn(now)
	if schedule.CheckInDue(now.Add(4 * time.Second)) {
		t.Fatal("polling too early")
	}
	if !schedule.CheckInDue(now.Add(5 * time.Second)) {
		t.Fatal("cloud tasks delayed by the old 15-second floor")
	}
}
