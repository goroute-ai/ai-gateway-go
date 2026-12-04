package health

import (
	"fmt"
	"testing"
	"time"
)

func TestMonitorReportEvictionSoak(t *testing.T) {
	mon := NewMonitor(nil, nil, nil, time.Minute, time.Second)
	now := time.Now().UTC()
	for i := 0; i < 5000; i++ {
		id := fmt.Sprintf("dep-%05d", i)
		mon.reports[id] = &DeploymentHealthReport{
			DeploymentID:  id,
			Status:        StateUnhealthy,
			LastCheckedAt: now.Add(-time.Hour),
		}
	}
	mon.reports["dep-active"] = &DeploymentHealthReport{
		DeploymentID:  "dep-active",
		Status:        StateHealthy,
		LastCheckedAt: now,
	}

	removed := mon.PruneStale(15 * time.Minute)
	if removed != 5000 {
		t.Fatalf("PruneStale removed %d reports, want 5000", removed)
	}
	if got := len(mon.GetReports()); got != 1 {
		t.Fatalf("after prune got %d reports, want 1 active report", got)
	}

	mon.EvictDeployment("dep-active")
	if got := len(mon.GetReports()); got != 0 {
		t.Fatalf("after EvictDeployment got %d reports, want 0", got)
	}
}
