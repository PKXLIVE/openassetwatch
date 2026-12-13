package supervisor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsScheduledRestart(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	opt := Options{ScheduledHeartbeat: true, SoftwareAsset: "ws-example", StatusPath: filepath.Join(t.TempDir(), "status"), Now: func() time.Time { return now }}
	var calls []bool
	task := func(ctx context.Context, software bool) Delivery {
		calls = append(calls, software)
		return Delivery{Accepted: true, Observed: now, Receipt: "receipt"}
	}
	cycle := WindowsCycle(opt, "binding", task)
	ctx := context.Background()
	cycle(ctx)
	cycle(ctx)
	if len(calls) != 2 || calls[0] || !calls[1] {
		t.Fatal("expected check-in then inventory")
	}
	cycle = WindowsCycle(opt, "binding", task)
	if r := cycle(ctx); !r.NextRun.Equal(now.Add(5*time.Minute)) || len(calls) != 2 {
		t.Fatal("restart replay")
	}
	now = now.Add(time.Hour)
	cycle(ctx)
	if len(calls) != 3 || calls[2] {
		t.Fatal("heartbeat triggered collection")
	}
	if r := WindowsCycle(opt, "another site", task)(ctx); !r.Halt || len(calls) != 3 {
		t.Fatal("identity changed")
	}
}

func TestWindowsScheduledFailureRecovery(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	for _, failure := range []string{"denied", "retry", "future"} {
		t.Run(failure, func(t *testing.T) {
			o := Options{ScheduledHeartbeat: true, SoftwareAsset: "ws-example", StatusPath: filepath.Join(t.TempDir(), "state"), Now: func() time.Time { return now }}
			count := 0
			task := func(ctx context.Context, inventory bool) Delivery {
				count++
				if !inventory {
					return Delivery{Accepted: true}
				}
				switch failure {
				case "retry":
					return Delivery{Retry: true}
				case "future":
					return Delivery{Accepted: true, Observed: now.Add(time.Hour), Receipt: "receipt"}
				default:
					return Delivery{}
				}
			}
			cycle := WindowsCycle(o, "binding", task)
			ctx := context.Background()
			cycle(ctx)
			if r := cycle(ctx); r.OK || r.Halt != (failure != "retry") {
				t.Fatal("unexpected result", r)
			}
			if r := WindowsCycle(o, "binding", task)(ctx); !r.Halt || count != 2 {
				t.Fatal("unconfirmed inventory restarted")
			}
		})
	}
}
func TestWindowsScheduledHeartbeatOnly(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	o := Options{ScheduledHeartbeat: true, StatusPath: filepath.Join(t.TempDir(), "state"), Now: func() time.Time { return now }}
	count := 0
	cycle := WindowsCycle(o, "binding", func(ctx context.Context, inventory bool) Delivery {
		if inventory {
			t.Fatal("inventory without explicit grant")
		}
		count++
		if count == 1 {
			return Delivery{Retry: true, RetryAfter: time.Hour}
		}
		return Delivery{Accepted: true}
	})
	ctx := context.Background()
	if r := cycle(ctx); r.OK || !r.NextRun.Equal(now.Add(time.Hour)) {
		t.Fatal("retry-after lost")
	}
	now = now.Add(15 * time.Minute)
	cycle(ctx)
	if count != 1 {
		t.Fatal("premature retry")
	}
	now = now.Add(45 * time.Minute)
	if r := cycle(ctx); !r.OK || count != 2 {
		t.Fatal("recovery failed")
	}
	now = now.Add(3 * 24 * time.Hour)
	if r := cycle(ctx); !r.OK || count != 3 {
		t.Fatal("missed wake")
	}
}

func TestWindowsScheduledIdleRestartStatus(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	prior := formatTime(now)
	timers := newTimerRecorder()
	o := Options{ScheduledHeartbeat: true, StatusPath: filepath.Join(t.TempDir(), "state"), Now: func() time.Time { return now }, NewTimer: timers.NewTimer}
	sent := 0
	send := func(context.Context, bool) Delivery { sent++; return Delivery{Accepted: true} }
	WindowsCycle(o, "tenant", send)(context.Background())
	now = now.Add(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- New(o, WindowsCycle(o, "tenant", send), nil).Run(ctx) }()
	delay := timers.waitForDelay(t, 0)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(o.StatusPath)
	var status Status
	if err != nil || json.Unmarshal(data, &status) != nil {
		t.Fatal("status missing")
	}
	if sent != 1 || delay != 4*time.Minute || status.LastAttemptAt != prior || status.LastSuccessfulAt != prior {
		t.Fatalf("unexpected idle restart: %d %v %+v", sent, delay, status)
	}
}
