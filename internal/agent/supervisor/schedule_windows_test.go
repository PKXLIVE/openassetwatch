package supervisor

import (
	"testing"
	"time"
)

func TestWindowsSchedule(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	var s windowsSchedule
	if s.begin(now) != idle {
		t.Fatal("enabled by default")
	}
	s.heartbeat.interval = 5 * time.Minute
	if s.begin(now) != heartbeat || s.begin(now) != idle {
		t.Fatal("heartbeat or overlap")
	}
	s.finish(now, accepted, 0)
	if s.begin(now) != idle {
		t.Fatal("unapproved inventory")
	}
	s.inventory.interval = 24 * time.Hour
	if s.begin(now) != inventory {
		t.Fatal("first inventory")
	}
	s.finish(now, accepted, 0)
	for i := 1; i <= 3; i++ {
		tick := now.Add(time.Duration(i) * 5 * time.Minute)
		if s.begin(tick) != heartbeat {
			t.Fatal("heartbeat due")
		}
		s.finish(tick, accepted, 0)
		if s.begin(tick) != idle || !s.inventory.LastSuccess.Equal(now) {
			t.Fatal("heartbeat refreshed inventory")
		}
	}
	wake := now.Add(4 * 24 * time.Hour)
	for _, want := range []workKind{heartbeat, inventory, idle} {
		if s.begin(wake) != want {
			t.Fatal("catch-up", want)
		}
		if want != idle {
			s.finish(wake, accepted, 0)
		}
	}
}

func TestWindowsScheduleFailure(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	s := windowsSchedule{retry: Options{RetryBase: time.Minute, MaxRetryDelay: 4 * time.Minute, Jitter: time.Second, RandomInt63n: func(int64) int64 { return int64(time.Second) }}}
	s.heartbeat.interval = 5 * time.Minute
	s.inventory.interval = 24 * time.Hour
	if s.begin(now) != heartbeat {
		t.Fatal("heartbeat")
	}
	s.finish(now, accepted, 0)
	if s.begin(now) != inventory {
		t.Fatal("inventory")
	}
	s.finish(now, transient, 6*time.Minute)
	if s.begin(now.Add(4*time.Minute)) != idle || s.begin(now.Add(5*time.Minute)) != heartbeat {
		t.Fatal("retry-after isolation")
	}
	s.finish(now.Add(5*time.Minute), accepted, 0)
	tick := now.Add(6 * time.Minute)
	if s.begin(tick) != inventory {
		t.Fatal("retry")
	}
	s.finish(tick, transient, 0)
	if s.begin(tick.Add(2*time.Minute)) != idle || s.begin(tick.Add(2*time.Minute+time.Second)) != inventory {
		t.Fatal("backoff")
	}
	s.finish(tick.Add(2*time.Minute+time.Second), transient, 0)
	if !s.inventory.Exhausted || !s.inventory.LastSuccess.IsZero() {
		t.Fatal("exhaustion")
	}
	if s.begin(now.Add(time.Hour)) != heartbeat {
		t.Fatal("heartbeat continues")
	}
	s.finish(now.Add(time.Hour), terminal, 0)
	if !s.blocked || s.begin(now.Add(2*time.Hour)) != idle {
		t.Fatal("trust failure must stop both")
	}
}
