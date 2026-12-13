package supervisor

import "time"

type workKind uint8

const (
	idle workKind = iota
	heartbeat
	inventory
)

type outcome uint8

const (
	terminal outcome = iota // includes authorization, trust and validation failures
	accepted
	transient
)

type deadline struct {
	interval                       time.Duration
	Next, LastAttempt, LastSuccess time.Time
	Failures                       int
	Exhausted                      bool
}

// windowsSchedule is an experimental single-owner policy for the serial
// supervisor loop. No timers or callbacks are started here. Each interval
// must be explicitly enabled. Neither source implies success for the other.
type windowsSchedule struct {
	heartbeat, inventory deadline
	retry                Options
	active               workKind
	blocked              bool
}

func (s *windowsSchedule) begin(now time.Time) workKind {
	if s.blocked || s.active != idle || now.IsZero() {
		return idle
	}
	for _, kind := range []workKind{heartbeat, inventory} {
		d := s.source(kind)
		if d.interval <= 0 || d.Exhausted || now.Before(d.Next) {
			continue
		}
		s.active = kind
		d.LastAttempt = now
		return kind
	}
	return idle
}

func (s *windowsSchedule) source(kind workKind) *deadline {
	if kind == heartbeat {
		return &s.heartbeat
	}
	return &s.inventory
}

// finish advances from completion so a wake-up cannot replay missed ticks.
// accepted requires a confirmed check-in or complete inventory receipt.
// A transient failure retries only its own lane, at most twice.
func (s *windowsSchedule) finish(now time.Time, result outcome, retryAfter time.Duration) {
	if s.active == idle {
		return
	}
	d := s.source(s.active)
	s.active = idle
	if now.Before(d.LastAttempt) || retryAfter < 0 {
		s.blocked = true
		return
	}
	switch result {
	case accepted:
		d.LastSuccess = now
		d.Failures = 0
		d.Next = now.Add(d.interval)
	case transient:
		d.Failures++
		if d.Failures >= 3 {
			d.Exhausted = true
			return
		}
		opts := normalizeOptions(s.retry)
		delay := NextDelay(false, d.Failures, opts)
		if delay <= 0 {
			s.blocked = true
			return
		}
		d.Next = now.Add(max(retryAfter, min(delay, opts.MaxRetryDelay)))
	default:
		s.blocked = true
	}
}
