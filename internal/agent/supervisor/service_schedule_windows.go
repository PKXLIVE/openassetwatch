package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Delivery is produced only after validating the bound hub response.
type Delivery struct {
	Accepted, Retry bool
	RetryAfter      time.Duration
	Observed        time.Time
	Receipt         string
}

// No payload or credential is persisted. Interrupted submissions need
// reconciliation before recovery because their acceptance is unknown.
type checkpoint struct {
	Binding             string
	Heartbeat, Software deadline
	Pending             workKind
	Blocked             bool
	LastComplete        time.Time
	Receipt             string
}

// WindowsCycle is called serially by Run. The caller explicitly opts in.
// Inventory retries reuse the same observation in the calling process.
func WindowsCycle(o Options, binding string, send func(context.Context, bool) Delivery) CycleFunc {
	o = normalizeOptions(o)
	path := o.StatusPath + ".schedule"
	state := checkpoint{Binding: binding}
	var initialized bool
	halt := CycleResult{Halt: true, ErrorCategory: "manual-recovery", ErrorMessage: "verify scheduled operation state"}
	return func(ctx context.Context) CycleResult {
		if !o.ScheduledHeartbeat || o.StatusPath == "" || binding == "" || send == nil {
			return halt
		}
		now := o.Now().UTC()
		if !initialized {
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return halt
			}
			data, err := os.ReadFile(path)
			if err == nil {
				var prior checkpoint
				if len(data) > 8192 || json.Unmarshal(data, &prior) != nil || prior.Binding != binding || prior.Pending != idle || prior.Software.Failures > 0 && !prior.Software.Exhausted {
					return halt
				}
				state = prior
			} else if !errors.Is(err, os.ErrNotExist) {
				return halt
			}
			initialized = true
		}
		if state.Blocked || state.LastComplete.After(now) {
			return halt
		}
		s := windowsSchedule{heartbeat: state.Heartbeat, inventory: state.Software, retry: o}
		s.heartbeat.interval = 5 * time.Minute
		if o.SoftwareAsset != "" {
			s.inventory.interval = 24 * time.Hour
		}
		if s.heartbeat.LastAttempt.After(now) || s.inventory.LastAttempt.After(now) {
			return halt
		}
		// Require an authenticated check-in before any new inventory.
		if s.heartbeat.LastSuccess.IsZero() || s.heartbeat.Failures != 0 {
			s.inventory.interval = 0
		}
		kind := s.begin(now)
		if kind != idle {
			state.Pending = kind
			state.Heartbeat, state.Software = s.heartbeat, s.inventory
			if writeAtomicJSON(path, state) != nil {
				return halt
			}
			answer := send(ctx, kind == inventory)
			now = o.Now().UTC()
			outcome := terminal
			if answer.Accepted && !answer.Retry && answer.RetryAfter == 0 && !now.Before(s.source(kind).LastAttempt) {
				if kind == heartbeat {
					outcome = accepted
				} else if answer.Observed.After(state.LastComplete) && !answer.Observed.After(now) && answer.Receipt != "" && answer.Receipt != state.Receipt {
					outcome = accepted
					state.LastComplete, state.Receipt = answer.Observed, answer.Receipt
				}
			} else if answer.Retry && !answer.Accepted {
				outcome = transient
			}
			s.finish(now, outcome, answer.RetryAfter)
			state.Pending = idle
			state.Heartbeat, state.Software, state.Blocked = s.heartbeat, s.inventory, s.blocked
			if writeAtomicJSON(path, state) != nil || s.blocked {
				return halt
			}
		}
		if s.heartbeat.Exhausted {
			return halt
		}
		next := s.heartbeat.Next
		if o.SoftwareAsset != "" && s.heartbeat.Failures == 0 && !s.inventory.Exhausted && s.inventory.Next.Before(next) {
			next = s.inventory.Next
		}
		if next.Before(now) {
			next = now
		}
		result := CycleResult{OK: true, NextRun: next}
		if s.inventory.Exhausted || s.inventory.Failures > 0 || s.heartbeat.Failures > 0 {
			result.OK = false
			result.ErrorCategory = "scheduled-retry"
			if s.inventory.Exhausted {
				result.ErrorCategory = "inventory-recovery"
			}
		}
		if kind == idle {
			result.NoWork = true
			result.OK = false
			result.PriorAttempt, result.PriorSuccess = s.heartbeat.LastAttempt, s.heartbeat.LastSuccess
			if s.inventory.LastAttempt.After(result.PriorAttempt) {
				result.PriorAttempt = s.inventory.LastAttempt
			}
			if s.inventory.LastSuccess.After(result.PriorSuccess) {
				result.PriorSuccess = s.inventory.LastSuccess
			}
			result.PriorFailures = max(s.inventory.Failures, s.heartbeat.Failures)
		}
		return result
	}
}
