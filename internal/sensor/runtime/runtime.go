package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/openassetwatch/openassetwatch/internal/sensor/aggregate"
	"github.com/openassetwatch/openassetwatch/internal/sensor/capture"
	"github.com/openassetwatch/openassetwatch/internal/sensor/contract"
	"github.com/openassetwatch/openassetwatch/internal/sensor/decode"
	"github.com/openassetwatch/openassetwatch/internal/sensor/health"
	"github.com/openassetwatch/openassetwatch/internal/sensor/hubclient"
	"github.com/openassetwatch/openassetwatch/internal/sensor/spool"
)

type Config struct {
	SiteID        string
	SensorID      string
	SensorName    string
	SensorVersion string
	BatchSize     int
	BatchInterval time.Duration
	RetryInitial  time.Duration
	RetryMaximum  time.Duration
	// CheckInInterval enables authenticated hub check-in when positive and the
	// hub client carries a sensor credential.
	CheckInInterval time.Duration
}

// DefaultCheckInInterval is the liveness reporting interval for live sensors.
const DefaultCheckInInterval = 5 * time.Minute

// legacyRetryState is the delivery_state that releases before the D3
// correction substituted on retries. It is only ever re-sent for a batch the
// hub has already proven it holds with different content.
const legacyRetryState = "cached-retry"

type Runner struct {
	Config     Config
	Source     capture.Source
	Aggregator *aggregate.Aggregator
	Spool      *spool.Queue
	Hub        *hubclient.Client
	Health     *health.Tracker
	Now        func() time.Time
	ObservedAt func() time.Time

	nextCheckIn time.Time
	// consecutiveHolds counts conflicts held since the last successful
	// delivery, across delivery passes, for the hold breaker.
	consecutiveHolds int
}

func (r *Runner) Run(ctx context.Context) error {
	if err := r.validate(); err != nil {
		return err
	}
	defer r.Health.Stop()
	r.checkInIfDue(ctx)
	if err := r.deliverPending(ctx); err != nil {
		r.Health.HubError(err.Error())
	}
	nextFlush := r.now().Add(r.Config.BatchInterval)
	for {
		r.checkInIfDue(ctx)
		// The replay clock is deliberately fixed so its batch ID is stable.
		// Use a relative timeout for capture waits so a historical logical
		// observation timestamp never becomes an already-expired wall-clock
		// context deadline.
		wait := nextFlush.Sub(r.now())
		if wait <= 0 {
			if flushErr := r.flushAndDeliver(ctx, nextFlush); flushErr != nil {
				r.Health.HubError(flushErr.Error())
			}
			nextFlush = r.now().Add(r.Config.BatchInterval)
			continue
		}
		packetContext, cancel := context.WithTimeout(ctx, wait)
		packet, err := r.Source.Next(packetContext)
		cancel()
		switch {
		case err == nil:
			evidence, decodeErr := decode.Frame(packet.Data, packet.ObservedAt)
			clear(packet.Data)
			packet.Data = nil
			r.Health.PacketResult(decodeErr == nil && len(evidence) > 0, decodeErr != nil)
			if decodeErr != nil {
				r.Health.CaptureError(decodeErr.Error())
			} else {
				for _, item := range evidence {
					if addErr := r.Aggregator.Add(item); addErr != nil && !errors.Is(addErr, aggregate.ErrCapacity) {
						r.Health.CaptureError(addErr.Error())
					}
				}
			}
		case errors.Is(err, io.EOF):
			if flushErr := r.flushAndDeliver(ctx, r.observedAt()); flushErr != nil {
				return flushErr
			}
			return nil
		case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
			if flushErr := r.flushAndDeliver(ctx, nextFlush); flushErr != nil {
				r.Health.HubError(flushErr.Error())
			}
			nextFlush = r.now().Add(r.Config.BatchInterval)
			continue
		case err != nil:
			if ctx.Err() != nil {
				// Requested stop: persist what has been aggregated (no network
				// send) so a restart does not lose up to one batch interval.
				// A capture read can fail for an unrelated reason while the
				// stop lands; only a cancellation-only outcome is a clean stop.
				var captureErr error
				if !onlyCancellation(err) {
					captureErr = err
					r.Health.CaptureError(err.Error())
				}
				if flushErr := r.flushOnly(r.observedAt()); flushErr != nil {
					// Not a clean stop: aggregated evidence could not be queued.
					r.updateQueueState("aggregated evidence could not be queued at shutdown", errors.Is(flushErr, spool.ErrFull))
					flushErr = fmt.Errorf("persist aggregated evidence on stop: %w", flushErr)
					if captureErr != nil {
						return errors.Join(captureErr, flushErr)
					}
					return flushErr
				}
				if captureErr != nil {
					return captureErr
				}
				return ctx.Err()
			}
			r.Health.CaptureError(err.Error())
			return err
		}
		if !r.now().Before(nextFlush) {
			if err := r.flushAndDeliver(ctx, nextFlush); err != nil {
				r.Health.HubError(err.Error())
			}
			nextFlush = r.now().Add(r.Config.BatchInterval)
		}
	}
}

func (r *Runner) flushAndDeliver(ctx context.Context, observedAt time.Time) error {
	assets := r.Aggregator.Snapshot(observedAt, r.Config.BatchSize)
	if len(assets) > 0 {
		batch, err := r.newBatch(observedAt, assets)
		if err != nil {
			return err
		}
		if _, err := r.Spool.Enqueue(batch, r.now()); err != nil {
			if errors.Is(err, spool.ErrFull) {
				r.updateQueueState("spool is full; new normalized batch was not queued", true)
			}
			return err
		}
		r.Health.Observations(len(assets))
	}
	return r.deliverPending(ctx)
}

// onlyCancellation reports whether every error err wraps is a context
// cancellation or deadline, so a joined unrelated failure is never mistaken for
// a requested stop.
func onlyCancellation(err error) bool {
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		found := false
		for _, inner := range wrapped.Unwrap() {
			if inner == nil {
				continue
			}
			if !onlyCancellation(inner) {
				return false
			}
			found = true
		}
		return found
	case interface{ Unwrap() error }:
		if inner := wrapped.Unwrap(); inner != nil {
			return onlyCancellation(inner)
		}
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// flushOnly queues the current aggregate without attempting delivery.
func (r *Runner) flushOnly(observedAt time.Time) error {
	assets := r.Aggregator.Snapshot(observedAt, r.Config.BatchSize)
	if len(assets) == 0 {
		return nil
	}
	batch, err := r.newBatch(observedAt, assets)
	if err != nil {
		return err
	}
	if _, err := r.Spool.Enqueue(batch, r.now()); err != nil {
		return err
	}
	r.Health.Observations(len(assets))
	return nil
}

func (r *Runner) newBatch(observedAt time.Time, assets []contract.Asset) (contract.Batch, error) {
	batchID, err := contract.BatchID(r.Config.SensorID, observedAt.UTC(), assets)
	if err != nil {
		return contract.Batch{}, err
	}
	return contract.Batch{
		SchemaVersion: contract.SchemaVersion, ObservationBatchID: batchID,
		SiteID: r.Config.SiteID, SensorID: r.Config.SensorID, SensorName: r.Config.SensorName,
		SensorType: "passive-network-sensor", SensorVersion: r.Config.SensorVersion,
		ObservedAt: observedAt.UTC(), ObservationSource: "passive-network",
		DeliveryState: "live", Confidence: batchConfidence(assets), Assets: assets,
	}, nil
}

func (r *Runner) deliverPending(ctx context.Context) error {
	for {
		entry, err := r.Spool.Next(r.now())
		if errors.Is(err, spool.ErrEmpty) {
			r.updateQueue("")
			return nil
		}
		if err != nil {
			r.updateQueue(err.Error())
			return err
		}
		// D3: every transmission of a queued batch is byte-identical to the first
		// one. The hub's idempotency digest covers the whole body, so changing
		// any field on retry turns a safe replay into a permanent conflict.
		batch := entry.Batch
		_, err = r.Hub.Send(ctx, batch)
		if err != nil && entry.Attempts > 0 && batch.DeliveryState == "live" && isConflict(err) {
			// Batches queued by an earlier release may have reached the hub as
			// their legacy retry form. Re-send that exact earlier form once; the
			// hub accepts it only if its stored digest matches.
			legacy := batch
			legacy.DeliveryState = legacyRetryState
			if _, legacyErr := r.Hub.Send(ctx, legacy); legacyErr == nil {
				err = nil
			} else if !isConflict(legacyErr) {
				err = legacyErr
			}
		}
		if err == nil {
			if err := r.Spool.Remove(entry); err != nil {
				return err
			}
			r.consecutiveHolds = 0
			r.Health.Sent(r.now())
			r.updateQueue("")
			continue
		}
		retryable, class := hubclient.Retryable(err)
		r.Health.HubError(err.Error())
		if class == "conflict" && r.consecutiveHolds >= maxConsecutiveHolds {
			// Several conflicts in a row suggest a systemic problem rather
			// than individual batches. Stop setting batches aside: retry this
			// one unchanged with backoff and keep delivering the rest.
			delay := hubclient.Backoff(entry.Attempts, r.Config.RetryInitial, r.Config.RetryMaximum)
			if retryErr := r.Spool.RecordRetry(entry, r.now().Add(delay), "temporary"); retryErr != nil {
				r.updateQueue("queued batch requires operator attention")
				return errors.Join(err, retryErr)
			}
			r.updateQueue("repeated hub content conflicts require operator attention")
			continue
		}
		if class == "conflict" {
			r.consecutiveHolds++
			// The hub refused this batch's content. Keep it unchanged for
			// operator review and continue with the rest of the queue.
			if holdErr := r.Spool.Hold(entry); holdErr != nil {
				r.updateQueue("queued batch requires operator attention")
				return errors.Join(err, holdErr)
			}
			r.updateQueue("batch held for operator review after hub refusal")
			continue
		}
		if !retryable {
			r.updateQueue("queued batch requires operator attention")
			return err
		}
		delay := hubclient.Backoff(entry.Attempts, r.Config.RetryInitial, r.Config.RetryMaximum)
		if err := r.Spool.RecordRetry(entry, r.now().Add(delay), class); err != nil {
			return err
		}
		r.updateQueue("hub delivery retry scheduled")
		return err
	}
}

func (r *Runner) updateQueue(warning string) {
	r.updateQueueState(warning, false)
}

func (r *Runner) updateQueueState(warning string, overflow bool) {
	stats, err := r.Spool.Stats()
	if err != nil {
		r.Health.QueueState(0, 0, err.Error(), overflow)
		return
	}
	if warning == "" && stats.Held > 0 {
		warning = "held batches require operator review"
	}
	r.Health.Held(stats.Held)
	r.Health.QueueState(stats.Items, stats.Capacity, warning, overflow)
}

// checkInIfDue sends an authenticated liveness report. Failures are reported in
// health and retried at the next interval; they never affect evidence delivery.
func (r *Runner) checkInIfDue(ctx context.Context) {
	if r.Config.CheckInInterval <= 0 || !r.Hub.HasCredential() {
		return
	}
	now := r.now()
	if !r.nextCheckIn.IsZero() && now.Before(r.nextCheckIn) {
		return
	}
	r.nextCheckIn = now.Add(r.Config.CheckInInterval)
	status := "healthy"
	state := r.Health.Snapshot()
	if state.BatchesHeld > 0 || state.QueueOverflow || state.QueueWarning != "" {
		status = "degraded"
	}
	checkInContext, cancel := context.WithTimeout(ctx, checkInTimeout)
	defer cancel()
	_, err := r.Hub.CheckIn(checkInContext, hubclient.CheckInRequest{
		SiteID: r.Config.SiteID, SensorID: r.Config.SensorID, SensorName: r.Config.SensorName,
		SensorType: "passive-network-sensor", SensorVersion: r.Config.SensorVersion, Status: status,
	})
	if err != nil {
		r.Health.CheckInError(err.Error())
		return
	}
	r.Health.CheckedIn(now)
}

func isConflict(err error) bool {
	_, class := hubclient.Retryable(err)
	return class == "conflict"
}

// maxConsecutiveHolds bounds how many batches may be set aside without an
// intervening successful delivery.
const maxConsecutiveHolds = 3

// checkInTimeout keeps a slow hub from stalling capture during check-in.
const checkInTimeout = 10 * time.Second

func (r *Runner) validate() error {
	if r.Source == nil || r.Aggregator == nil || r.Spool == nil || r.Hub == nil || r.Health == nil {
		return errors.New("sensor runner dependencies are required")
	}
	if r.Config.SiteID == "" || r.Config.SensorID == "" || r.Config.SensorName == "" {
		return errors.New("sensor runner identity is required")
	}
	if err := contract.ValidateSiteID(r.Config.SiteID); err != nil {
		return err
	}
	if err := contract.ValidateSensorID(r.Config.SensorID); err != nil {
		return err
	}
	if r.Config.BatchSize < 1 || r.Config.BatchSize > contract.MaxAssets || r.Config.BatchInterval <= 0 {
		return errors.New("sensor runner batch settings are invalid")
	}
	return nil
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Runner) observedAt() time.Time {
	if r.ObservedAt != nil {
		return r.ObservedAt().UTC()
	}
	return r.now()
}

func batchConfidence(assets []contract.Asset) float64 {
	if len(assets) == 0 {
		return 0.5
	}
	total := 0.0
	count := 0
	for _, asset := range assets {
		for _, item := range asset.Evidence {
			total += item.Confidence
			count++
		}
	}
	if count == 0 {
		return 0.5
	}
	value := total / float64(count)
	if value < 0.5 {
		return 0.5
	}
	if value > 0.95 {
		return 0.95
	}
	return value
}

func (r *Runner) Summary() string {
	state := r.Health.Snapshot()
	return fmt.Sprintf("sensor %s observed %d packets, decoded %d, generated %d observations, sent %d batches, queued %d",
		state.SensorID, state.PacketsObserved, state.PacketsDecoded, state.ObservationsGenerated, state.BatchesSent, state.BatchesQueued)
}
