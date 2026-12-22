package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openassetwatch/openassetwatch/internal/sensor/aggregate"
	"github.com/openassetwatch/openassetwatch/internal/sensor/capture"
	"github.com/openassetwatch/openassetwatch/internal/sensor/contract"
	"github.com/openassetwatch/openassetwatch/internal/sensor/decode"
	"github.com/openassetwatch/openassetwatch/internal/sensor/health"
	"github.com/openassetwatch/openassetwatch/internal/sensor/hubclient"
	"github.com/openassetwatch/openassetwatch/internal/sensor/spool"
)

// idempotentHub mirrors the Control Tower rule: the first body stored for an
// observation_batch_id wins; an identical body is a duplicate; any different
// body for the same ID is HTTP 409.
type idempotentHub struct {
	mu            sync.Mutex
	stored        map[string][32]byte
	bodies        map[string][][]byte
	dropAfterSave int // store, then fail the response (lost acknowledgement)
	failBefore    int // fail before storing (network failure)
	checkIns      int
	checkInStatus int
	override      http.Handler // replaces serve when set
	server        *httptest.Server
}

func newIdempotentHub(t *testing.T) *idempotentHub {
	hub := &idempotentHub{stored: map[string][32]byte{}, bodies: map[string][][]byte{}, checkInStatus: http.StatusOK}
	// The server's handler is fixed before it starts; tests change hub
	// behavior only through the synchronized handle hook.
	hub.server = httptest.NewServer(http.HandlerFunc(hub.dispatch))
	t.Cleanup(hub.server.Close)
	return hub
}

func (h *idempotentHub) dispatch(writer http.ResponseWriter, request *http.Request) {
	h.mu.Lock()
	override := h.override
	h.mu.Unlock()
	if override != nil {
		override.ServeHTTP(writer, request)
		return
	}
	h.serve(writer, request)
}

// handle routes every later request to handler instead of serve.
func (h *idempotentHub) handle(handler http.Handler) {
	h.mu.Lock()
	h.override = handler
	h.mu.Unlock()
}

func (h *idempotentHub) injectFailures(failBefore, dropAfterSave int) {
	h.mu.Lock()
	h.failBefore, h.dropAfterSave = failBefore, dropAfterSave
	h.mu.Unlock()
}

func (h *idempotentHub) setCheckInStatus(status int) {
	h.mu.Lock()
	h.checkInStatus = status
	h.mu.Unlock()
}

func (h *idempotentHub) checkInCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.checkIns
}

func (h *idempotentHub) storedCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.stored)
}

// batchIDsSeen counts distinct batch IDs that reached serve.
func (h *idempotentHub) batchIDsSeen() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.bodies)
}

func (h *idempotentHub) serve(writer http.ResponseWriter, request *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	body, _ := io.ReadAll(request.Body)
	if request.URL.Path == hubclient.CheckInPath {
		h.checkIns++
		if h.checkInStatus != http.StatusOK {
			http.Error(writer, `{"detail":"valid sensor credential required"}`, h.checkInStatus)
			return
		}
		var payload hubclient.CheckInRequest
		_ = json.Unmarshal(body, &payload)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(writer, `{"status":"accepted","site_id":%q,"sensor_id":%q,"received_at":"2026-07-21T12:00:01Z","message":"sensor check-in accepted"}`, payload.SiteID, payload.SensorID)
		return
	}
	var batch contract.Batch
	if err := json.Unmarshal(body, &batch); err != nil {
		http.Error(writer, "bad", http.StatusBadRequest)
		return
	}
	h.bodies[batch.ObservationBatchID] = append(h.bodies[batch.ObservationBatchID], body)
	if h.failBefore > 0 {
		h.failBefore--
		hijackAndClose(writer)
		return
	}
	digest := sha256.Sum256(body)
	status := "accepted"
	if existing, ok := h.stored[batch.ObservationBatchID]; ok {
		if existing != digest {
			http.Error(writer, `{"detail":"observation batch content conflict"}`, http.StatusConflict)
			return
		}
		status = "duplicate"
	} else {
		h.stored[batch.ObservationBatchID] = digest
	}
	if h.dropAfterSave > 0 {
		h.dropAfterSave--
		hijackAndClose(writer)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(writer, `{"status":%q,"observation_batch_id":%q,"storage_id":1,"canonical_collection_id":"col_0123456789abcdef0123456789abcdef","site_id":%q,"sensor_id":%q,"received_at":"2026-07-21T12:00:01Z","observed_asset_count":%d,"normalized_asset_count":0,"source_authority":"untrusted-transitional","adapter_type":"passive-sensor","compatibility_status":"canonical","evaluation_state":"not-required","warnings":[],"message":"ok"}`,
		status, batch.ObservationBatchID, batch.SiteID, batch.SensorID, len(batch.Assets))
}

func hijackAndClose(writer http.ResponseWriter) {
	connection, _, err := writer.(http.Hijacker).Hijack()
	if err == nil {
		_ = connection.Close()
	}
}

func (h *idempotentHub) preStore(t *testing.T, batch contract.Batch) {
	t.Helper()
	body, err := contract.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.stored[batch.ObservationBatchID] = sha256.Sum256(body)
	h.mu.Unlock()
}

func (h *idempotentHub) sent(id string) [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([][]byte(nil), h.bodies[id]...)
}

func deliveryBatch(id string, base time.Time) contract.Batch {
	return contract.Batch{
		SchemaVersion: contract.SchemaVersion, ObservationBatchID: id,
		SiteID: "site-demo", SensorID: "sensor-demo", SensorName: "Demo Passive Sensor",
		SensorType: "passive-network-sensor", SensorVersion: "0.1.0", ObservedAt: base,
		ObservationSource: "passive-network", DeliveryState: "live", Confidence: 0.8,
		Assets: []contract.Asset{},
	}
}

type deliveryRig struct {
	t       *testing.T
	dir     string
	queue   *spool.Queue
	tracker *health.Tracker
	clock   time.Time
	hub     *idempotentHub
	token   string
	checkIn time.Duration
}

func newDeliveryRig(t *testing.T) *deliveryRig {
	dir := privateTempDir(t)
	queue, err := spool.Open(spool.Config{Path: dir, MaxItems: 10, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = queue.Close() })
	return &deliveryRig{
		t: t, dir: dir, queue: queue, hub: newIdempotentHub(t),
		tracker: health.NewWithDetails("0.1.0", "site-demo", "sensor-demo", "synthetic", "", "synthetic-replay"),
		clock:   time.Date(2026, 7, 21, 12, 0, 0, 0, time.UTC),
	}
}

func (r *deliveryRig) run() error {
	r.t.Helper()
	client, err := hubclient.New(r.hub.server.URL, r.token, time.Second)
	if err != nil {
		r.t.Fatal(err)
	}
	agg, err := aggregate.New(aggregate.Config{SiteID: "site-demo"})
	if err != nil {
		r.t.Fatal(err)
	}
	runner := Runner{
		Config: Config{SiteID: "site-demo", SensorID: "sensor-demo", SensorName: "Demo Passive Sensor",
			SensorVersion: "0.1.0", BatchSize: 10, BatchInterval: time.Minute,
			RetryInitial: time.Second, RetryMaximum: time.Second, CheckInInterval: r.checkIn},
		Source: capture.NewSynthetic(nil), Aggregator: agg, Spool: r.queue, Hub: client, Health: r.tracker,
		Now: func() time.Time { return r.clock },
	}
	return runner.Run(context.Background())
}

// drain runs the sensor until the queue is empty, advancing the clock past
// retry backoff between rounds.
func (r *deliveryRig) drain(rounds int) {
	r.t.Helper()
	for round := 0; round < rounds; round++ {
		_ = r.run()
		stats, err := r.queue.Stats()
		if err != nil {
			r.t.Fatal(err)
		}
		if stats.Items == 0 {
			return
		}
		r.clock = r.clock.Add(time.Minute)
	}
	r.t.Fatalf("queue did not drain in %d rounds", rounds)
}

func assertIdentical(t *testing.T, bodies [][]byte, minimum int) {
	t.Helper()
	if len(bodies) < minimum {
		t.Fatalf("hub saw %d transmissions, want at least %d", len(bodies), minimum)
	}
	for index, body := range bodies {
		if !bytes.Equal(body, bodies[0]) {
			t.Fatalf("transmission %d differs from the first transmission (D3):\n%s\n%s", index, bodies[0], body)
		}
	}
}

// D3: first send stored, acknowledgement lost, retry is an idempotent replay.
func TestRetryAfterLostAcknowledgementIsByteIdenticalReplay(t *testing.T) {
	rig := newDeliveryRig(t)
	rig.hub.injectFailures(0, 1)
	if _, err := rig.queue.Enqueue(deliveryBatch("oaw:ack-loss", rig.clock), rig.clock); err != nil {
		t.Fatal(err)
	}
	rig.drain(5)
	assertIdentical(t, rig.hub.sent("oaw:ack-loss"), 2)
	if stored := rig.hub.storedCount(); stored != 1 {
		t.Fatalf("hub stored %d batches", stored)
	}
	if state := rig.tracker.Snapshot(); state.BatchesHeld != 0 {
		t.Fatalf("health after replay = %+v", state)
	}
}

// D3: repeated network failures, then success; no duplicate evidence and no
// mutation of the retried body.
func TestRepeatedNetworkFailuresThenSuccessStoreOnce(t *testing.T) {
	rig := newDeliveryRig(t)
	rig.hub.injectFailures(4, 0)
	if _, err := rig.queue.Enqueue(deliveryBatch("oaw:net-fail", rig.clock), rig.clock); err != nil {
		t.Fatal(err)
	}
	rig.drain(10)
	assertIdentical(t, rig.hub.sent("oaw:net-fail"), 5)
	if stored := rig.hub.storedCount(); stored != 1 {
		t.Fatalf("hub stored %d batches", stored)
	}
}

// D3 migration: a batch queued by an earlier release whose retry reached the
// hub in its legacy cached-retry form drains as a duplicate.
func TestLegacyCachedRetryCopyDrainsAsDuplicate(t *testing.T) {
	rig := newDeliveryRig(t)
	batch := deliveryBatch("oaw:legacy", rig.clock)
	name, err := rig.queue.Enqueue(batch, rig.clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.queue.RecordRetry(spool.Entry{Name: name, Batch: batch}, rig.clock, "network"); err != nil {
		t.Fatal(err)
	}
	legacy := batch
	legacy.DeliveryState = "cached-retry"
	rig.hub.preStore(t, legacy)
	rig.drain(3)
	sent := rig.hub.sent("oaw:legacy")
	if len(sent) != 2 || !bytes.Contains(sent[0], []byte(`"delivery_state":"live"`)) || !bytes.Contains(sent[1], []byte(`"delivery_state":"cached-retry"`)) {
		t.Fatalf("legacy transmissions = %q", sent)
	}
	if state := rig.tracker.Snapshot(); state.BatchesSent != 1 || state.BatchesHeld != 0 {
		t.Fatalf("health after legacy drain = %+v", state)
	}
}

// A genuine content conflict holds that one batch unchanged and the rest of the
// queue keeps flowing.
func TestConflictHoldsOneBatchWithoutBlockingQueue(t *testing.T) {
	rig := newDeliveryRig(t)
	conflicted := deliveryBatch("oaw:a-conflict", rig.clock)
	other := conflicted
	other.Confidence = 0.6
	rig.hub.preStore(t, other)
	nameA, err := rig.queue.Enqueue(conflicted, rig.clock)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(filepath.Join(rig.dir, nameA))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.queue.Enqueue(deliveryBatch("oaw:b-next", rig.clock.Add(time.Second)), rig.clock.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	rig.drain(3)
	if len(rig.hub.sent("oaw:a-conflict")) != 1 {
		t.Fatalf("first-attempt conflict was re-sent in another form: %d", len(rig.hub.sent("oaw:a-conflict")))
	}
	if len(rig.hub.sent("oaw:b-next")) != 1 {
		t.Fatal("queue was blocked behind the conflicting batch")
	}
	held, err := os.ReadFile(filepath.Join(rig.dir, nameA[:len(nameA)-len(".json")]+".held"))
	if err != nil || !bytes.Equal(held, original) {
		t.Fatalf("held batch not preserved byte-identical: %v", err)
	}
	stats, _ := rig.queue.Stats()
	state := rig.tracker.Snapshot()
	if stats.Items != 0 || stats.Held != 1 || state.BatchesHeld != 1 || state.BatchesSent != 1 || state.QueueWarning == "" {
		t.Fatalf("stats=%+v health=%+v", stats, state)
	}
}

// Credential failures affect every batch: nothing is held, the queue stops.
func TestAuthenticationFailureDoesNotHoldBatches(t *testing.T) {
	rig := newDeliveryRig(t)
	rig.hub.handle(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Error(writer, "credential revoked", http.StatusUnauthorized)
	}))
	if _, err := rig.queue.Enqueue(deliveryBatch("oaw:auth", rig.clock), rig.clock); err != nil {
		t.Fatal(err)
	}
	if err := rig.run(); err == nil {
		t.Fatal("revoked credential did not stop delivery")
	}
	stats, _ := rig.queue.Stats()
	if stats.Items != 1 || stats.Held != 0 {
		t.Fatalf("stats after auth failure = %+v", stats)
	}
}

// D2: a credentialed runner checks in; a refused check-in never blocks delivery.
func TestRunnerChecksInWithoutAffectingDelivery(t *testing.T) {
	rig := newDeliveryRig(t)
	rig.token = "oaw_sensor_v1.0123456789abcdef0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	rig.checkIn = time.Minute
	if _, err := rig.queue.Enqueue(deliveryBatch("oaw:with-checkin", rig.clock), rig.clock); err != nil {
		t.Fatal(err)
	}
	// Authenticated acknowledgements must report the authenticated authority,
	// and every request must carry the bound credential.
	token := rig.token
	rig.hub.handle(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get(hubclient.CollectorTokenHeader) != token {
			t.Errorf("request without bound credential: %s", request.URL.Path)
		}
		recorder := httptest.NewRecorder()
		rig.hub.serve(recorder, request)
		body := bytes.ReplaceAll(recorder.Body.Bytes(), []byte("untrusted-transitional"), []byte("authenticated-passive-sensor"))
		for key, values := range recorder.Header() {
			writer.Header()[key] = values
		}
		writer.WriteHeader(recorder.Code)
		_, _ = writer.Write(body)
	}))
	rig.drain(2)
	if checkIns := rig.hub.checkInCount(); checkIns != 1 || rig.tracker.Snapshot().LastCheckIn == nil {
		t.Fatalf("check-ins=%d health=%+v", checkIns, rig.tracker.Snapshot())
	}
	rig.hub.setCheckInStatus(http.StatusUnauthorized)
	rig.clock = rig.clock.Add(2 * time.Minute)
	if _, err := rig.queue.Enqueue(deliveryBatch("oaw:after-refused-checkin", rig.clock), rig.clock); err != nil {
		t.Fatal(err)
	}
	rig.drain(2)
	if state := rig.tracker.Snapshot(); state.LastHubError != "" || state.LastCheckInError == "" {
		t.Fatalf("check-in failure must be reported separately from delivery: %+v", state)
	}
	if sent, checkIns := len(rig.hub.sent("oaw:after-refused-checkin")), rig.hub.checkInCount(); sent != 1 || checkIns != 2 {
		t.Fatalf("delivery after refused check-in: sent=%d checkIns=%d", sent, checkIns)
	}
}

// Review #1: a hub-wide 4xx (proxy/route/clock problem) must not park the
// queue as held; batches stay pending and capacity stays available.
func TestGlobalRejectionRetriesWithoutHolding(t *testing.T) {
	rig := newDeliveryRig(t)
	rig.hub.handle(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Error(writer, "not found", http.StatusNotFound)
	}))
	for index := 0; index < 5; index++ {
		at := rig.clock.Add(time.Duration(index) * time.Second)
		if _, err := rig.queue.Enqueue(deliveryBatch(fmt.Sprintf("oaw:global-%d", index), at), at); err != nil {
			t.Fatal(err)
		}
	}
	_ = rig.run()
	stats, _ := rig.queue.Stats()
	if stats.Items != 5 || stats.Held != 0 {
		t.Fatalf("global 404 changed the queue: %+v", stats)
	}
	if _, err := rig.queue.Enqueue(deliveryBatch("oaw:after-404", rig.clock), rig.clock); err != nil {
		t.Fatalf("new evidence refused after global 404: %v", err)
	}
}

// Review #1: a run of conflicts trips the breaker instead of holding everything.
func TestConflictBreakerStopsMassHolding(t *testing.T) {
	rig := newDeliveryRig(t)
	for index := 0; index < 6; index++ {
		at := rig.clock.Add(time.Duration(index) * time.Second)
		batch := deliveryBatch(fmt.Sprintf("oaw:conflict-%d", index), at)
		other := batch
		other.Confidence = 0.6
		rig.hub.preStore(t, other)
		if _, err := rig.queue.Enqueue(batch, at); err != nil {
			t.Fatal(err)
		}
	}
	_ = rig.run()
	stats, _ := rig.queue.Stats()
	if stats.Held != maxConsecutiveHolds || stats.Items != 6-maxConsecutiveHolds {
		t.Fatalf("breaker stats = %+v", stats)
	}
}

// Review #8: a genuine conflict on a previously attempted batch is re-sent once
// in its legacy form, then held; the hub gains no record.
func TestGenuineConflictAfterRetryHeldAfterOneLegacyAttempt(t *testing.T) {
	rig := newDeliveryRig(t)
	batch := deliveryBatch("oaw:genuine", rig.clock)
	name, err := rig.queue.Enqueue(batch, rig.clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.queue.RecordRetry(spool.Entry{Name: name, Batch: batch}, rig.clock, "network"); err != nil {
		t.Fatal(err)
	}
	other := batch
	other.Confidence = 0.6
	rig.hub.preStore(t, other)
	_ = rig.run()
	if sent := rig.hub.sent("oaw:genuine"); len(sent) != 2 {
		t.Fatalf("transmissions = %d, want 2", len(sent))
	}
	if stored := rig.hub.storedCount(); stored != 1 {
		t.Fatalf("hub records = %d", stored)
	}
	stats, _ := rig.queue.Stats()
	if stats.Held != 1 || stats.Items != 0 {
		t.Fatalf("stats = %+v", stats)
	}
}

type blockingSource struct{ packets []capture.Packet }

func (s *blockingSource) Next(ctx context.Context) (capture.Packet, error) {
	if len(s.packets) > 0 {
		packet := s.packets[0]
		s.packets = s.packets[1:]
		return packet, nil
	}
	<-ctx.Done()
	return capture.Packet{}, ctx.Err()
}
func (s *blockingSource) Close() error { return nil }
func (s *blockingSource) Name() string { return "test-blocking" }

// Review #7: a requested stop queues aggregated evidence instead of losing it,
// and does not attempt delivery during shutdown.
func TestRequestedStopQueuesAggregatedEvidence(t *testing.T) {
	rig := newDeliveryRig(t)
	agg, err := aggregate.New(aggregate.Config{SiteID: "site-demo"})
	if err != nil {
		t.Fatal(err)
	}
	if err := agg.Add(decodeEvidence(rig.clock)); err != nil {
		t.Fatal(err)
	}
	client, err := hubclient.New(rig.hub.server.URL, "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runner := Runner{
		Config: Config{SiteID: "site-demo", SensorID: "sensor-demo", SensorName: "Demo Passive Sensor",
			SensorVersion: "0.1.0", BatchSize: 10, BatchInterval: time.Hour,
			RetryInitial: time.Second, RetryMaximum: time.Second},
		Source: &blockingSource{}, Aggregator: agg, Spool: rig.queue, Hub: client, Health: rig.tracker,
		Now: func() time.Time { return rig.clock },
	}
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-done; err == nil || ctx.Err() == nil {
		t.Fatalf("Run() = %v", err)
	}
	stats, _ := rig.queue.Stats()
	if stats.Items != 1 {
		t.Fatalf("aggregated evidence lost on stop: %+v", stats)
	}
	if rig.hub.checkInCount() != 0 || rig.hub.batchIDsSeen() != 0 {
		t.Fatal("shutdown attempted network delivery")
	}
}

// Review #3: an unset status written by this release stays readable by the
// previous release's strict decoder.
func TestStatusOmitsNewFieldsWhileUnset(t *testing.T) {
	data, err := json.Marshal(health.NewWithDetails("0.1.0", "site-demo", "sensor-demo", "live", "eth0", "live").Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"batches_held", "last_check_in", "last_check_in_error"} {
		if bytes.Contains(data, []byte(field)) {
			t.Fatalf("status.json carries %s while unset: %s", field, data)
		}
	}
}

func decodeEvidence(at time.Time) decode.Evidence {
	return decode.Evidence{MAC: "02:00:5e:10:00:01", IP: "192.0.2.10", Protocol: "arp",
		Kind: "reply", Value: "192.0.2.10", Confidence: 0.9, ObservedAt: at}
}

// The breaker counts consecutive conflicts only; a successful delivery resets it.
func TestConflictBreakerResetsAfterSuccessfulDelivery(t *testing.T) {
	rig := newDeliveryRig(t)
	plan := []bool{true, true, false, true, true, false} // true = genuine conflict
	for index, conflict := range plan {
		at := rig.clock.Add(time.Duration(index) * time.Second)
		batch := deliveryBatch(fmt.Sprintf("oaw:mix-%d", index), at)
		if conflict {
			other := batch
			other.Confidence = 0.6
			rig.hub.preStore(t, other)
		}
		if _, err := rig.queue.Enqueue(batch, at); err != nil {
			t.Fatal(err)
		}
	}
	_ = rig.run()
	stats, _ := rig.queue.Stats()
	if stats.Held != 4 || stats.Items != 0 || rig.tracker.Snapshot().BatchesSent != 2 {
		t.Fatalf("interleaved conflicts: stats=%+v health=%+v", stats, rig.tracker.Snapshot())
	}
}

// Held entries stay bounded: they count toward the spool item limit.
func TestHeldEntriesCountTowardCapacity(t *testing.T) {
	queue, err := spool.Open(spool.Config{Path: privateTempDir(t), MaxItems: 2, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer queue.Close()
	base := time.Date(2026, 7, 21, 12, 0, 0, 0, time.UTC)
	batch := deliveryBatch("oaw:held-cap", base)
	name, err := queue.Enqueue(batch, base)
	if err != nil {
		t.Fatal(err)
	}
	if err := queue.Hold(spool.Entry{Name: name, Batch: batch}); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.Enqueue(deliveryBatch("oaw:held-cap-2", base), base.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.Enqueue(deliveryBatch("oaw:held-cap-3", base), base.Add(2*time.Second)); !errors.Is(err, spool.ErrFull) {
		t.Fatalf("held entry not counted toward capacity: %v", err)
	}
}

// Re-review #1: after the breaker trips, conflicting batches back off unchanged
// and unrelated batches queued behind them are still delivered (no D3 block).
func TestTrippedBreakerDoesNotBlockUnrelatedBatches(t *testing.T) {
	rig := newDeliveryRig(t)
	for index := 0; index < 5; index++ {
		at := rig.clock.Add(time.Duration(index) * time.Second)
		batch := deliveryBatch(fmt.Sprintf("oaw:conf-%d", index), at)
		other := batch
		other.Confidence = 0.6
		rig.hub.preStore(t, other)
		if _, err := rig.queue.Enqueue(batch, at); err != nil {
			t.Fatal(err)
		}
	}
	good := rig.clock.Add(10 * time.Second)
	if _, err := rig.queue.Enqueue(deliveryBatch("oaw:z-good", good), good); err != nil {
		t.Fatal(err)
	}
	_ = rig.run()
	if len(rig.hub.sent("oaw:z-good")) != 1 {
		t.Fatal("batch behind a tripped breaker was not delivered")
	}
	stats, _ := rig.queue.Stats()
	if stats.Held != maxConsecutiveHolds || stats.Items != 5-maxConsecutiveHolds {
		t.Fatalf("stats = %+v", stats)
	}
	for index := maxConsecutiveHolds; index < 5; index++ {
		if sent := rig.hub.sent(fmt.Sprintf("oaw:conf-%d", index)); len(sent) != 1 {
			t.Fatalf("conflict %d sent %d times in one pass (no backoff)", index, len(sent))
		}
	}
}

// Re-review #2: a failed spool write during a requested stop is not a clean exit.
func TestStopFlushFailureIsReported(t *testing.T) {
	rig := newDeliveryRig(t)
	full, err := spool.Open(spool.Config{Path: privateTempDir(t), MaxItems: 1, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	if _, err := full.Enqueue(deliveryBatch("oaw:occupying", rig.clock), rig.clock); err != nil {
		t.Fatal(err)
	}
	agg, _ := aggregate.New(aggregate.Config{SiteID: "site-demo"})
	if err := agg.Add(decodeEvidence(rig.clock)); err != nil {
		t.Fatal(err)
	}
	rig.hub.handle(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Error(writer, "unavailable", http.StatusServiceUnavailable)
	}))
	client, _ := hubclient.New(rig.hub.server.URL, "", time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	runner := Runner{
		Config: Config{SiteID: "site-demo", SensorID: "sensor-demo", SensorName: "Demo Passive Sensor",
			SensorVersion: "0.1.0", BatchSize: 10, BatchInterval: time.Hour,
			RetryInitial: time.Second, RetryMaximum: time.Second},
		Source: &blockingSource{}, Aggregator: agg, Spool: full, Hub: client, Health: rig.tracker,
		Now: func() time.Time { return rig.clock },
	}
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	err = <-done
	if err == nil || errors.Is(err, context.Canceled) || !errors.Is(err, spool.ErrFull) {
		t.Fatalf("Run() = %v, want a non-cancellation flush failure", err)
	}
	if !rig.tracker.Snapshot().QueueOverflow {
		t.Fatal("lost shutdown evidence not reported in health")
	}
}

// cancelThenFailSource models a capture read that races a requested stop: it
// cancels the parent context synchronously, then returns its own outcome, as a
// live poll or receive can fail for an unrelated reason while cancellation
// lands.
type cancelThenFailSource struct {
	cancel  context.CancelFunc
	outcome error
}

func (s *cancelThenFailSource) Next(context.Context) (capture.Packet, error) {
	s.cancel()
	return capture.Packet{}, s.outcome
}
func (s *cancelThenFailSource) Close() error { return nil }
func (s *cancelThenFailSource) Name() string { return "test-cancel-then-fail" }

var errCaptureDevice = errors.New("synthetic capture device failure")

// runStopRace runs one requested stop that races outcome, with one aggregated
// asset pending, against queue. The rig hub records any network attempt.
func runStopRace(t *testing.T, rig *deliveryRig, queue *spool.Queue, outcome error) error {
	t.Helper()
	agg, err := aggregate.New(aggregate.Config{SiteID: "site-demo"})
	if err != nil {
		t.Fatal(err)
	}
	if err := agg.Add(decodeEvidence(rig.clock)); err != nil {
		t.Fatal(err)
	}
	client, err := hubclient.New(rig.hub.server.URL, "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner := Runner{
		Config: Config{SiteID: "site-demo", SensorID: "sensor-demo", SensorName: "Demo Passive Sensor",
			SensorVersion: "0.1.0", BatchSize: 10, BatchInterval: time.Hour,
			RetryInitial: time.Second, RetryMaximum: time.Second},
		Source: &cancelThenFailSource{cancel: cancel, outcome: outcome}, Aggregator: agg,
		Spool: queue, Hub: client, Health: rig.tracker,
		Now: func() time.Time { return rig.clock },
	}
	err = runner.Run(ctx)
	if ctx.Err() == nil {
		t.Fatal("fixture did not cancel the parent context")
	}
	if rig.hub.checkInCount() != 0 || rig.hub.batchIDsSeen() != 0 {
		t.Fatal("shutdown attempted network delivery")
	}
	return err
}

// A genuine capture failure that races a requested stop is still reported
// after the aggregate is queued; only a cancellation-only outcome is a clean
// stop.
func TestStopPreservesConcurrentCaptureFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome error
	}{
		{"plain", errCaptureDevice},
		{"wrapped", fmt.Errorf("poll capture socket: %w", errCaptureDevice)},
		{"joined with cancellation", errors.Join(errCaptureDevice, context.Canceled)},
		{"joined with child deadline", errors.Join(context.DeadlineExceeded, errCaptureDevice)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newDeliveryRig(t)
			err := runStopRace(t, rig, rig.queue, tc.outcome)
			if !errors.Is(err, errCaptureDevice) {
				t.Fatalf("Run() = %v, want the capture failure preserved", err)
			}
			if stats, _ := rig.queue.Stats(); stats.Items != 1 {
				t.Fatalf("aggregated evidence lost on stop: %+v", stats)
			}
			if rig.tracker.Snapshot().LastCaptureError == "" {
				t.Fatal("capture failure not reported in health")
			}
		})
	}
}

func TestCancellationOnlyStopIsClean(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome error
	}{
		{"parent cancellation", context.Canceled},
		{"child deadline", context.DeadlineExceeded},
		{"wrapped cancellation", fmt.Errorf("poll capture socket: %w", context.Canceled)},
		{"joined cancellation and deadline", errors.Join(context.Canceled, context.DeadlineExceeded)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newDeliveryRig(t)
			err := runStopRace(t, rig, rig.queue, tc.outcome)
			if err != context.Canceled {
				t.Fatalf("Run() = %v, want exactly the parent cancellation", err)
			}
			if stats, _ := rig.queue.Stats(); stats.Items != 1 {
				t.Fatalf("aggregated evidence lost on stop: %+v", stats)
			}
			if got := rig.tracker.Snapshot().LastCaptureError; got != "" {
				t.Fatalf("cancellation reported as capture failure: %q", got)
			}
		})
	}
}

// When the stop flush fails, both a genuine capture failure and the flush
// failure are reported; a cancellation-only outcome adds no cancellation to the
// flush failure.
func TestStopFlushFailureKeepsDistinctErrors(t *testing.T) {
	for _, tc := range []struct {
		name        string
		outcome     error
		wantCapture bool
	}{
		{"capture failure", errCaptureDevice, true},
		{"joined capture failure", errors.Join(errCaptureDevice, context.Canceled), true},
		{"cancellation only", context.Canceled, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newDeliveryRig(t)
			full, err := spool.Open(spool.Config{Path: privateTempDir(t), MaxItems: 1, MaxBytes: 1 << 20})
			if err != nil {
				t.Fatal(err)
			}
			defer full.Close()
			if _, err := full.Enqueue(deliveryBatch("oaw:occupying", rig.clock), rig.clock); err != nil {
				t.Fatal(err)
			}
			// Startup delivery of the occupying batch fails, keeping the queue
			// full; count requests to prove the stop itself sends nothing.
			var requests atomic.Int64
			rig.hub.handle(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				requests.Add(1)
				http.Error(writer, "unavailable", http.StatusServiceUnavailable)
			}))
			err = runStopRace(t, rig, full, tc.outcome)
			if got := requests.Load(); got != 1 {
				t.Fatalf("hub requests = %d, want only the startup delivery attempt", got)
			}
			if !errors.Is(err, spool.ErrFull) {
				t.Fatalf("Run() = %v, want the stop flush failure", err)
			}
			if errors.Is(err, errCaptureDevice) != tc.wantCapture {
				t.Fatalf("Run() = %v, capture failure preserved = %v, want %v", err, !tc.wantCapture, tc.wantCapture)
			}
			if !tc.wantCapture && errors.Is(err, context.Canceled) {
				t.Fatalf("Run() = %v, pure flush failure must not carry cancellation", err)
			}
			if !rig.tracker.Snapshot().QueueOverflow {
				t.Fatal("lost shutdown evidence not reported in health")
			}
			if stats, _ := full.Stats(); stats.Items != 1 {
				t.Fatalf("queued evidence changed on failed stop: %+v", stats)
			}
		})
	}
}
