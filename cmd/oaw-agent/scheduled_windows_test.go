package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"github.com/openassetwatch/openassetwatch/internal/agent/credential"
	"github.com/openassetwatch/openassetwatch/internal/agent/hubclient"
	"github.com/openassetwatch/openassetwatch/internal/agent/identity"
	"github.com/openassetwatch/openassetwatch/internal/agent/supervisor"
	"github.com/openassetwatch/openassetwatch/pkg/models"
	"golang.org/x/sys/windows"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type scheduledTransport func(*http.Request) (*http.Response, error)

func (f scheduledTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func syntheticScheduledRecord() credential.Record {
	return credential.Record{SchemaVersion: credential.SchemaVersion, AgentType: "endpoint-agent", SiteID: "s", AgentID: "agent_" + strings.Repeat("1", 32), CredentialID: "acred_" + strings.Repeat("2", 32), Credential: "oaw_agent_v1." + strings.Repeat("a", 32) + "." + strings.Repeat("B", 43), IssuedAt: time.Now()}
}
func TestScheduledBoundDelivery(t *testing.T) {
	rec := syntheticScheduledRecord()
	id := identity.Identity{SiteID: rec.SiteID, AgentID: rec.AgentID}
	collects, requests := 0, 0
	var original string
	collect := func(ctx context.Context, at time.Time) ([]models.SoftwareComponent, []models.SoftwareSourceResult) {
		collects++
		return []models.SoftwareComponent{{InstallScope: "system", ObservedAt: at, CollectionSource: "windows-uninstall-32"}}, []models.SoftwareSourceResult{
			{SourceID: "windows-uninstall-32", Platform: "windows", ObservedAt: at, Status: "complete", RecordCount: 1},
			{SourceID: "windows-uninstall-64", Platform: "windows", ObservedAt: at, Status: "complete"}}
	}
	client, err := hubclient.NewWithHTTPClient("https://test.invalid", &http.Client{Transport: scheduledTransport(func(r *http.Request) (*http.Response, error) {
		requests++
		data, _ := io.ReadAll(r.Body)
		var body map[string]any
		if json.Unmarshal(data, &body) != nil || r.Header.Get("X-OpenAssetWatch-Agent-Credential") != rec.Credential {
			t.Fatal("invalid submission")
		}
		ack := hubclient.Receipt{Site: rec.SiteID, Agent: rec.AgentID, Credential: rec.CredentialID, Authority: "authenticated-endpoint", Status: "accepted", Received: time.Now().UTC()}
		if r.URL.Path == "/api/v1/agents/check-in" {
			if body["hostname"] != nil || body["assets"] != nil {
				t.Fatal("unexpected heartbeat data")
			}
			ack.AgentType = "endpoint-agent"
			ack.Identity = "active"
		} else {
			if r.URL.Path != "/api/v1/agents/inventory" {
				t.Fatal("unexpected path")
			}
			if requests == 2 {
				original = string(data)
				return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"121"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			if requests == 3 && original != string(data) {
				t.Fatal("different retry payload")
			}
			ack.Batch = body["inventory_batch_id"].(string)
			ack.Observed = 1
			ack.Normalized = 1
			one := 1
			ack.Components = &one
			ack.Adapter = "endpoint-agent"
			ack.Compatibility = "canonical"
			ack.Storage = 1
			ack.Collection = 1
			ack.Canonical = "col_" + strings.Repeat("a", 32)
			if requests == 4 {
				ack.Status = "duplicate"
			}
			if requests == 5 {
				ack.Site = "other-site"
			}
		}
		b, _ := json.Marshal(ack)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	send := scheduledSender(id, "ws-synthetic", client, collect, func() (credential.Record, bool, error) { return rec, true, nil })
	ctx := context.Background()
	if !send(ctx, false).Accepted || collects != 0 {
		t.Fatal("invalid heartbeat")
	}
	if d := send(ctx, true); !d.Retry || d.RetryAfter != 121*time.Second {
		t.Fatal("retry-after")
	}
	if d := send(ctx, true); !d.Accepted || d.Observed.IsZero() || collects != 1 {
		t.Fatal("retry failed")
	}
	if d := send(ctx, true); d.Accepted || d.Retry {
		t.Fatal("duplicate")
	}
	if d := send(ctx, true); d.Accepted || d.Retry {
		t.Fatal("cross-site")
	}
	rec.SiteID = "other-site"
	if d := send(ctx, true); d.Accepted || d.Retry || requests != 5 {
		t.Fatal("identity mismatch")
	}
}

func TestScheduledIncompleteSources(t *testing.T) {
	at := time.Now()
	sources := []models.SoftwareSourceResult{{SourceID: "windows-uninstall-32", Platform: "windows", ObservedAt: at, Status: "complete"}, {SourceID: "windows-uninstall-64", Platform: "windows", ObservedAt: at, Status: "complete"}}
	for _, status := range []string{"failed", "partial", "unsupported", "complete"} {
		sources[1].Status = status
		sources[1].Truncated = status == "complete"
		if completeWindowsSources([]models.SoftwareComponent{}, sources, at) {
			t.Fatal(status)
		}
	}
}

func TestScheduledServiceFlagBoundary(t *testing.T) {
	previous := runServiceRuntimeForCommand
	defer func() { runServiceRuntimeForCommand = previous }()
	var calls int
	runServiceRuntimeForCommand = func(o supervisor.Options, cycle supervisor.CycleFunc, out, err io.Writer) int {
		calls++
		if o.ScheduledHeartbeat != (calls > 1) || (o.SoftwareAsset != "") != (calls == 3) {
			t.Fatal("wrong service policy")
		}
		return 0
	}
	for _, args := range [][]string{{"--scheduled-software-asset", "ws-example"}, {"--scheduled-heartbeat=false"}} {
		if runServiceRun(args, io.Discard, io.Discard) == 0 || calls != 0 {
			t.Fatal("unsafe fallback")
		}
	}
	for _, args := range [][]string{nil, {"--scheduled-heartbeat"}, {"--scheduled-heartbeat", "--scheduled-software-asset", "ws-example"}} {
		if runServiceRun(args, io.Discard, io.Discard) != 0 {
			t.Fatal("valid schedule rejected")
		}
	}
	if calls != 3 {
		t.Fatal("wrong dispatch count")
	}
}

func TestScheduledTransportRetryBoundary(t *testing.T) {
	rec := syntheticScheduledRecord()
	id := identity.Identity{SiteID: rec.SiteID, AgentID: rec.AgentID}
	for _, tc := range []struct {
		name  string
		err   error
		retry bool
	}{
		{"refused", &net.OpError{Op: "dial", Err: windows.WSAECONNREFUSED}, true},
		{"reset", &net.OpError{Op: "read", Err: windows.WSAECONNRESET}, true},
		{"socket-timeout", windows.WSAETIMEDOUT, true},
		{"dns-temporary", &net.DNSError{IsTemporary: true}, true},
		{"dns-missing", &net.DNSError{IsNotFound: true}, false},
		{"canceled", context.Canceled, false},
		{"deadline", context.DeadlineExceeded, false},
		{"trust", &tls.CertificateVerificationError{Err: windows.WSAECONNRESET}, false},
		{"validation", errors.New("invalid request"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := hubclient.NewWithHTTPClient("https://test.invalid", &http.Client{Transport: scheduledTransport(func(*http.Request) (*http.Response, error) { return nil, tc.err })})
			if err != nil {
				t.Fatal(err)
			}
			send := scheduledSender(id, "", client, nil, func() (credential.Record, bool, error) { return rec, true, nil })
			if d := send(context.Background(), false); d.Accepted || d.Retry != tc.retry {
				t.Fatalf("unexpected result %+v", d)
			}
			if _, err := client.CheckIn(context.Background(), rec.Credential, map[string]any{}); err == nil || err.Error() != "hub request failed" {
				t.Fatal("legacy client changed")
			}
		})
	}
}

func TestScheduledReceiptChronologyAndCount(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		inventory, stale, omit, want bool
	}{
		{"old-heartbeat", false, true, false, false}, {"old-inventory", true, true, false, false},
		{"missing-count", true, false, true, false}, {"zero-count", true, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := syntheticScheduledRecord()
			id := identity.Identity{SiteID: rec.SiteID, AgentID: rec.AgentID}
			collect := func(ctx context.Context, at time.Time) ([]models.SoftwareComponent, []models.SoftwareSourceResult) {
				return []models.SoftwareComponent{}, []models.SoftwareSourceResult{
					{SourceID: "windows-uninstall-32", Platform: "windows", ObservedAt: at, Status: "complete"},
					{SourceID: "windows-uninstall-64", Platform: "windows", ObservedAt: at, Status: "complete"}}
			}
			client, err := hubclient.NewWithHTTPClient("https://test.invalid", &http.Client{Transport: scheduledTransport(func(r *http.Request) (*http.Response, error) {
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				received := time.Now().UTC()
				if tc.stale {
					received = received.Add(-24 * time.Hour)
				}
				ack := map[string]any{"received_at": received, "site_id": rec.SiteID, "agent_id": rec.AgentID, "credential_id": rec.CredentialID, "source_authority": "authenticated-endpoint", "status": "accepted"}
				if tc.inventory {
					ack["inventory_batch_id"] = body["inventory_batch_id"]
					ack["observed_asset_count"] = 1
					ack["normalized_asset_count"] = 1
					ack["adapter_type"] = "endpoint-agent"
					ack["compatibility_status"] = "canonical"
					ack["storage_id"] = 1
					ack["collection_id"] = 1
					ack["canonical_collection_id"] = "col_" + strings.Repeat("a", 32)
					if !tc.omit {
						ack["component_count"] = 0
					}
				} else {
					ack["agent_type"] = "endpoint-agent"
					ack["identity_status"] = "active"
				}
				data, _ := json.Marshal(ack)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			send := scheduledSender(id, "ws-synthetic", client, collect, func() (credential.Record, bool, error) { return rec, true, nil })
			if d := send(context.Background(), tc.inventory); d.Accepted != tc.want || d.Retry {
				t.Fatal("receipt decision", d)
			}
		})
	}
}
