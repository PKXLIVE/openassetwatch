package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/openassetwatch/openassetwatch/internal/agent/credential"
	"github.com/openassetwatch/openassetwatch/internal/agent/hubclient"
	"github.com/openassetwatch/openassetwatch/internal/agent/identity"
	"github.com/openassetwatch/openassetwatch/internal/agent/supervisor"
	"github.com/openassetwatch/openassetwatch/internal/collector/software"
	"github.com/openassetwatch/openassetwatch/pkg/models"
	"regexp"
	"runtime"
	"strings"
	"time"
)

func newScheduledService(o supervisor.Options) (supervisor.CycleFunc, error) {
	fail := errors.New("invalid scheduled service binding")
	cfg, ok, err := loadAgentFileConfig(o.ConfigPath, true)
	if err != nil || !ok || !strings.HasPrefix(cfg.ServerURL, "https://") {
		return nil, fail
	}
	id, err := readAgentIdentityFile(o.IdentityPath, true)
	if err != nil || id.SiteID != cfg.SiteID {
		return nil, fail
	}
	if o.SoftwareAsset != "" && !regexp.MustCompile("^[A-Za-z0-9._:-]{1,160}$").MatchString(o.SoftwareAsset) {
		return nil, fail
	}
	client, err := hubclient.New(cfg.ServerURL)
	if err != nil {
		return nil, fail
	}
	binding := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join([]string{cfg.ServerURL, id.SiteID, id.AgentID, id.DeploymentID, o.SoftwareAsset}, "\x00"))))
	send := scheduledSender(id, o.SoftwareAsset, client, software.CollectAt, func() (credential.Record, bool, error) { return loadOptionalAgentCredential("") })
	return supervisor.WindowsCycle(o, binding, send), nil
}

type collectSoftware func(context.Context, time.Time) ([]models.SoftwareComponent, []models.SoftwareSourceResult)

func scheduledSender(id identity.Identity, asset string, client *hubclient.Client, collect collectSoftware, load func() (credential.Record, bool, error)) func(context.Context, bool) supervisor.Delivery {
	var pending map[string]any
	var count int
	return func(ctx context.Context, inventory bool) supervisor.Delivery {
		var fail supervisor.Delivery
		record, found, err := load()
		if err != nil || !found || record.Validate() != nil || validateCredentialIdentity(record, id) != nil || ctx.Err() != nil {
			return fail
		}
		var payload map[string]any
		started := time.Now().UTC()
		if inventory {
			if asset == "" {
				return fail
			}
			if pending == nil {
				at := time.Now().UTC()
				components, sources := collect(ctx, at)
				if !completeWindowsSources(components, sources, at) || ctx.Err() != nil {
					return fail
				}
				count = len(components)
				inv := models.Inventory{CollectedAt: at, SiteID: id.SiteID, AgentID: id.AgentID, DeploymentID: id.DeploymentID, SoftwareSources: sources, Assets: []models.Asset{{AssetID: asset, Hostname: asset, Platform: "windows", Architecture: runtime.GOARCH, Components: components}}}
				pending = buildEndpointInventoryPayload(inv, record)
			}
			payload = pending
			started = pending["observed_at"].(time.Time)
		} else {
			payload = boundHeartbeat(id)
		}
		ack, err := client.Deliver(ctx, record, payload, inventory)
		if err != nil {
			if errors.Is(err, hubclient.ErrTransientDelivery) {
				return supervisor.Delivery{Retry: true}
			}
			var reason *hubclient.ResponseError
			if errors.As(err, &reason) && reason.RetryAfter >= 0 {
				switch reason.StatusCode {
				case 408, 429, 500, 502, 503, 504:
					return supervisor.Delivery{Retry: true, RetryAfter: reason.RetryAfter}
				}
			}
			return fail
		}
		const clockSkew = 5 * time.Minute
		if ack.Received.Before(started.Add(-clockSkew)) || ack.Received.After(time.Now().UTC().Add(clockSkew)) {
			return fail
		}
		if !inventory {
			return supervisor.Delivery{Accepted: ack.Identity == "active" && ack.AgentType == "endpoint-agent" && ack.Batch == ""}
		}
		if ack.Batch != pending["inventory_batch_id"] || ack.Observed != 1 || ack.Normalized != 1 || ack.Components == nil || *ack.Components != count || ack.Adapter != "endpoint-agent" || ack.Compatibility != "canonical" || len(ack.Warnings) > 0 || ack.Storage <= 0 || ack.Collection <= 0 || !regexp.MustCompile("^col_[a-f0-9]{32}$").MatchString(ack.Canonical) {
			return fail
		}
		result := supervisor.Delivery{Accepted: true, Observed: started, Receipt: ack.Canonical}
		pending = nil
		return result
	}
}

func completeWindowsSources(components []models.SoftwareComponent, sources []models.SoftwareSourceResult, at time.Time) bool {
	if len(sources) != 2 || components == nil {
		return false
	}
	counts := map[string]int{"windows-uninstall-32": 0, "windows-uninstall-64": 0}
	for _, c := range components {
		if _, ok := counts[c.CollectionSource]; !ok || !c.ObservedAt.Equal(at) || c.InstallScope != "system" {
			return false
		}
		counts[c.CollectionSource]++
	}
	for _, s := range sources {
		n, ok := counts[s.SourceID]
		if !ok || s.Status != "complete" || s.Truncated || s.ErrorCode != "" || s.Platform != "windows" || !s.ObservedAt.Equal(at) || s.RecordCount != n {
			return false
		}
		delete(counts, s.SourceID)
	}
	return true
}
