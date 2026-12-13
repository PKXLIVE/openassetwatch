package hubclient

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/openassetwatch/openassetwatch/internal/agent/credential"
	"golang.org/x/sys/windows"
	"net"
	"time"
)

// Receipt covers the strict check-in and inventory response contracts.
type Receipt struct {
	Status        string    `json:"status"`
	Site          string    `json:"site_id"`
	Agent         string    `json:"agent_id"`
	Credential    string    `json:"credential_id"`
	Authority     string    `json:"source_authority"`
	Received      time.Time `json:"received_at"`
	AgentType     string    `json:"agent_type"`
	Identity      string    `json:"identity_status"`
	Batch         string    `json:"inventory_batch_id"`
	Storage       int       `json:"storage_id"`
	Collection    int       `json:"collection_id"`
	Canonical     string    `json:"canonical_collection_id"`
	Observed      int       `json:"observed_asset_count"`
	Normalized    int       `json:"normalized_asset_count"`
	Components    *int      `json:"component_count"`
	Evaluation    string    `json:"reevaluation_state"`
	Adapter       string    `json:"adapter_type"`
	Compatibility string    `json:"compatibility_status"`
	Warnings      []string  `json:"warnings"`
	Message       string    `json:"message"`
}

func (client *Client) Deliver(ctx context.Context, r credential.Record, payload any, inventory bool) (Receipt, error) {
	if err := r.Validate(); err != nil {
		return Receipt{}, err
	}
	path := checkInPath
	if inventory {
		path = inventoryPath
	}
	var ack Receipt
	if _, err := client.doPost(ctx, path, payload, r.Credential, &ack, deliveryFailure); err != nil {
		return Receipt{}, err
	}
	if ack.Site != r.SiteID || ack.Agent != r.AgentID || ack.Credential != r.CredentialID || ack.Authority != "authenticated-endpoint" || ack.Received.IsZero() || ack.Status != "accepted" {
		return Receipt{}, errors.New("unconfirmed delivery")
	}
	return ack, nil
}

// A transport failure contains the request URL. Return only a safe category
// and leave backoff and attempt limits to the scheduled supervisor.
var ErrTransientDelivery = errors.New("temporary delivery failure")

func deliveryFailure(err error) error {
	var trust *tls.CertificateVerificationError
	var dns *net.DNSError
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.As(err, &trust):
	case errors.As(err, &dns):
		if !dns.IsNotFound && (dns.IsTemporary || dns.IsTimeout) {
			return ErrTransientDelivery
		}
	case errors.Is(err, windows.WSAECONNREFUSED), errors.Is(err, windows.WSAECONNRESET), errors.Is(err, windows.WSAETIMEDOUT):
		return ErrTransientDelivery
	}
	return errors.New("hub request failed")
}
