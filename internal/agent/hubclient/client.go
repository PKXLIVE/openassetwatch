package hubclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	agentcredential "github.com/openassetwatch/openassetwatch/internal/agent/credential"
)

const (
	agentCredentialHeader = "X-OpenAssetWatch-Agent-Credential"
	enrollmentPath        = "/api/v1/agents/enroll"
	checkInPath           = "/api/v1/agents/check-in"
	inventoryPath         = "/api/v1/agents/inventory"
	maxResponseBytes      = 64 << 10
	maxCAFileBytes        = 64 << 10
)

type Client struct {
	baseURL    string
	httpClient *http.Client
}

type EnrollmentRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	InstallationID  string `json:"installation_id,omitempty"`
	DisplayName     string `json:"display_name,omitempty"`
	AgentVersion    string `json:"agent_version,omitempty"`
	Platform        string `json:"platform,omitempty"`
	Architecture    string `json:"architecture,omitempty"`
	AgentType       string `json:"agent_type"`
}

type EnrollmentResponse struct {
	Status          string    `json:"status"`
	SiteID          string    `json:"site_id"`
	AgentID         string    `json:"agent_id"`
	DeploymentID    string    `json:"deployment_id,omitempty"`
	AgentType       string    `json:"agent_type"`
	CredentialID    string    `json:"credential_id"`
	AgentCredential string    `json:"agent_credential"`
	IssuedAt        time.Time `json:"issued_at"`
}

type ResponseError struct {
	RetryAfter time.Duration
	StatusCode int
}

func (err *ResponseError) Error() string {
	return fmt.Sprintf("hub returned HTTP status %d", err.StatusCode)
}

// New returns a client that verifies the hub with the platform's trust store.
func New(baseURL string) (*Client, error) {
	return newClient(baseURL, nil)
}

// NewWithCAFile returns a client that verifies the hub against the CA
// certificates in caFile instead of the platform trust store. The trust is
// scoped to this client and process: no system or user store changes, and
// chain, validity and hostname verification stay on. Use it where the
// platform verifier ignores SSL_CERT_FILE, as Go does on Windows.
func NewWithCAFile(baseURL, caFile string) (*Client, error) {
	parsed, err := validatedBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if parsed.Scheme != "https" {
		return nil, errors.New("a CA file requires an HTTPS server URL")
	}
	roots, err := loadCAFile(caFile)
	if err != nil {
		return nil, err
	}
	return newClient(baseURL, roots)
}

func newClient(baseURL string, roots *x509.CertPool) (*Client, error) {
	parsed, err := validatedBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if roots != nil {
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return &Client{
		baseURL: parsed.String(),
		httpClient: &http.Client{
			Timeout:   15 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func NewWithHTTPClient(baseURL string, client *http.Client) (*Client, error) {
	parsed, err := validatedBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, errors.New("HTTP client is required")
	}
	clone := *client
	clone.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{baseURL: parsed.String(), httpClient: &clone}, nil
}

func (client *Client) Enroll(ctx context.Context, request EnrollmentRequest) (EnrollmentResponse, error) {
	if !agentcredential.ValidEnrollmentToken(request.EnrollmentToken) {
		return EnrollmentResponse{}, errors.New("enrollment token is invalid")
	}
	var response EnrollmentResponse
	if err := client.post(ctx, enrollmentPath, request, "", &response); err != nil {
		return EnrollmentResponse{}, err
	}
	if response.Status != "enrolled" || response.AgentType != "endpoint-agent" ||
		response.SiteID == "" || response.AgentID == "" || response.CredentialID == "" ||
		response.IssuedAt.IsZero() || !agentcredential.ValidAgentCredential(response.AgentCredential) {
		return EnrollmentResponse{}, errors.New("hub enrollment response is invalid")
	}
	return response, nil
}

func (client *Client) CheckIn(ctx context.Context, credential string, payload any) (int, error) {
	return client.postStatus(ctx, checkInPath, payload, credential)
}

func (client *Client) SubmitInventory(ctx context.Context, credential string, payload any) (int, error) {
	return client.postStatus(ctx, inventoryPath, payload, credential)
}

func (client *Client) postStatus(ctx context.Context, path string, payload any, credential string) (int, error) {
	if !agentcredential.ValidAgentCredential(credential) {
		return 0, errors.New("agent credential is invalid")
	}
	return client.doPost(ctx, path, payload, credential, nil, nil)
}

func (client *Client) post(ctx context.Context, path string, payload any, credential string, destination any) error {
	_, err := client.doPost(ctx, path, payload, credential, destination, nil)
	return err
}

func (client *Client) doPost(ctx context.Context, path string, payload any, credential string, destination any, classify func(error) error) (int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, errors.New("encode hub request")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("build hub request")
	}
	request.Header.Set("Content-Type", "application/json")
	if credential != "" {
		request.Header.Set(agentCredentialHeader, credential)
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		if classify != nil && ctx.Err() == nil {
			return 0, classify(err)
		}
		return 0, errors.New("hub request failed")
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
		failure := &ResponseError{StatusCode: response.StatusCode}
		if raw := response.Header.Get("Retry-After"); raw != "" {
			if seconds, err := strconv.ParseUint(raw, 10, 32); err == nil {
				failure.RetryAfter = time.Duration(seconds) * time.Second
			} else if when, err := http.ParseTime(raw); err == nil {
				failure.RetryAfter = max(0, time.Until(when))
			} else {
				failure.RetryAfter = -1
			}
		}
		return response.StatusCode, failure
	}
	if destination == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxResponseBytes+1))
		return response.StatusCode, nil
	}
	limited := &io.LimitedReader{R: response.Body, N: maxResponseBytes + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return response.StatusCode, errors.New("decode hub response")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) || limited.N == 0 {
		return response.StatusCode, errors.New("hub response contains trailing data")
	}
	return response.StatusCode, nil
}

func validatedBaseURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, errors.New("server URL must include scheme and host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("server URL must not include credentials, query, or fragment")
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname())) {
		return nil, errors.New("server URL must use HTTPS outside loopback development")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed, nil
}

// loadCAFile reads a bounded PEM file holding only CA certificates. Any other
// PEM block, such as a private key, rejects the file.
func loadCAFile(path string) (*x509.CertPool, error) {
	invalid := errors.New("CA file must contain only PEM CA certificates")
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("CA file is unavailable")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxCAFileBytes+1))
	if err != nil || len(data) > maxCAFileBytes {
		return nil, errors.New("CA file is unreadable or too large")
	}
	pool := x509.NewCertPool()
	count := 0
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if strings.TrimSpace(string(rest)) != "" {
				return nil, invalid
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, invalid
		}
		certificate, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil || !certificate.IsCA || !certificate.BasicConstraintsValid {
			return nil, invalid
		}
		pool.AddCert(certificate)
		count++
	}
	if count == 0 {
		return nil, invalid
	}
	return pool, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
