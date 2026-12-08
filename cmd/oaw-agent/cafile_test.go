package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// privateCAServer runs a loopback TLS hub whose certificate chains only to a
// private CA, the way the local Control Tower edge does. It returns the base
// URL and a PEM file holding that CA.
func privateCAServer(t *testing.T, handler http.Handler) (string, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent test lab CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	caFile := filepath.Join(t.TempDir(), "lab-ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return "https://localhost:" + port, caFile
}

func testAgentCredential() string {
	return "oaw_agent_v1." + strings.Repeat("a", 32) + "." + strings.Repeat("B", 43)
}

func TestOnDemandCycleUsesProcessScopedCAFile(t *testing.T) {
	var paths []string
	var inventoryCredential string
	serverURL, caFile := privateCAServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/agents/enroll":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "enrolled", "site_id": "site-test", "agent_id": "agent_" + strings.Repeat("1", 32),
				"agent_type": "endpoint-agent", "credential_id": "acred_" + strings.Repeat("2", 32),
				"agent_credential": testAgentCredential(), "issued_at": time.Now().UTC(),
			})
		case "/api/v1/agents/inventory":
			inventoryCredential = r.Header.Get("X-OpenAssetWatch-Agent-Credential")
			_, _ = w.Write([]byte(`{"status":"accepted"}`))
		default:
			_, _ = w.Write([]byte(`{"status":"accepted"}`))
		}
	}))
	// t.TempDir() is group/other-readable under a POSIX 022 umask, which the
	// private-state checks rightly refuse. Let enrollment create its own 0700
	// state directory, as the credential package tests do.
	state := filepath.Join(t.TempDir(), "state")
	credential := filepath.Join(state, "credential.json")
	identity := filepath.Join(state, "identity.json")
	token := "oaw_agent_enroll_v1." + strings.Repeat("a", 32) + "." + strings.Repeat("C", 43) + "\n"

	for _, output := range []string{credential, identity} {
		if _, err := os.Lstat(output); !os.IsNotExist(err) {
			t.Fatalf("agent output exists before enrollment: %v", err)
		}
	}

	var stdout, stderr bytes.Buffer
	// Platform trust alone cannot verify the private CA. The attempt must pass
	// every local precondition and fail at the TLS handshake, before any HTTP
	// request reaches the hub, and store nothing.
	code := runEnroll([]string{"--server-url", serverURL, "--enrollment-token-stdin",
		"--credential-file", credential, "--identity-file", identity}, strings.NewReader(token), &stdout, &stderr)
	if code != 1 || stderr.String() != "endpoint-agent enrollment failed\n" {
		t.Fatalf("untrusted enrollment code=%d stderr=%q", code, stderr.String())
	}
	if len(paths) != 0 {
		t.Fatalf("untrusted connection delivered requests %v", paths)
	}
	for _, output := range []string{credential, identity} {
		if _, err := os.Lstat(output); !os.IsNotExist(err) {
			t.Fatalf("failed enrollment left agent output: %v", err)
		}
	}

	stdout.Reset()
	stderr.Reset()
	code = runEnroll([]string{"--server-url", serverURL, "--ca-file", caFile, "--enrollment-token-stdin",
		"--credential-file", credential, "--identity-file", identity}, strings.NewReader(token), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("enroll code=%d stderr=%q", code, stderr.String())
	}
	code = run([]string{"check-in", "--server-url", serverURL, "--ca-file", caFile,
		"--credential-file", credential, "--identity-file", identity}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("check-in code=%d stderr=%q", code, stderr.String())
	}
	inventory := writeTempJSON(t, []byte(`{"schema_version":"oaw.inventory.v1","site_id":"site-test","assets":[]}`))
	code = run([]string{"submit", "--server-url", serverURL, "--ca-file", caFile,
		"--credential-file", credential, "--file", inventory}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("submit code=%d stderr=%q", code, stderr.String())
	}
	want := []string{"/api/v1/agents/enroll", "/api/v1/agents/check-in", "/api/v1/agents/inventory"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("paths=%v want %v", paths, want)
	}
	if inventoryCredential != testAgentCredential() {
		t.Fatal("inventory was not credential-bound")
	}
	if strings.Contains(stdout.String()+stderr.String(), testAgentCredential()) {
		t.Fatal("credential printed")
	}
}

func TestCAFileIsRefusedWhereItCannotApply(t *testing.T) {
	serverURL, caFile := privateCAServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("no request expected")
	}))
	identity := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(identity, []byte(`{"agent_id":"agent-local","site_id":"site-test","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	inventory := writeTempJSON(t, []byte(`{"schema_version":"oaw.inventory.v1","site_id":"site-test","assets":[]}`))
	missingCredential := filepath.Join(t.TempDir(), "absent-credential.json")
	cases := map[string][]string{
		// Unbound legacy routes never receive process-scoped trust.
		"check-in without credential": {"check-in", "--server-url", serverURL, "--ca-file", caFile,
			"--credential-file", missingCredential, "--identity-file", identity},
		"submit without credential": {"submit", "--server-url", serverURL, "--ca-file", caFile,
			"--credential-file", missingCredential, "--file", inventory},
		"cleartext URL": {"submit", "--server-url", "http://127.0.0.1:1", "--ca-file", caFile,
			"--credential-file", missingCredential, "--file", inventory},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), errCAFileNeedsCredential) {
				t.Fatalf("code=%d stderr=%q", code, stderr.String())
			}
		})
	}
}
