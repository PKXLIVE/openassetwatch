package hubclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, notAfter time.Time) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "OpenAssetWatch test lab CA"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca testCA) serverCert(t *testing.T, names []string, ips []net.IP, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano() + 1),
		Subject:      pkix.Name{CommonName: "server"},
		NotBefore:    time.Now().Add(-2 * time.Hour), NotAfter: notAfter,
		DNSNames: names, IPAddresses: ips,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// startTLS serves check-in on a loopback TLS listener and returns a base URL
// that names the server as host (for example "localhost").
func startTLS(t *testing.T, cert tls.Certificate, host string) string {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"status":"accepted"}`))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	return "https://" + net.JoinHostPort(host, port)
}

func checkIn(t *testing.T, client *Client) error {
	t.Helper()
	_, err := client.CheckIn(context.Background(), agentCredential(), map[string]string{"health": "healthy"})
	return err
}

func TestCAFileTrustsOnlyItsCAForTheNamedLoopbackHost(t *testing.T) {
	ca := newTestCA(t, time.Now().Add(24*time.Hour))
	cert := ca.serverCert(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now().Add(time.Hour))
	baseURL := startTLS(t, cert, "localhost")
	caFile := writeFile(t, "lab-ca.crt", ca.pem)

	client, err := NewWithCAFile(baseURL, caFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkIn(t, client); err != nil {
		t.Fatalf("trusted CA and matching name must verify: %v", err)
	}

	// The default constructor keeps platform trust and does not learn the lab CA.
	platform, err := New(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkIn(t, platform); err == nil {
		t.Fatal("platform trust accepted a private lab CA")
	}
}

func TestCAFileRejectsUnrelatedCAWrongHostnameAndExpiredCertificates(t *testing.T) {
	ca := newTestCA(t, time.Now().Add(24*time.Hour))
	unrelated := newTestCA(t, time.Now().Add(24*time.Hour))
	expiredCA := newTestCA(t, time.Now().Add(-time.Minute))
	valid := time.Now().Add(time.Hour)
	cases := map[string]struct {
		cert   tls.Certificate
		caPEM  []byte
		dialAs string
	}{
		"unrelated CA":   {ca.serverCert(t, []string{"localhost"}, nil, valid), unrelated.pem, "localhost"},
		"wrong hostname": {ca.serverCert(t, []string{"backend"}, nil, valid), ca.pem, "localhost"},
		"name not IP":    {ca.serverCert(t, []string{"localhost"}, nil, valid), ca.pem, "127.0.0.1"},
		"expired leaf":   {ca.serverCert(t, []string{"localhost"}, nil, time.Now().Add(-time.Minute)), ca.pem, "localhost"},
		"expired CA":     {expiredCA.serverCert(t, []string{"localhost"}, nil, valid), expiredCA.pem, "localhost"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			client, err := NewWithCAFile(startTLS(t, tc.cert, tc.dialAs), writeFile(t, "ca.crt", tc.caPEM))
			if err != nil {
				t.Fatal(err)
			}
			if err := checkIn(t, client); err == nil {
				t.Fatal("certificate verification must fail")
			}
		})
	}
}

func TestCAFileMustContainOnlyCACertificatesAndRequiresHTTPS(t *testing.T) {
	ca := newTestCA(t, time.Now().Add(24*time.Hour))
	leaf := ca.serverCert(t, []string{"localhost"}, nil, time.Now().Add(time.Hour))
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})
	keyDER, _ := x509.MarshalECPrivateKey(ca.key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	for name, data := range map[string][]byte{
		"empty":               nil,
		"not PEM":             []byte("not a certificate"),
		"leaf certificate":    leafPEM,
		"private key present": append(append([]byte{}, ca.pem...), keyPEM...),
		"oversized":           []byte(strings.Repeat("A", maxCAFileBytes+1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewWithCAFile("https://localhost:18443", writeFile(t, "ca.crt", data)); err == nil {
				t.Fatal("unsafe CA file accepted")
			}
		})
	}
	if _, err := NewWithCAFile("https://localhost:18443", filepath.Join(t.TempDir(), "missing.crt")); err == nil {
		t.Fatal("missing CA file accepted")
	}
	if _, err := NewWithCAFile("http://127.0.0.1:8000", writeFile(t, "ca.crt", ca.pem)); err == nil {
		t.Fatal("a CA file must not be combined with cleartext HTTP")
	}
}
