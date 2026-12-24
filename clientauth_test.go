// Copyright © 2026 Bank-Vaults Maintainers
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) testCA {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca testCA) issue(t *testing.T, usage x509.ExtKeyUsage) (certPEM []byte, keyPEM []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.Public(), ca.key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, data, 0o600))

	return path
}

func TestHTTPServerClientAuth(t *testing.T) {
	ca := newTestCA(t)
	servingCert, servingKey := ca.issue(t, x509.ExtKeyUsageServerAuth)
	certFile, keyFile := writeFile(t, "tls.crt", servingCert), writeFile(t, "tls.key", servingKey)

	clientCert := func(issuer testCA, usage x509.ExtKeyUsage) *tls.Certificate {
		certPEM, keyPEM := issuer.issue(t, usage)
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		require.NoError(t, err)

		return &cert
	}

	const rejectedInHandshake = 0
	tests := []struct {
		name       string
		requireCA  bool
		clientCert *tls.Certificate
		path       string
		wantStatus int
	}{
		{name: "no client CA, no certificate", path: "/secrets", wantStatus: http.StatusOK},
		{name: "secrets without certificate", requireCA: true, path: "/secrets", wantStatus: http.StatusUnauthorized},
		{name: "unclean path without certificate", requireCA: true, path: "/healthz/../secrets", wantStatus: http.StatusUnauthorized},
		{name: "health check without certificate", requireCA: true, path: "/healthz", wantStatus: http.StatusOK},
		{name: "metrics without certificate", requireCA: true, path: "/metrics", wantStatus: http.StatusOK},
		{name: "trusted certificate", requireCA: true, clientCert: clientCert(ca, x509.ExtKeyUsageClientAuth), path: "/secrets", wantStatus: http.StatusOK},
		{name: "certificate from another CA", requireCA: true, clientCert: clientCert(newTestCA(t), x509.ExtKeyUsageClientAuth), path: "/secrets", wantStatus: rejectedInHandshake},
		{name: "server certificate from the same CA", requireCA: true, clientCert: clientCert(ca, x509.ExtKeyUsageServerAuth), path: "/secrets", wantStatus: rejectedInHandshake},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

			clientCAFile := ""
			if tt.requireCA {
				clientCAFile = writeFile(t, "ca.crt", ca.pem)
			}

			configured := newHTTPServer(certFile, keyFile, clientCAFile, "", mux)
			server := httptest.NewUnstartedServer(configured.Handler)
			server.TLS = configured.TLSConfig
			server.StartTLS()
			defer server.Close()

			clientTLS := &tls.Config{InsecureSkipVerify: true}
			if tt.clientCert != nil {
				// Send the certificate even when the server does not list its issuer.
				clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return tt.clientCert, nil }
			}
			transport := &http.Transport{TLSClientConfig: clientTLS}
			defer transport.CloseIdleConnections()

			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+tt.path, nil)
			require.NoError(t, err)
			response, err := transport.RoundTrip(request)
			if tt.wantStatus == rejectedInHandshake {
				if err == nil {
					_ = response.Body.Close()
				}
				require.ErrorContains(t, err, "tls: ")

				return
			}
			require.NoError(t, err)
			defer func() { _ = response.Body.Close() }()
			assert.Equal(t, tt.wantStatus, response.StatusCode)
		})
	}
}

func TestLoadClientCAs(t *testing.T) {
	_, err := loadClientCAs(filepath.Join(t.TempDir(), "missing.crt"))
	require.ErrorContains(t, err, "reading client CA file")

	_, err = loadClientCAs(writeFile(t, "ca.crt", []byte("not a certificate")))
	require.ErrorContains(t, err, "no valid certificate")
}
