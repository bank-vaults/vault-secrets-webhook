// Copyright © 2021 Banzai Cloud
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

package webhook

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestIsAllowedToCache(t *testing.T) {
	t.Parallel()

	tests := []struct {
		container    *corev1.Container
		allowToCache bool
	}{
		{
			container: &corev1.Container{
				Name:  "app",
				Image: "foo:bar",
			},
			allowToCache: true,
		},
		{
			container: &corev1.Container{
				Name:  "app",
				Image: "foo",
			},
			allowToCache: false,
		},
		{
			container: &corev1.Container{
				Name:  "app",
				Image: "foo:latest",
			},
			allowToCache: false,
		},
		{
			container: &corev1.Container{
				Name:            "app",
				Image:           "foo:bar",
				ImagePullPolicy: corev1.PullAlways,
			},
			allowToCache: false,
		},
	}

	for _, test := range tests {
		allowToCache := IsAllowedToCache(test.container)
		if test.allowToCache != allowToCache {
			t.Errorf("IsAllowedToCache() != %v", test.allowToCache)
		}
	}
}

func newRecordingServer(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)

	return server, &requests
}

func TestGetImageConfig_LocalRegistry(t *testing.T) {
	tests := map[string]struct {
		hostname          bool
		skipVerify        bool
		operatorAllows    bool
		wantRegistryAsked bool
	}{
		"address is not contacted":              {},
		"address is not contacted, skip verify": {skipVerify: true},
		"hostname is not contacted":             {hostname: true},
		"contacted when the operator allows it": {operatorAllows: true, wantRegistryAsked: true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			viper.Set("registry_allow_local_addr", tt.operatorAllows)
			t.Cleanup(viper.Reset)

			server, requests := newRecordingServer(t, http.StatusNotFound, "")
			registry := strings.TrimPrefix(server.URL, "http://")
			if tt.hostname {
				_, port, err := net.SplitHostPort(registry)
				require.NoError(t, err)
				registry = "localhost:" + port
			}
			container := &corev1.Container{Name: "app", Image: registry + "/app:v1"}

			_, err := NewRegistry().GetImageConfig(t.Context(), fake.NewClientset(), "tenant", tt.skipVerify, container, &corev1.PodSpec{})

			require.ErrorContains(t, err, "failed to fetch the config of image")
			assert.Equal(t, tt.wantRegistryAsked, requests.Load() > 0)
		})
	}
}

func TestGetImageConfig_ErrorHidesTheRegistryResponse(t *testing.T) {
	viper.Set("registry_allow_local_addr", true)
	t.Cleanup(viper.Reset)

	server, _ := newRecordingServer(t, http.StatusForbidden, "internal-response-body")
	container := &corev1.Container{Name: "app", Image: strings.TrimPrefix(server.URL, "http://") + "/app:v1"}

	_, err := NewRegistry().GetImageConfig(t.Context(), fake.NewClientset(), "tenant", false, container, &corev1.PodSpec{})

	require.ErrorContains(t, err, "failed to fetch the config of image")
	assert.NotContains(t, err.Error(), "internal-response-body")
}

func TestGetImageConfig_LookalikeACRHostGetsNoAzureToken(t *testing.T) {
	identity, tokenRequests := newRecordingServer(t, http.StatusOK, `{"access_token":"webhook-azure-token","expires_on":"4102444800","resource":"https://management.azure.com","token_type":"Bearer"}`)
	// Keeps the Azure credential chain off real identities such as a developer's CLI login.
	t.Setenv("AZURE_TOKEN_CREDENTIALS", "ManagedIdentityCredential")
	t.Setenv("IDENTITY_ENDPOINT", identity.URL)
	t.Setenv("IDENTITY_HEADER", "header")

	container := &corev1.Container{Name: "app", Image: "registry.azurecr.io.attacker.invalid/app:v1"}

	_, err := NewRegistry().GetImageConfig(t.Context(), fake.NewClientset(), "tenant", false, container, &corev1.PodSpec{})

	require.Error(t, err)
	assert.Zero(t, tokenRequests.Load())
}

func TestDenyLocalAddresses(t *testing.T) {
	denied := []string{
		"127.0.0.1:443",
		"[::1]:443",
		"0.0.0.0:443",
		"[::]:443",
		"169.254.169.254:80",
		"[::ffff:169.254.169.254]:80",
		"[64:ff9b::a9fe:a9fe]:80",
		"[fe80::1%eth0]:443",
		"224.0.0.1:443",
		"[fd00:ec2::254]:80",
		"[fd00:ec2::23]:80",
		"[fd20:ce::254]:80",
		"100.100.100.200:80",
		"168.63.129.16:80",
	}
	for _, address := range denied {
		t.Run("denied/"+address, func(t *testing.T) {
			require.ErrorContains(t, denyLocalAddresses("tcp", address, nil), "is not allowed")
		})
	}

	allowed := []string{
		"10.0.0.5:5000",
		"172.16.0.1:443",
		"192.168.1.10:443",
		"140.82.112.33:443",
		"[64:ff9b::8c52:7021]:443",
		"[fd12:3456:789a::1]:443",
		"[2606:4700::6810:1]:443",
	}
	for _, address := range allowed {
		t.Run("allowed/"+address, func(t *testing.T) {
			require.NoError(t, denyLocalAddresses("tcp", address, nil))
		})
	}

	t.Run("unparsable address is refused", func(t *testing.T) {
		require.ErrorContains(t, denyLocalAddresses("tcp", "not-an-address", nil), "failed to parse")
	})

	t.Run("operator opt-out", func(t *testing.T) {
		viper.Set("registry_allow_local_addr", true)
		t.Cleanup(viper.Reset)

		require.NoError(t, denyLocalAddresses("tcp", "127.0.0.1:443", nil))
	})
}
