// Copyright © 2025 Bank-Vaults Maintainers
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
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/slok/kubewebhook/v2/pkg/model"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/bank-vaults/vault-secrets-webhook/pkg/common"
)

func TestNewVaultClientMetrics(t *testing.T) {
	prometheus.DefaultRegisterer.MustRegister(vaultAuthAttemptsCount)
	prometheus.DefaultRegisterer.MustRegister(vaultAuthAttemptsErrorsCount)
	logger := slog.New(slog.DiscardHandler)

	// Skip trying to read the namespace from the file
	require.NoError(t, os.Setenv("KUBERNETES_NAMESPACE", "test-namespace"))

	tests := []struct {
		name          string
		vaultConfig   VaultConfig
		expectedError bool
		setupK8s      func(t *testing.T) *fake.Clientset
		handler       http.HandlerFunc
	}{
		{
			name: "successful vault client creation with service account token",
			vaultConfig: VaultConfig{
				Addr:                "https://vault.example.com",
				SkipVerify:          true,
				Role:                "test-role",
				Path:                "kubernetes",
				VaultServiceAccount: "test-sa",
				ObjectNamespace:     "test-namespace",
			},
			setupK8s: func(t *testing.T) *fake.Clientset {
				return fake.NewClientset(
					&corev1.ServiceAccount{
						ObjectMeta: metav1.ObjectMeta{
							Name:      "test-sa",
							Namespace: "test-namespace",
						},
						Secrets: []corev1.ObjectReference{
							{
								Name: "test-sa-token-xyz",
							},
						},
					},
					&corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{
							Name:      "test-sa-token-xyz",
							Namespace: "test-namespace",
						},
						Data: map[string][]byte{
							"token": []byte("test-token"),
						},
						Type: corev1.SecretTypeServiceAccountToken,
					},
				)
			},
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, err := w.Write([]byte(`{"auth": {"client_token": "test-token"}}`))
				require.NoError(t, err)
			},
			expectedError: false,
		},
		{
			name: "error when service account not found",
			vaultConfig: VaultConfig{
				Addr:                "https://127.0.0.1:8082",
				SkipVerify:          true,
				Role:                "test-role",
				Path:                "kubernetes",
				VaultServiceAccount: "non-existent-sa",
				ObjectNamespace:     "test-namespace",
			},
			setupK8s: func(t *testing.T) *fake.Clientset {
				return fake.NewClientset()
			},
			expectedError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vaultAuthAttemptsCount.Reset()
			vaultAuthAttemptsErrorsCount.Reset()

			k8sClient := tt.setupK8s(t)
			mw, err := NewMutatingWebhook(logger, k8sClient)
			require.NoError(t, err)

			if tt.handler != nil {
				server := httptest.NewServer(tt.handler)
				tt.vaultConfig.Addr = server.URL
				defer server.Close()
			}

			client, err := mw.newVaultClient(t.Context(), tt.vaultConfig)

			assert.Equal(t, float64(1), testutil.ToFloat64(vaultAuthAttemptsCount.WithLabelValues()), "vaultAuthAttemptsCount should be incremented")
			if tt.expectedError {
				assert.Equal(t, float64(1), testutil.ToFloat64(vaultAuthAttemptsErrorsCount.WithLabelValues("kubernetes_error")), "vaultAuthAttemptsErrorsCount should be incremented on error")
				assert.Error(t, err)
				assert.Nil(t, client)
			} else {
				assert.Equal(t, float64(0), testutil.ToFloat64(vaultAuthAttemptsErrorsCount.WithLabelValues("kubernetes_error")), "vaultAuthAttemptsErrorsCount should not be incremented on success")
				assert.NoError(t, err)
				assert.NotNil(t, client)
			}
		})
	}
}

func TestParseVaultConfigRejectsObjectAddr(t *testing.T) {
	tests := []struct {
		name      string
		addr      string
		allowlist string
		wantErr   bool
	}{
		{
			name:    "PoC IMDS address from object annotation is rejected",
			addr:    "http://169.254.169.254/latest/meta-data/",
			wantErr: true,
		},
		{
			name:    "non-allowlisted external address from object annotation is rejected",
			addr:    "https://evil.attacker.com",
			wantErr: true,
		},
		{
			name:      "userinfo-bearing address from object annotation is rejected",
			addr:      "https://attacker:pw@vault.prod.svc:8200",
			allowlist: "https://vault.prod.svc:8200",
			wantErr:   true,
		},
		{
			name:      "allowlisted address from object annotation passes validation",
			addr:      "https://vault.prod.svc:8200",
			allowlist: "https://vault.prod.svc:8200",
			wantErr:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Set("vault_addr_allowlist", tt.allowlist)
			t.Cleanup(viper.Reset)

			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{common.VaultAddrAnnotation: tt.addr},
				},
			}

			_, err := parseVaultConfig(pod, &model.AdmissionReview{})

			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "rejected Vault address from object annotation")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestParseVaultConfigDefaultRequestsStayWithinLimits(t *testing.T) {
	tests := map[string]struct {
		env               map[string]string
		wantCPURequest    string
		wantMemoryRequest string
	}{
		"defaults": {
			wantCPURequest:    "100m",
			wantMemoryRequest: "256Mi",
		},
		"lower limits cap the default requests": {
			env:               map[string]string{"VAULT_ENV_CPU_LIMIT": "50m", "VAULT_ENV_MEMORY_LIMIT": "128Mi"},
			wantCPURequest:    "50m",
			wantMemoryRequest: "128Mi",
		},
		"higher limits leave the default requests": {
			env:               map[string]string{"VAULT_ENV_CPU_LIMIT": "1", "VAULT_ENV_MEMORY_LIMIT": "512Mi"},
			wantCPURequest:    "100m",
			wantMemoryRequest: "256Mi",
		},
		"configured requests are kept": {
			env: map[string]string{
				"VAULT_ENV_CPU_REQUEST": "20m", "VAULT_ENV_CPU_LIMIT": "50m",
				"VAULT_ENV_MEMORY_REQUEST": "64Mi", "VAULT_ENV_MEMORY_LIMIT": "128Mi",
			},
			wantCPURequest:    "20m",
			wantMemoryRequest: "64Mi",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			for key, value := range tt.env {
				viper.Set(key, value)
			}
			t.Cleanup(viper.Reset)

			vaultConfig, err := parseVaultConfig(&corev1.Pod{}, &model.AdmissionReview{})
			require.NoError(t, err)

			assert.Equal(t, tt.wantCPURequest, vaultConfig.EnvCPURequest.String())
			assert.Equal(t, tt.wantMemoryRequest, vaultConfig.EnvMemoryRequest.String())
		})
	}
}

func TestParseVaultConfig_RegistrySkipVerifyAnnotationNeedsOperatorOptIn(t *testing.T) {
	tests := map[string]struct {
		operatorAllows bool
		want           bool
	}{
		"ignored without operator opt-in": {operatorAllows: false, want: false},
		"applies with operator opt-in":    {operatorAllows: true, want: true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			viper.Set("registry_allow_object_skip_verify", tt.operatorAllows)
			t.Cleanup(viper.Reset)

			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{common.RegistrySkipVerifyAnnotation: "true"},
				},
			}

			config, err := parseVaultConfig(pod, &model.AdmissionReview{})

			require.NoError(t, err)
			assert.Equal(t, tt.want, config.RegistrySkipVerify)
		})
	}
}

func TestMutatePodWebhookToken(t *testing.T) {
	agent := map[string]string{common.VaultAgentAnnotation: "true"}
	tests := map[string]struct {
		copyToPods  string
		annotations map[string]string
		wantInPod   bool
	}{
		"copied by default":                   {wantInPod: true},
		"copied by default, agent":            {annotations: agent, wantInPod: true},
		"not copied when switched off":        {copyToPods: "false"},
		"not copied when switched off, agent": {copyToPods: "false", annotations: agent},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Setenv("VAULT_COPY_TOKEN_TO_PODS", tt.copyToPods)
			viper.Set("vault_token", "webhook-token")
			t.Cleanup(viper.Reset)
			SetConfigDefaults()

			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Annotations: tt.annotations},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:    "app",
						Image:   "myimage",
						Command: []string{"/bin/bash"},
						Env:     []corev1.EnvVar{{Name: "SECRET", Value: "vault:secret/data/app#key"}},
					}},
				},
			}
			vaultConfig, err := parseVaultConfig(pod, &model.AdmissionReview{})
			require.NoError(t, err)
			mw := &MutatingWebhook{
				k8sClient: fake.NewClientset(),
				registry:  &MockRegistry{},
				logger:    slog.New(slog.DiscardHandler),
			}

			err = mw.MutatePod(t.Context(), pod, vaultConfig, false)
			require.NoError(t, err)

			mutatedPod, err := json.Marshal(pod)
			require.NoError(t, err)
			require.Contains(t, string(mutatedPod), "/vault/vault-env")
			assert.Equal(t, tt.wantInPod, strings.Contains(string(mutatedPod), "webhook-token"))
		})
	}
}
