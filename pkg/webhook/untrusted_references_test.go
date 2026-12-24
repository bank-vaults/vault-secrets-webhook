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

package webhook

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slok/kubewebhook/v2/pkg/model"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/bank-vaults/vault-secrets-webhook/pkg/common"
)

const (
	webhookJWT        = "webhook-service-account-jwt"
	webhookVaultToken = "webhook-vault-token"
	webhookEnvValue   = "webhook-env-value"
)

func newWebhookWithFakeVault(t *testing.T) (*MutatingWebhook, string) {
	t.Helper()

	jwtPath := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(jwtPath, []byte(webhookJWT), 0o600))

	t.Setenv("VAULT_TOKEN", "")
	t.Setenv("VAULT_TOKEN_PATH", filepath.Join(t.TempDir(), "absent"))
	t.Setenv("VAULT_JWT_FILE", jwtPath)
	t.Setenv("KUBERNETES_NAMESPACE", "webhook")
	t.Setenv("WEBHOOK_TEST_ENV", webhookEnvValue)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/v1/auth/kubernetes/login":
			_, _ = fmt.Fprintf(w, `{"auth":{"client_token":%q}}`, webhookVaultToken)
		case "/v1/secret/data/tenant":
			_, _ = fmt.Fprint(w, `{"data":{"data":{"password":"secret"},"metadata":{}}}`)
		case "/v1/secret/data/large":
			_, _ = fmt.Fprintf(w, `{"data":{"data":{"value":%q},"metadata":{}}}`, strings.Repeat("x", 1<<20))
		case "/v1/auth/token/lookup-self":
			_, _ = fmt.Fprintf(w, `{"data":{"accessor":"accessor","id":%q}}`, r.Header.Get("X-Vault-Token"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	viper.Set("vault_addr", server.URL)
	t.Cleanup(viper.Reset)

	mutatingWebhook, err := NewMutatingWebhook(slog.New(slog.DiscardHandler), fake.NewClientset())
	require.NoError(t, err)

	return mutatingWebhook, jwtPath
}

func TestVaultSecretsMutator_ObjectReferencesCannotReachTheWebhook(t *testing.T) {
	mutatingWebhook, jwtPath := newWebhookWithFakeVault(t)
	review := &model.AdmissionReview{Namespace: "tenant"}
	meta := metav1.ObjectMeta{Name: "object", Namespace: "tenant"}

	tests := map[string]struct {
		key       string
		reference string
		wantErr   string
	}{
		"file": {
			key:       "KEY",
			reference: fmt.Sprintf(`vault:secret/data/tenant#${file %q}`, jwtPath),
			wantErr:   `function "file" not defined`,
		},
		"blob": {
			key:       "KEY",
			reference: fmt.Sprintf(`vault:secret/data/tenant#${blob "file://%s"}`, jwtPath),
			wantErr:   `function "blob" not defined`,
		},
		"env": {
			key:       "KEY",
			reference: `vault:secret/data/tenant#${env "WEBHOOK_TEST_ENV"}`,
			wantErr:   `function "env" not defined`,
		},
		"token passthrough": {
			key:       "VAULT_TOKEN",
			reference: "vault:login",
			wantErr:   "vault:login is not available to untrusted references",
		},
		"token lookup": {
			key:       "KEY",
			reference: "vault:auth/token/lookup-self#id",
			wantErr:   "exposes the client token to untrusted references",
		},
		"template value that contains itself": {
			key:       "KEY",
			reference: `vault:secret/data/tenant#${ $d := dict }${ $_ := set $d "a" $d }${ $d }`,
			wantErr:   "nested too deeply",
		},
	}

	for name, tt := range tests {
		objects := map[string]metav1.Object{
			"secret":    &corev1.Secret{ObjectMeta: meta, Data: map[string][]byte{tt.key: []byte(tt.reference)}},
			"configmap": &corev1.ConfigMap{ObjectMeta: meta, Data: map[string]string{tt.key: tt.reference}},
			"custom resource": &unstructured.Unstructured{Object: map[string]interface{}{
				"apiVersion": "example.com/v1",
				"kind":       "Thing",
				"metadata":   map[string]interface{}{"name": "object", "namespace": "tenant"},
				"spec":       map[string]interface{}{tt.key: tt.reference},
			}},
		}
		// Custom resource fields reach the injector under a fixed name, so the token passthrough never applied to them.
		if tt.key == "VAULT_TOKEN" {
			delete(objects, "custom resource")
		}

		for kind, object := range objects {
			t.Run(name+"/"+kind, func(t *testing.T) {
				_, err := mutatingWebhook.VaultSecretsMutator(t.Context(), review, object)
				require.ErrorContains(t, err, tt.wantErr)
			})
		}
	}
}

func TestVaultSecretsMutator_ObjectReferencesResolveSecretData(t *testing.T) {
	mutatingWebhook, _ := newWebhookWithFakeVault(t)

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "object", Namespace: "tenant"},
		Data: map[string][]byte{
			"KEY":      []byte("vault:secret/data/tenant#password"),
			"TEMPLATE": []byte("vault:secret/data/tenant#${.password | upper}"),
		},
	}

	_, err := mutatingWebhook.VaultSecretsMutator(t.Context(), &model.AdmissionReview{Namespace: "tenant"}, secret)
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{"KEY": []byte("secret"), "TEMPLATE": []byte("SECRET")}, secret.Data)
}

func TestInlineReferencesInCustomResource(t *testing.T) {
	mutatingWebhook, _ := newWebhookWithFakeVault(t)

	tests := map[string]struct{ value, want, wantErr string }{
		"resolves":      {value: "user:${vault:secret/data/tenant#password}@${vault:secret/data/tenant#${.password | upper}}", want: "user:secret@SECRET"},
		"limits copies": {value: strings.Repeat("${vault:secret/data/large#value}", 20), wantErr: "untrusted references need too much time or memory"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			object := &unstructured.Unstructured{Object: map[string]interface{}{
				"apiVersion": "example.com/v1",
				"kind":       "Thing",
				"metadata":   map[string]interface{}{"name": "object", "namespace": "tenant"},
				"spec":       map[string]interface{}{"key": tt.value},
			}}

			_, err := mutatingWebhook.VaultSecretsMutator(t.Context(), &model.AdmissionReview{Namespace: "tenant"}, object)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)

				return
			}
			require.NoError(t, err)
			assert.Equal(t, map[string]interface{}{"key": tt.want}, object.Object["spec"])
		})
	}
}

func TestVaultSecretsMutator_RejectsLoopsInRole(t *testing.T) {
	mutatingWebhook, _ := newWebhookWithFakeVault(t)

	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name:        "object",
		Namespace:   "tenant",
		Annotations: map[string]string{common.VaultRoleAnnotation: "{{ range 3 }}x{{ end }}"},
	}}

	_, err := mutatingWebhook.VaultSecretsMutator(t.Context(), &model.AdmissionReview{Namespace: "tenant"}, pod)
	require.ErrorContains(t, err, "error templating vault_role")
}
