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
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/slok/kubewebhook/v2/pkg/model"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/bank-vaults/vault-secrets-webhook/pkg/common"
)

func TestPodInjectionProfile(t *testing.T) {
	SetConfigDefaults()
	profile := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "vault.security.bank-vaults.io/v1alpha1", "kind": "VaultInjectionProfile",
		"metadata": map[string]interface{}{"name": "app", "namespace": "reports"},
		"spec":     map[string]interface{}{"role": "api", "serviceAccountName": "reports-api", "paths": []interface{}{"secret/data/reports/app"}},
	}}
	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), profile)
	mw := MutatingWebhook{k8sClient: fake.NewClientset(), profiles: client.Resource(profileResource), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	pod := &core.Pod{ObjectMeta: meta.ObjectMeta{Name: "api", Annotations: map[string]string{profileAnnotation: "app"}},
		Spec: core.PodSpec{ServiceAccountName: "reports-api", Containers: []core.Container{{Name: "api", Image: "example/api", Command: []string{"serve"}}}}}
	ctx := context.Background()
	admit := func(p *core.Pod, ns string) error {
		_, err := mw.VaultSecretsMutator(ctx, &model.AdmissionReview{Namespace: ns}, p)
		return err
	}
	injected := pod.DeepCopy()
	require.NoError(t, admit(injected, "reports"))
	app := injected.Spec.Containers[0]
	require.Equal(t, []string{"/vault/vault-env"}, app.Command)
	require.Contains(t, app.Env, core.EnvVar{Name: "VAULT_ROLE", Value: "api"})
	require.Contains(t, app.Env, core.EnvVar{Name: "VAULT_AUTH_METHOD", Value: "kubernetes"})
	require.Contains(t, app.Env, core.EnvVar{Name: "VAULT_ENV_FROM_PATH", Value: "secret/data/reports/app"})
	require.NoError(t, admit(injected, "reports"))
	require.ErrorContains(t, admit(pod.DeepCopy(), "other"), "injection profile other/app not found")
	for _, tc := range []struct{ name, key, value string }{
		{"address", common.VaultAddrAnnotation, "https://vault:8200"},
		{"role", common.VaultRoleAnnotation, "api"},
		{"skip", common.MutateAnnotation, "skip"},
		{"paths", "vault.security.banzaicloud.io/vault-env-from-path", "secret/data/other"},
		{"other webhook", "secrets-webhook.security.bank-vaults.io/provider", "vault"},
		{"agent config", common.VaultAgentGeneratedConfigAnnotation, "injected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pod.DeepCopy()
			p.Annotations[tc.key] = tc.value
			err := admit(p, "reports")
			require.ErrorContains(t, err, "annotation "+tc.key+" conflicts with injection profile app")
			require.ErrorAs(t, err, new(*ProfileDenial))
		})
	}
	t.Run("account", func(t *testing.T) {
		p := pod.DeepCopy()
		p.Spec.ServiceAccountName = "worker"
		require.ErrorContains(t, admit(p, "reports"), "requires ServiceAccount reports-api")
	})
	t.Run("qualified name", func(t *testing.T) {
		p := pod.DeepCopy()
		p.Annotations[profileAnnotation] = "reports/app"
		require.ErrorContains(t, admit(p, "reports"), "expected a local injection profile name")
	})
	t.Run("reserved volume", func(t *testing.T) {
		p := pod.DeepCopy()
		p.Spec.Volumes = []core.Volume{{Name: VaultEnvVolumeName}}
		require.ErrorContains(t, admit(p, "reports"), "reserved volume")
	})
	t.Run("reinvocation with agent and late sidecar", func(t *testing.T) {
		t.Setenv("VAULT_AGENT", "true")
		p := pod.DeepCopy()
		require.NoError(t, admit(p, "reports"))
		require.NotEmpty(t, p.Annotations[common.VaultAgentGeneratedConfigAnnotation])
		p.Spec.Containers = append(p.Spec.Containers, core.Container{Name: "late", Image: "example/sidecar"})
		before := p.DeepCopy()
		require.NoError(t, admit(p, "reports"))
		require.Equal(t, before, p)
		p.Annotations[common.VaultAgentGeneratedConfigAnnotation] = "modified"
		require.ErrorContains(t, admit(p, "reports"), "unexpected generated Vault agent configuration")
	})
	t.Run("incomplete injection", func(t *testing.T) {
		p := injected.DeepCopy()
		p.Spec.Containers[0].Env = nil
		require.ErrorContains(t, admit(p, "reports"), "incomplete injection")
	})
	mw.profiles = nil
	for _, annotations := range []map[string]string{
		nil, {profileAnnotation: "app"}, {"vault.security.bank-vaults.io/reload-on-change": "true"},
	} {
		p := pod.DeepCopy()
		p.Annotations = annotations
		before := p.DeepCopy()
		require.NoError(t, admit(p, "reports"))
		require.Equal(t, before, p)
	}
}
