// Copyright © 2026 Contributors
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
	require.Error(t, admit(pod.DeepCopy(), "other"))
	for _, test := range []struct {
		name string
		edit func(*core.Pod)
	}{
		{"account", func(p *core.Pod) { p.Spec.ServiceAccountName = "worker" }},
		{"reload", func(p *core.Pod) { p.Annotations[profileReloadAnnotation] = "true" }},
		{"override", func(p *core.Pod) { p.Annotations["vault.security.banzaicloud.io/vault-addr"] = "https://example.test" }},
		{"skip", func(p *core.Pod) { p.Annotations["vault.security.banzaicloud.io/mutate"] = "skip" }},
		{"qualified name", func(p *core.Pod) { p.Annotations[profileAnnotation] = "reports/app" }},
		{"reserved volume", func(p *core.Pod) { p.Spec.Volumes = []core.Volume{{Name: VaultEnvVolumeName}} }},
	} {
		t.Run(test.name, func(t *testing.T) { p := pod.DeepCopy(); test.edit(p); require.Error(t, admit(p, "reports")) })
	}
	mw.profiles = nil
	require.Error(t, admit(pod.DeepCopy(), "reports"))
	worker := pod.DeepCopy()
	worker.Annotations = nil
	require.NoError(t, admit(worker, "reports"))
	require.Equal(t, []string{"serve"}, worker.Spec.Containers[0].Command)
}
