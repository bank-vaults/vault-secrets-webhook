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

// Package v1alpha1 contains the namespaced injection profile API.
// +groupName=vault.security.bank-vaults.io
package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// VaultInjectionProfile selects defaults for vault-env injection in a namespace.
// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Namespaced
type VaultInjectionProfile struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              VaultInjectionProfileSpec `json:"spec"`
}

// VaultInjectionProfileSpec is managed by the platform. Vault policies enforce access.
type VaultInjectionProfileSpec struct {
	// ServiceAccountName must match the Pod's ServiceAccount.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	ServiceAccountName string `json:"serviceAccountName"`

	// Role names the Kubernetes auth role in Vault.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Role string `json:"role"`

	// Paths lists unversioned KV v2 data paths imported into the environment.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=100
	// +kubebuilder:validation:items:MaxLength=512
	// +kubebuilder:validation:items:Pattern=`^[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*/data/[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$`
	// +kubebuilder:validation:items:XValidation:rule="self.split('/').filter(s, s == 'data').size() == 1",message="use exactly one data segment"
	// +listType=set
	Paths []string `json:"paths"`
}
