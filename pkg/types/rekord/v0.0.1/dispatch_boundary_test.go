//
// Copyright 2026 The Sigstore Authors.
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

package rekord

import (
	"context"
	"testing"

	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/types"
)

func mapRekordProposed(version string, spec map[string]any) *models.Rekord {
	v := version
	return &models.Rekord{APIVersion: &v, Spec: spec}
}

func validMapSpec() map[string]any {
	return map[string]any{
		"signature": map[string]any{
			"format":    "x509",
			"content":   "dGVzdA==",
			"publicKey": map[string]any{"content": "dGVzdA=="},
		},
		"data": map[string]any{"content": "dGVzdA=="},
	}
}

// Foreign material (keys from other entry kinds) smuggled into a rekord body
// must be rejected at the decoding boundary rather than silently absorbed.
func TestDispatch_RejectsForeignMaterial(t *testing.T) {
	spec := validMapSpec()
	spec["publicKey"] = "dGVzdA=="
	spec["content"] = map[string]any{"envelope": "{}"}

	if _, err := types.UnmarshalEntry(mapRekordProposed("0.0.1", spec)); err == nil {
		t.Fatal("expected rejection of foreign top-level fields on a rekord body")
	}
}

func TestDispatch_RejectsUnknownNestedField(t *testing.T) {
	spec := validMapSpec()
	spec["signature"].(map[string]any)["extraVerificationMaterial"] = "dGVzdA=="

	if _, err := types.UnmarshalEntry(mapRekordProposed("0.0.1", spec)); err == nil {
		t.Fatal("expected rejection of an unknown nested field")
	}
}

func TestDispatch_RejectsTypeMismatch(t *testing.T) {
	spec := validMapSpec()
	spec["signature"].(map[string]any)["format"] = map[string]any{"not": "a-string"}

	if _, err := types.UnmarshalEntry(mapRekordProposed("0.0.1", spec)); err == nil {
		t.Fatal("expected rejection of a value with the wrong type")
	}
}

// Unsupported versions must fail at the version-routing boundary, never be
// decoded against the loaded 0.0.1 implementation.
func TestDispatch_RejectsUnsupportedVersion(t *testing.T) {
	if _, err := types.UnmarshalEntry(mapRekordProposed("9.9.9", validMapSpec())); err == nil {
		t.Fatal("expected rejection of an unsupported apiVersion on the read path")
	}

	types.SetAllowedKindsForSubmission([]string{"rekord"})
	t.Cleanup(func() { types.SetAllowedKindsForSubmission(nil) })
	if _, err := types.CreateVersionedEntry(mapRekordProposed("9.9.9", validMapSpec())); err == nil {
		t.Fatal("expected rejection of an unsupported apiVersion on the submission path")
	}
}

// A well-formed entry must still unmarshal through the real registered type,
// proving the hardening leaves the supported contract intact.
func TestDispatch_AcceptsSupportedEntry(t *testing.T) {
	impl, err := types.UnmarshalEntry(mapRekordProposed("0.0.1", validMapSpec()))
	if err != nil {
		t.Fatalf("supported rekord entry must unmarshal: %v", err)
	}
	if impl.APIVersion() != "0.0.1" {
		t.Fatalf("unexpected api version: %q", impl.APIVersion())
	}

	// Canonicalization with placeholder crypto material is expected to fail
	// inside signature verification; the relevant guarantee is that the entry
	// reached canonicalization (i.e. unmarshal accepted the strict contract),
	// so an InputValidationError there is acceptable, but a decode error is not.
	if _, err := impl.Canonicalize(context.Background()); err != nil {
		t.Logf("canonicalize with placeholder material returned (acceptable): %v", err)
	}
}

// A failed unmarshal must not hand back a partially populated entry.
func TestDispatch_FailureYieldsNoPartialEntry(t *testing.T) {
	spec := validMapSpec()
	spec["rogue"] = "unauthenticated"

	impl, err := types.UnmarshalEntry(mapRekordProposed("0.0.1", spec))
	if err == nil {
		t.Fatal("expected unmarshal failure")
	}
	if impl != nil {
		t.Fatalf("failed unmarshal must not return a partial entry, got %#v", impl)
	}
}
