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

package types

import (
	"testing"

	"github.com/sigstore/rekor/pkg/generated/models"
)

// validRekordSpec is a schema-valid rekord v0.0.1 spec carried as the generic
// map representation produced by encoding/json on the write path.
func validRekordSpec() map[string]any {
	return map[string]any{
		"signature": map[string]any{
			"format":    "x509",
			"content":   "dGVzdA==",
			"publicKey": map[string]any{"content": "dGVzdA=="},
		},
		"data": map[string]any{"content": "dGVzdA=="},
	}
}

func TestDecodeEntry_AcceptsValidContract(t *testing.T) {
	var got models.RekordV001Schema
	if err := DecodeEntry(validRekordSpec(), &got); err != nil {
		t.Fatalf("valid rekord spec must decode: %v", err)
	}
	if got.Signature == nil || got.Signature.Format == nil || *got.Signature.Format != "x509" {
		t.Errorf("signature.format not decoded per contract: %+v", got.Signature)
	}
	// base64 content must be materialized as raw bytes, not left as a string
	if string(got.Data.Content) != "test" {
		t.Errorf("data.content was not base64-decoded: %q", string(got.Data.Content))
	}
	if string(*got.Signature.Content) != "test" {
		t.Errorf("signature.content was not base64-decoded: %q", string(*got.Signature.Content))
	}
}

func TestDecodeEntry_RejectsUnknownTopLevelField(t *testing.T) {
	spec := validRekordSpec()
	// a field that belongs to no rekord v0.0.1 contract must not be silently
	// swallowed (which would let foreign/other-type material ride along).
	spec["attestation"] = "dGVzdA=="

	var got models.RekordV001Schema
	if err := DecodeEntry(spec, &got); err == nil {
		t.Fatal("expected rejection of unknown top-level field, got nil")
	}
}

func TestDecodeEntry_RejectsUnknownNestedField(t *testing.T) {
	spec := validRekordSpec()
	sig := spec["signature"].(map[string]any)
	// another type's key (hashedrekord/intoto style material) injected into
	// the rekord signature object.
	sig["publicKeyHash"] = "deadbeef"

	var got models.RekordV001Schema
	if err := DecodeEntry(spec, &got); err == nil {
		t.Fatal("expected rejection of unknown nested field, got nil")
	}
}

func TestDecodeEntry_RejectsTypeMismatch(t *testing.T) {
	spec := validRekordSpec()
	// object where the contract expects a string -> must error rather than be
	// coerced or dropped.
	spec["signature"].(map[string]any)["format"] = map[string]any{"not": "a-string"}

	var got models.RekordV001Schema
	if err := DecodeEntry(spec, &got); err == nil {
		t.Fatal("expected rejection of type-mismatched value, got nil")
	}
}

func TestDecodeEntry_RejectsInvalidBase64(t *testing.T) {
	spec := validRekordSpec()
	spec["signature"].(map[string]any)["content"] = "%%%not-base64%%%"

	var got models.RekordV001Schema
	if err := DecodeEntry(spec, &got); err == nil {
		t.Fatal("expected rejection of invalid base64, got nil")
	}
}

func TestDecodeEntry_DoesNotPartiallyMutateOnError(t *testing.T) {
	// pre-seed the destination; a failing decode must leave it exactly as it
	// was so no half-populated entry can reach the log.
	seed := models.RekordV001Schema{
		Signature: &models.RekordV001SchemaSignature{Format: strPtr("pgp")},
	}
	bad := validRekordSpec()
	bad["signature"].(map[string]any)["rogue"] = 1

	if err := DecodeEntry(bad, &seed); err == nil {
		t.Fatal("expected decode error, got nil")
	}
	if seed.Signature == nil || seed.Signature.Format == nil {
		t.Fatal("destination was wiped on failed decode")
	}
	if *seed.Signature.Format != "pgp" {
		t.Fatalf("destination partially mutated on failed decode: format=%q", *seed.Signature.Format)
	}
	if seed.Data != nil {
		t.Fatal("failed decode populated a field that was absent in the seed")
	}
}

func TestStrictDecodeEntryInto_ReturnsZeroOnError(t *testing.T) {
	bad := validRekordSpec()
	bad["unknown"] = 42

	got, err := StrictDecodeEntryInto[models.RekordV001Schema](bad)
	if err == nil {
		t.Fatal("expected error for unknown field")
	}
	if got.Signature != nil || got.Data != nil {
		t.Fatal("StrictDecodeEntryInto must return a zero value on failure")
	}
}

func TestStrictDecodeEntryInto_SucceedsForValidInput(t *testing.T) {
	got, err := StrictDecodeEntryInto[models.RekordV001Schema](validRekordSpec())
	if err != nil {
		t.Fatalf("valid input must decode: %v", err)
	}
	if got.Signature == nil || got.Data == nil {
		t.Fatalf("decoded value missing required fields: %+v", got)
	}
}

func strPtr(s string) *string { return &s }
