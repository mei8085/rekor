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

package hashedrekord

import (
	"testing"

	"github.com/sigstore/rekor/pkg/generated/models"
)

func validHashedRekordMap() map[string]any {
	return map[string]any{
		"signature": map[string]any{
			"content":   "dGVzdA==",
			"publicKey": map[string]any{"content": "dGVzdA=="},
		},
		"data": map[string]any{
			"hash": map[string]any{"algorithm": "sha256", "value": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
		},
	}
}

func TestHashedRekordDecode_RejectsForeignField(t *testing.T) {
	spec := validHashedRekordMap()
	// a rekord/intoto-style field has no place in the hashedrekord contract
	spec["data"].(map[string]any)["content"] = "dGVzdA=="

	var got models.HashedrekordV001Schema
	if err := DecodeEntry(spec, &got); err == nil {
		t.Fatal("expected rejection of foreign data.content field on hashedrekord")
	}
}

func TestHashedRekordDecode_RejectsWrongType(t *testing.T) {
	spec := validHashedRekordMap()
	spec["signature"].(map[string]any)["content"] = map[string]any{"not": "base64-string"}

	var got models.HashedrekordV001Schema
	if err := DecodeEntry(spec, &got); err == nil {
		t.Fatal("expected rejection of wrong-typed signature.content")
	}
}

func TestHashedRekordDecode_AcceptsValidContract(t *testing.T) {
	var got models.HashedrekordV001Schema
	if err := DecodeEntry(validHashedRekordMap(), &got); err != nil {
		t.Fatalf("valid hashedrekord spec must decode: %v", err)
	}
	if got.Signature == nil || got.Data == nil || got.Data.Hash == nil {
		t.Fatalf("decoded value missing required fields: %+v", got)
	}
}
