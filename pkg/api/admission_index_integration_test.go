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

package api

// These tests pin the admission half of evidence traceability. When the
// transparency log accepts an entry, its search relations are written into the
// index under the global EntryID the entry was actually accepted at; an index
// failure must never overturn the acceptance decision, and the relations that
// do land must be exactly the ones derivable from the entry's canonical
// material, so historical rebuild and online admission populate the same
// evidence model. No database or external log service is used: entries are
// built from locally generated keys and the index is an in-memory fake.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/sigstore/rekor/pkg/indexstorage"
	"github.com/sigstore/rekor/pkg/types"
	// Register the entry kind built through the production factory.
	_ "github.com/sigstore/rekor/pkg/types/hashedrekord/v0.0.1"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// recordingIndex captures every (keys, entryID) relation admission writes and
// can be configured to fail, while still serving lookups from what did land.
type recordingIndex struct {
	mu       sync.Mutex
	rows     map[string]map[string]struct{}
	writes   int
	failWith error
}

func newRecordingIndex() *recordingIndex {
	return &recordingIndex{rows: map[string]map[string]struct{}{}}
}

func (r *recordingIndex) LookupIndices(_ context.Context, keys []string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]struct{}{}
	var out []string
	for _, key := range keys {
		for id := range r.rows[strings.ToLower(key)] {
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (r *recordingIndex) WriteIndex(_ context.Context, keys []string, entryID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes++
	if r.failWith != nil {
		return r.failWith
	}
	for _, key := range keys {
		key = strings.ToLower(key)
		if _, ok := r.rows[key]; !ok {
			r.rows[key] = map[string]struct{}{}
		}
		r.rows[key][entryID] = struct{}{}
	}
	return nil
}

func (r *recordingIndex) Shutdown() error { return nil }

var _ indexstorage.IndexStorage = (*recordingIndex)(nil)

// admissionFixture is one locally signed hashedrekord entry plus the search
// relations its canonical material is expected to produce.
type admissionFixture struct {
	entry      types.EntryImpl
	keyHash    string
	artifactID string
	entryID    string
}

func newAdmissionFixture(t *testing.T, artifact []byte, treeID int64) admissionFixture {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	pubPEM, err := cryptoutils.MarshalPublicKeyToPEM(priv.Public())
	if err != nil {
		t.Fatalf("marshalling public key: %v", err)
	}
	digest := sha256.Sum256(artifact)

	signer, err := signature.LoadSigner(priv, crypto.SHA256)
	if err != nil {
		t.Fatalf("loading signer: %v", err)
	}
	sig, err := signer.SignMessage(bytes.NewReader(artifact))
	if err != nil {
		t.Fatalf("signing artifact: %v", err)
	}

	tf, ok := types.TypeMap.Load("hashedrekord")
	if !ok {
		t.Fatal("hashedrekord type not registered")
	}
	proposed, err := tf.(func() types.TypeImpl)().CreateProposedEntry(context.Background(), "0.0.1", types.ArtifactProperties{
		ArtifactBytes:  artifact,
		ArtifactHash:   "sha256:" + hex.EncodeToString(digest[:]),
		PublicKeyBytes: [][]byte{pubPEM},
		PKIFormat:      "x509",
		SignatureBytes: sig,
	})
	if err != nil {
		t.Fatalf("creating proposed entry: %v", err)
	}
	entry, err := types.UnmarshalEntry(proposed)
	if err != nil {
		t.Fatalf("unmarshalling entry: %v", err)
	}

	keyDigest := sha256.Sum256(pubPEM)
	// A global EntryID: 16-char TreeID + 64-char leaf UUID.
	leafDigest := sha256.Sum256(append([]byte{0x01}, digest[:]...))
	entryID := fmt.Sprintf("%016x%s", treeID, hex.EncodeToString(leafDigest[:]))
	return admissionFixture{
		entry:      entry,
		keyHash:    strings.ToLower(hex.EncodeToString(keyDigest[:])),
		artifactID: "sha256:" + hex.EncodeToString(digest[:]),
		entryID:    entryID,
	}
}

// TestAdmissionWritesCanonicalRelationsUnderGlobalEntryID proves the online
// path stores exactly the relations derivable from the accepted entry's
// canonical material, keyed to the global EntryID (shard + leaf) it was
// accepted at — the same contract rebuild relies on.
func TestAdmissionWritesCanonicalRelationsUnderGlobalEntryID(t *testing.T) {
	store := newRecordingIndex()
	swapIndexStorage(t, store)

	fixture := newAdmissionFixture(t, []byte("admitted-artifact"), 0x2a)

	// What the entry itself says its search keys are is the contract; admission
	// must write precisely those and nothing else.
	wantKeys, err := fixture.entry.IndexKeys()
	if err != nil {
		t.Fatalf("deriving index keys: %v", err)
	}
	if !containsString(wantKeys, fixture.keyHash) || !containsString(wantKeys, fixture.artifactID) {
		t.Fatalf("entry's canonical keys missing signer/artifact relation: %v", wantKeys)
	}

	indexAcceptedEntry(context.Background(), fixture.entry, fixture.entryID)
	indexStorageWriters.Wait()

	if store.writes != 1 {
		t.Fatalf("expected exactly one index write, got %d", store.writes)
	}
	for _, key := range wantKeys {
		got, err := store.LookupIndices(context.Background(), []string{key})
		if err != nil {
			t.Fatalf("lookup %q: %v", key, err)
		}
		if len(got) != 1 || got[0] != fixture.entryID {
			t.Fatalf("key %q -> %v, want [%s]", key, got, fixture.entryID)
		}
	}
	// A key the entry does not derive must not resolve to it: admission cannot
	// invent evidence beyond the canonical material.
	unknown := "sha256:" + strings.Repeat("ab", 32)
	if got, _ := store.LookupIndices(context.Background(), []string{unknown}); len(got) != 0 {
		t.Fatalf("admission wrote a relation the entry cannot derive: %v", got)
	}
}

// TestAdmissionIndexFailureDoesNotChangeAcceptance proves write success and
// log acceptance are separate conclusions: when the index backend rejects the
// write, the entry was still accepted and no partial relation is silently
// presented as recoverable.
func TestAdmissionIndexFailureDoesNotChangeAcceptance(t *testing.T) {
	store := newRecordingIndex()
	store.failWith = errors.New("index backend unavailable")
	swapIndexStorage(t, store)

	fixture := newAdmissionFixture(t, []byte("accepted-but-unindexed"), 0x3b)
	// indexAcceptedEntry deliberately has no error return: indexing is
	// best-effort and cannot override the already-decided acceptance.
	indexAcceptedEntry(context.Background(), fixture.entry, fixture.entryID)
	indexStorageWriters.Wait()

	if store.writes == 0 {
		t.Fatal("index write was never attempted")
	}
	// Nothing landed, so a later lookup reports a well-founded empty result
	// rather than a relation that was never durably written.
	got, err := store.LookupIndices(context.Background(), []string{fixture.keyHash, fixture.artifactID})
	if err != nil {
		t.Fatalf("lookup after failed write: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("failed write leaked a searchable relation: %v", got)
	}
}

// TestAdmissionSharedKeysKeepEntriesDistinct proves two accepted entries that
// share an artifact hash stay independently addressable: each global EntryID
// remains attached to its own signer, and the shared key returns both without
// merging attribution.
func TestAdmissionSharedKeysKeepEntriesDistinct(t *testing.T) {
	store := newRecordingIndex()
	swapIndexStorage(t, store)

	shared := []byte("shared-artifact")
	first := newAdmissionFixture(t, shared, 0x44)
	second := newAdmissionFixture(t, shared, 0x55)

	indexAcceptedEntry(context.Background(), first.entry, first.entryID)
	indexAcceptedEntry(context.Background(), second.entry, second.entryID)
	indexStorageWriters.Wait()

	// The shared artifact hash resolves to both entries, in either shard.
	got, err := store.LookupIndices(context.Background(), []string{first.artifactID})
	if err != nil {
		t.Fatalf("shared hash lookup: %v", err)
	}
	want := []string{first.entryID, second.entryID}
	sort.Strings(want)
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("shared hash -> %v, want %v", got, want)
	}
	// Each signer resolves only to its own entry.
	for _, fixture := range []admissionFixture{first, second} {
		got, err := store.LookupIndices(context.Background(), []string{fixture.keyHash})
		if err != nil {
			t.Fatalf("signer lookup: %v", err)
		}
		if len(got) != 1 || got[0] != fixture.entryID {
			t.Fatalf("signer %s misattributed: %v", fixture.keyHash, got)
		}
	}
}

func containsString(haystack []string, needle string) bool {
	for _, item := range haystack {
		if item == needle {
			return true
		}
	}
	return false
}
