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

package main

// These tests exercise the whole evidence chain an auditor relies on after a
// transparency-log index is rebuilt from persisted entries:
//
//   - online admission writes (key -> global EntryID) into the same index
//     storage that historical rebuild (backfill) populates;
//   - rebuild derives signer/artifact search relations only from the canonical,
//     persisted entry body, never from admission-only material that the log
//     does not retain;
//   - every recovered relation still points at the original global EntryID,
//     which encodes the shard (TreeID) and leaf UUID it was accepted under;
//   - "no relation is derivable from the available material" (empty lookup or
//     a record too damaged to parse) is distinguishable both from "the
//     relation exists but could not be written" (index failure) and from a
//     genuinely absent record.
//
// Everything runs in-process: keys are generated locally, the log is an
// httptest server, and the index is an in-memory store. No database or external
// log service is required.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sigstore/rekor/pkg/client"
	rekorclient "github.com/sigstore/rekor/pkg/generated/client"
	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/types"
	// Register the entry kinds whose canonical storage contract is exercised.
	_ "github.com/sigstore/rekor/pkg/types/hashedrekord/v0.0.1"
	_ "github.com/sigstore/rekor/pkg/types/rekord/v0.0.1"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// persistedRecord is the durable evidence for one accepted log entry: the
// canonical proposed-entry body that actually lives in the transparency log
// and the global EntryID (TreeID + leaf UUID) under which it was accepted.
type persistedRecord struct {
	treeID   int64
	leafUUID string
	body     []byte
	// unparseable makes the server return a body the rebuild cannot decode,
	// standing in for log material that cannot yield search relations.
	unparseable bool
}

// entryID renders the 80-hex-char global identifier that backfill stores as the
// index value: a 16-char TreeID followed by the 64-char leaf UUID.
func (r persistedRecord) entryID() string {
	return fmt.Sprintf("%016x%s", r.treeID, r.leafUUID)
}

// treeIDHex returns the shard segment exactly as embedded in the global ID.
func (r persistedRecord) treeIDHex() string {
	return fmt.Sprintf("%016x", r.treeID)
}

// signingFixture holds the local cryptographic material for one signer.
type signingFixture struct {
	priv *ecdsa.PrivateKey
	// pubPEM is the PEM-encoded SubjectPublicKeyInfo that an entry persists.
	pubPEM []byte
	// keyHash is sha256 over the PEM body, the exact value the entry's
	// IndexKeys places under the signer search key.
	keyHash string
}

func newSigningFixture(t *testing.T) signingFixture {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	pubPEM, err := cryptoutils.MarshalPublicKeyToPEM(priv.Public())
	if err != nil {
		t.Fatalf("marshalling public key: %v", err)
	}
	digest := sha256.Sum256(pubPEM)
	return signingFixture{
		priv:    priv,
		pubPEM:  pubPEM,
		keyHash: strings.ToLower(hex.EncodeToString(digest[:])),
	}
}

// newHashedRekordRecord builds a hashedrekord entry through the production
// entry factory, then returns its canonicalized body: exactly what the
// transparency log retains. The factory verifies the signature against the
// artifact, so the record is a genuinely admissible one.
func newHashedRekordRecord(t *testing.T, f signingFixture, artifact []byte, treeID int64) persistedRecord {
	t.Helper()
	digest := sha256.Sum256(artifact)

	signer, err := signature.LoadSigner(f.priv, crypto.SHA256)
	if err != nil {
		t.Fatalf("loading signer: %v", err)
	}
	sig, err := signer.SignMessage(bytes.NewReader(artifact))
	if err != nil {
		t.Fatalf("signing artifact: %v", err)
	}

	proposed, err := typeFactory(t, "hashedrekord").CreateProposedEntry(context.Background(), "0.0.1", types.ArtifactProperties{
		ArtifactBytes:  artifact,
		ArtifactHash:   "sha256:" + hex.EncodeToString(digest[:]),
		PublicKeyBytes: [][]byte{f.pubPEM},
		PKIFormat:      "x509",
		SignatureBytes: sig,
	})
	if err != nil {
		t.Fatalf("creating hashedrekord entry: %v", err)
	}
	return canonicalRecord(t, proposed, treeID, leafUUID(digest[:], 1))
}

// newRekordRecord builds a rekord entry with inline artifact content and
// returns its canonicalized body. Rekord marks the inline data content
// writeOnly, so canonicalization deliberately drops it: the persisted body can
// only answer via the artifact hash and the signer, not via the raw bytes.
func newRekordRecord(t *testing.T, f signingFixture, artifact []byte, treeID int64) persistedRecord {
	t.Helper()
	signer, err := signature.LoadSigner(f.priv, crypto.SHA256)
	if err != nil {
		t.Fatalf("loading signer: %v", err)
	}
	sig, err := signer.SignMessage(bytes.NewReader(artifact))
	if err != nil {
		t.Fatalf("signing artifact: %v", err)
	}

	proposed, err := typeFactory(t, "rekord").CreateProposedEntry(context.Background(), "0.0.1", types.ArtifactProperties{
		ArtifactBytes:  artifact,
		PublicKeyBytes: [][]byte{f.pubPEM},
		PKIFormat:      "x509",
		SignatureBytes: sig,
	})
	if err != nil {
		t.Fatalf("creating rekord entry: %v", err)
	}
	digest := sha256.Sum256(artifact)
	return canonicalRecord(t, proposed, treeID, leafUUID(digest[:], 2))
}

// canonicalRecord unmarshals a proposed entry through the same path production
// admission uses and returns the canonical body that gets persisted.
func canonicalRecord(t *testing.T, proposed models.ProposedEntry, treeID int64, leafUUID string) persistedRecord {
	t.Helper()
	impl, err := types.UnmarshalEntry(proposed)
	if err != nil {
		t.Fatalf("unmarshalling entry: %v", err)
	}
	body, err := impl.Canonicalize(context.Background())
	if err != nil {
		t.Fatalf("canonicalizing entry: %v", err)
	}
	return persistedRecord{treeID: treeID, leafUUID: leafUUID, body: body}
}

// leafUUID derives a deterministic 64-hex-char leaf identifier from a seed,
// mirroring the fixed-width UUID segment of a global EntryID.
func leafUUID(seed []byte, tag byte) string {
	var buf [33]byte
	buf[0] = tag
	copy(buf[1:], seed)
	digest := sha256.Sum256(buf[:])
	return hex.EncodeToString(digest[:])
}

// typeFactory resolves a registered entry kind the same way production code
// does, after the blank imports above registered its versions.
func typeFactory(t *testing.T, kind string) types.TypeImpl {
	t.Helper()
	tf, ok := types.TypeMap.Load(kind)
	if !ok {
		t.Fatalf("%q type not registered", kind)
	}
	return tf.(func() types.TypeImpl)()
}

// fakeRekor serves GetLogEntryByIndex responses out of an ordered, immutable
// record set, the same shape backfill walks by log index.
type fakeRekor struct {
	t       *testing.T
	records []persistedRecord
}

func (s *fakeRekor) server() *rekorclient.Rekor {
	s.t.Helper()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := 0
		if raw := r.URL.Query().Get("logIndex"); raw != "" {
			if _, err := fmt.Sscanf(raw, "%d", &idx); err != nil {
				http.Error(w, "bad logIndex", http.StatusBadRequest)
				return
			}
		}
		if idx < 0 || idx >= len(s.records) {
			http.Error(w, "entry not found", http.StatusNotFound)
			return
		}
		rec := s.records[idx]
		w.Header().Set("Content-Type", "application/json")
		if rec.unparseable {
			// Valid envelope, undecodable body: material that cannot rebuild
			// search relations, as opposed to a missing record.
			fmt.Fprintf(w, `{%q:{"body":"%%not-base64%%","logID":"abc","logIndex":%d,"integratedTime":1}}`,
				rec.entryID(), idx)
			return
		}
		fmt.Fprintf(w, `{%q:{"body":"%s","logID":"abc","logIndex":%d,"integratedTime":1}}`,
			rec.entryID(), base64.StdEncoding.EncodeToString(rec.body), idx)
	}))
	s.t.Cleanup(httpServer.Close)
	rc, err := client.GetRekorClient(httpServer.URL, client.WithRetryCount(0))
	if err != nil {
		s.t.Fatalf("creating rekor client: %v", err)
	}
	return rc
}

// errIndexUnavailable stands in for a backend outage during a rebuild.
var errIndexUnavailable = errors.New("index backend unavailable")

// memoryIndex is the in-process stand-in for the EntryIndex table. It enforces
// the same (key, EntryID) uniqueness as the MySQL primary key and applies the
// same lowercasing normalization, so rebuilt search semantics match the real
// backend without a database.
type memoryIndex struct {
	mu sync.Mutex
	// rows is the deduplicated (key, entryID) relation set.
	rows map[string]map[string]struct{}
	// writeAttempts counts every add, including duplicates and failures.
	writeAttempts int
	// distinctWrites counts rows that were not already present.
	distinctWrites int
	// fail, when non-nil, rejects every write (but not lookups).
	fail error
	// failAfterDistinct, when positive, starts rejecting new rows once
	// distinctWrites reaches the threshold, modeling an outage that begins
	// mid-run. Already-present rows stay idempotent successes.
	failAfterDistinct int
}

func newMemoryIndex() *memoryIndex {
	return &memoryIndex{rows: map[string]map[string]struct{}{}}
}

func (m *memoryIndex) idempotentAddToIndex(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writeAttempts++
	if m.fail != nil {
		return m.fail
	}
	key = strings.ToLower(key)
	if _, ok := m.rows[key]; !ok {
		m.rows[key] = map[string]struct{}{}
	}
	if _, ok := m.rows[key][value]; ok {
		return nil
	}
	if m.failAfterDistinct > 0 && m.distinctWrites >= m.failAfterDistinct {
		return errIndexUnavailable
	}
	m.rows[key][value] = struct{}{}
	m.distinctWrites++
	return nil
}

// lookup mirrors IndexStorage.LookupIndices: an empty result for an unknown key
// means no relation is derivable from the material currently indexed.
func (m *memoryIndex) lookup(keys ...string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[string]struct{}{}
	var out []string
	for _, key := range keys {
		for id := range m.rows[strings.ToLower(key)] {
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (m *memoryIndex) setFailure(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = err
}

// configurePopulate points the package-level backfill flags at [start, end]
// with a single worker for deterministic ordering, restoring them afterward.
func configurePopulate(t *testing.T, start, end, workers int) {
	t.Helper()
	oldStart, oldEnd, oldConcurrency := *startIndex, *endIndex, *concurrency
	*startIndex, *endIndex, *concurrency = start, end, workers
	t.Cleanup(func() { *startIndex, *endIndex, *concurrency = oldStart, oldEnd, oldConcurrency })
}

// entryIndexKeys decodes a persisted canonical body the same way the rebuild
// does and reports the search keys it can derive.
func entryIndexKeys(t *testing.T, body []byte) []string {
	t.Helper()
	impl, _, _, err := unmarshalEntryImpl(base64.StdEncoding.EncodeToString(body))
	if err != nil {
		t.Fatalf("decoding persisted entry: %v", err)
	}
	keys, err := impl.IndexKeys()
	if err != nil {
		t.Fatalf("deriving index keys: %v", err)
	}
	return keys
}

func hashKey(artifact []byte) string {
	digest := sha256.Sum256(artifact)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func contains(haystack []string, needle string) bool {
	for _, item := range haystack {
		if item == needle {
			return true
		}
	}
	return false
}

// TestRebuildRecoversSearchableRelationsFromPersistedRecords is the core
// evidence-traceability contract. Given only canonical log bodies and their
// global EntryIDs, a rebuild must make every signer/artifact relation
// discoverable again, and each recovered relation must resolve to the exact
// global EntryID the entry was accepted under.
func TestRebuildRecoversSearchableRelationsFromPersistedRecords(t *testing.T) {
	signerA := newSigningFixture(t)
	signerB := newSigningFixture(t)
	artifactA := []byte("artifact-alpha")
	artifactB := []byte("artifact-beta")

	// Two shards: signer A's record lives in shard 11, signer B's in shard 22.
	records := []persistedRecord{
		newHashedRekordRecord(t, signerA, artifactA, 11),
		newHashedRekordRecord(t, signerB, artifactB, 22),
	}
	rc := (&fakeRekor{t: t, records: records}).server()
	store := newMemoryIndex()

	configurePopulate(t, 0, len(records)-1, 1)
	if err := populate(store, rc); err != nil {
		t.Fatalf("rebuild failed: %v", err)
	}

	cases := []struct {
		name string
		keys []string
		want persistedRecord
	}{
		{"signer A identity", []string{signerA.keyHash}, records[0]},
		{"artifact A hash", []string{hashKey(artifactA)}, records[0]},
		{"signer B identity", []string{signerB.keyHash}, records[1]},
		{"artifact B hash", []string{hashKey(artifactB)}, records[1]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := store.lookup(tc.keys...)
			if len(got) != 1 || got[0] != tc.want.entryID() {
				t.Fatalf("lookup %v: want [%s], got %v", tc.keys, tc.want.entryID(), got)
			}
			// The recovered identifier must still name the original shard.
			if got[0][:16] != tc.want.treeIDHex() {
				t.Fatalf("relation lost its shard attribution: %s", got[0])
			}
		})
	}

	// The rebuilt keys are exactly those derivable from the persisted bodies;
	// nothing about the original admission request is consulted at rebuild time.
	for i, rec := range records {
		keys := entryIndexKeys(t, rec.body)
		for _, key := range keys {
			got := store.lookup(key)
			if len(got) != 1 || got[0] != rec.entryID() {
				t.Fatalf("record %d: persisted-derived key %q did not resolve to the original EntryID, got %v", i, key, got)
			}
		}
	}
}

// TestRebuildReliesOnlyOnCanonicalPersistedMaterial pins the storage contract
// that makes rebuild trustworthy: admission-only material is not treated as
// evidence the log still holds.
func TestRebuildReliesOnlyOnCanonicalPersistedMaterial(t *testing.T) {
	signer := newSigningFixture(t)
	artifact := []byte("inline-artifact-bytes-never-persisted")

	rekordRec := newRekordRecord(t, signer, artifact, 33)
	hashedRec := newHashedRekordRecord(t, signer, artifact, 33)

	t.Run("write_only_artifact_bytes_are_not_persisted_evidence", func(t *testing.T) {
		// The canonical rekord body must not retain the inline artifact bytes,
		// which are a writeOnly admission field.
		if bytes.Contains(rekordRec.body, artifact) {
			t.Fatal("canonical rekord body retained writeOnly artifact content")
		}
		keys := entryIndexKeys(t, rekordRec.body)
		for _, key := range keys {
			if bytes.Contains([]byte(key), artifact) {
				t.Fatalf("admission-only artifact bytes leaked into an index key: %q", key)
			}
		}
		// The hash and signer, which the persisted body does retain, remain keys.
		if !contains(keys, hashKey(artifact)) || !contains(keys, signer.keyHash) {
			t.Fatalf("persisted relations missing from rebuilt keys: %v", keys)
		}
	})

	t.Run("rebuild_succeeds_without_admission_context", func(t *testing.T) {
		records := []persistedRecord{rekordRec, hashedRec}
		rc := (&fakeRekor{t: t, records: records}).server()
		store := newMemoryIndex()
		configurePopulate(t, 0, len(records)-1, 1)
		if err := populate(store, rc); err != nil {
			t.Fatalf("rebuild from persisted bodies failed: %v", err)
		}
		got := store.lookup(hashKey(artifact))
		want := []string{hashedRec.entryID(), rekordRec.entryID()}
		sort.Strings(want)
		if len(got) != len(want) {
			t.Fatalf("hash lookup: want %v, got %v", want, got)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("hash lookup: want %v, got %v", want, got)
			}
		}
	})

	t.Run("genuinely_absent_relation_is_empty_not_an_error", func(t *testing.T) {
		// An empty lookup for a key no record carries is a well-founded "no
		// record", distinct from a failure to recover.
		records := []persistedRecord{rekordRec, hashedRec}
		rc := (&fakeRekor{t: t, records: records}).server()
		store := newMemoryIndex()
		configurePopulate(t, 0, len(records)-1, 1)
		if err := populate(store, rc); err != nil {
			t.Fatalf("rebuild failed: %v", err)
		}
		unknownSigner := newSigningFixture(t)
		if got := store.lookup(unknownSigner.keyHash); len(got) != 0 {
			t.Fatalf("unknown signer resolved to entries: %v", got)
		}
		unknownHash := "sha256:" + strings.Repeat("7f", 32)
		if got := store.lookup(unknownHash); len(got) != 0 {
			t.Fatalf("unknown artifact resolved to entries: %v", got)
		}
	})
}

// TestSharedSearchKeyKeepsDistinctAttribution proves a shared artifact hash
// does not merge relations across signers or shards: each EntryID stays
// separately addressable through every key its own record derives.
func TestSharedSearchKeyKeepsDistinctAttribution(t *testing.T) {
	signerA := newSigningFixture(t)
	signerB := newSigningFixture(t)
	// Two different signers sign the same artifact, accepted into two shards.
	sharedArtifact := []byte("shared-artifact")
	recA := newHashedRekordRecord(t, signerA, sharedArtifact, 44)
	recB := newHashedRekordRecord(t, signerB, sharedArtifact, 55)

	records := []persistedRecord{recA, recB}
	rc := (&fakeRekor{t: t, records: records}).server()
	store := newMemoryIndex()
	configurePopulate(t, 0, len(records)-1, 1)
	if err := populate(store, rc); err != nil {
		t.Fatalf("rebuild failed: %v", err)
	}

	shared := store.lookup(hashKey(sharedArtifact))
	wantShared := []string{recA.entryID(), recB.entryID()}
	sort.Strings(wantShared)
	if len(shared) != 2 || shared[0] != wantShared[0] || shared[1] != wantShared[1] {
		t.Fatalf("shared hash attribution: want %v, got %v", wantShared, shared)
	}

	// Each signer identity still resolves only to its own record and shard.
	if got := store.lookup(signerA.keyHash); len(got) != 1 || got[0] != recA.entryID() {
		t.Fatalf("signer A relation misattributed: %v", got)
	}
	if got := store.lookup(signerB.keyHash); len(got) != 1 || got[0] != recB.entryID() {
		t.Fatalf("signer B relation misattributed: %v", got)
	}
}

// TestRebuildDistinguishesInsufficientMaterialFromAbsence separates three
// auditor outcomes: a recoverable relation, material too damaged to yield
// relations, and a key with no record at all.
func TestRebuildDistinguishesInsufficientMaterialFromAbsence(t *testing.T) {
	signer := newSigningFixture(t)
	good := newHashedRekordRecord(t, signer, []byte("recoverable"), 66)
	damaged := persistedRecord{treeID: 66, leafUUID: leafUUID([]byte("damaged"), 9), unparseable: true}
	records := []persistedRecord{good, damaged}

	rc := (&fakeRekor{t: t, records: records}).server()
	store := newMemoryIndex()
	configurePopulate(t, 0, len(records)-1, 1)
	err := populate(store, rc)

	// The damaged record is reported as a parse failure: the available material
	// cannot establish what relations it had.
	if err == nil || !strings.Contains(err.Error(), "failed to parse 1 entries") {
		t.Fatalf("insufficient material not reported distinctly: %v", err)
	}
	// Meanwhile the sound record still yields a well-founded relation.
	got := store.lookup(signer.keyHash)
	if len(got) != 1 || got[0] != good.entryID() {
		t.Fatalf("recoverable relation lost alongside damaged material: %v", got)
	}
	// A key nobody ever carried is an empty answer, not a parse failure.
	if got := store.lookup("sha256:" + strings.Repeat("0f", 32)); len(got) != 0 {
		t.Fatalf("absent relation misreported as present: %v", got)
	}
}

// TestRebuildResumeAfterIndexFailure proves write success and recovery
// completeness are separate conclusions: a failed rebuild leaves already
// confirmed relations in place, and a resume over the same range completes the
// relation set without duplicating rows.
func TestRebuildResumeAfterIndexFailure(t *testing.T) {
	signerA := newSigningFixture(t)
	signerB := newSigningFixture(t)
	recA := newHashedRekordRecord(t, signerA, []byte("first"), 77)
	recB := newHashedRekordRecord(t, signerB, []byte("second"), 77)
	records := []persistedRecord{recA, recB}

	t.Run("all_writes_failing_claims_no_relations", func(t *testing.T) {
		store := newMemoryIndex()
		store.setFailure(errIndexUnavailable)
		rc := (&fakeRekor{t: t, records: records}).server()
		configurePopulate(t, 0, len(records)-1, 1)
		if err := populate(store, rc); err == nil {
			t.Fatal("expected rebuild to report index failure")
		}
		// The relations were genuinely attempted; the failure is a write-path
		// outcome, not a rebuild that never reached the index.
		if store.writeAttempts == 0 {
			t.Fatal("index writes were never attempted")
		}
		// With every write rejected, no relation is claimed as present.
		if got := store.lookup(signerA.keyHash, signerB.keyHash); len(got) != 0 {
			t.Fatalf("failed writes must not appear as confirmed relations: %v", got)
		}
	})

	t.Run("interrupted_run_preserves_confirmed_relation_then_resume_completes", func(t *testing.T) {
		store := newMemoryIndex()
		rc := (&fakeRekor{t: t, records: records}).server()

		// First attempt admits all of record A's relations, then the backend
		// starts rejecting writes: B's relations stay unwritten but locatable
		// by re-running the same index range. The threshold is A's key count so
		// the cutoff is tied to the entry's own canonical relations.
		store.failAfterDistinct = len(entryIndexKeys(t, recA.body))
		configurePopulate(t, 0, len(records)-1, 1)
		if err := populate(store, rc); err == nil {
			t.Fatal("expected interrupted rebuild to fail")
		}
		// The confirmed relation still belongs to its original record.
		if got := store.lookup(signerA.keyHash); len(got) != 1 || got[0] != recA.entryID() {
			t.Fatalf("confirmed relation not preserved after failure: %v", got)
		}
		if got := store.lookup(signerB.keyHash); len(got) != 0 {
			t.Fatalf("unfinished relation must not be reported present: %v", got)
		}

		// Resume over the same range with the backend healthy.
		store.setFailure(nil)
		store.failAfterDistinct = 0
		configurePopulate(t, 0, len(records)-1, 1)
		if err := populate(store, rc); err != nil {
			t.Fatalf("resume rebuild failed: %v", err)
		}
		for _, rec := range records {
			for _, key := range entryIndexKeys(t, rec.body) {
				got := store.lookup(key)
				if len(got) != 1 || got[0] != rec.entryID() {
					t.Fatalf("resume: key %q -> %v, want [%s]", key, got, rec.entryID())
				}
			}
		}

		// A further rebuild must not manufacture new relations: all adds are
		// duplicates of existing (key, EntryID) rows.
		before := store.distinctWrites
		configurePopulate(t, 0, len(records)-1, 1)
		if err := populate(store, rc); err != nil {
			t.Fatalf("idempotent rebuild failed: %v", err)
		}
		if store.distinctWrites != before {
			t.Fatalf("rebuild created %d new relations on re-run", store.distinctWrites-before)
		}
	})
}

// TestOnlineWritesAndRebuildShareOneEvidenceStore interleaves admission-time
// indexing with a historical rebuild against the same store, proving neither
// path overwrites the other's attribution and rebuild creates no new log
// acceptance facts.
func TestOnlineWritesAndRebuildShareOneEvidenceStore(t *testing.T) {
	signerOnline := newSigningFixture(t)
	signerHistory := newSigningFixture(t)
	onlineRec := newHashedRekordRecord(t, signerOnline, []byte("live-artifact"), 88)
	historyRec := newHashedRekordRecord(t, signerHistory, []byte("historical-artifact"), 99)

	store := newMemoryIndex()

	// Admission path: the server indexes an accepted entry the same way
	// indexAcceptedEntry does, deriving keys from the entry and writing them
	// under the returned global EntryID.
	onlineKeys := entryIndexKeys(t, onlineRec.body)
	for _, key := range onlineKeys {
		if err := store.idempotentAddToIndex(context.Background(), key, onlineRec.entryID()); err != nil {
			t.Fatalf("online index write: %v", err)
		}
	}

	// Rebuild path runs over the historical shard while the online relations
	// are already present.
	records := []persistedRecord{historyRec}
	rc := (&fakeRekor{t: t, records: records}).server()
	configurePopulate(t, 0, 0, 1)
	done := make(chan error, 1)
	go func() { done <- populate(store, rc) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("concurrent rebuild failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent rebuild did not finish")
	}

	// The online relation is untouched and still names the live shard.
	if got := store.lookup(signerOnline.keyHash); len(got) != 1 || got[0] != onlineRec.entryID() {
		t.Fatalf("online relation altered by rebuild: %v", got)
	}
	// The rebuilt relation is addressable under its own historical shard.
	if got := store.lookup(signerHistory.keyHash); len(got) != 1 || got[0] != historyRec.entryID() {
		t.Fatalf("historical relation not recovered alongside online data: %v", got)
	}
	// No cross-contamination: the two identities resolve independently.
	if all := store.lookup(signerOnline.keyHash, signerHistory.keyHash); len(all) != 2 {
		t.Fatalf("expected two independent relations, got %v", all)
	}
	// Rebuild only added rows; it cannot create an acceptance fact, so the
	// online EntryID appears only under keys the online entry itself derived.
	for _, key := range onlineKeys {
		if got := store.lookup(key); len(got) != 1 || got[0] != onlineRec.entryID() {
			t.Fatalf("rebuild altered online attribution for %q: %v", key, got)
		}
	}
}
