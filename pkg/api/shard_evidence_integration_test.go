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

package api

// These tests pin the contract that every piece of log evidence the API returns
// describes a single, self-consistent log view: the inclusion proof, the signed
// checkpoint, and the signed entry timestamp for an entry must all commit to
// the shard that actually holds the entry. The real API handlers run against
// an in-memory Trillian whose shards grow as entries are appended, so a proof
// taken at one tree size must never be paired with a checkpoint signed for a
// different size, and one shard's signature must never validate another shard's
// proof.

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/stretchr/testify/require"

	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/generated/restapi/operations/tlog"
	"github.com/sigstore/rekor/pkg/sharding"
	"github.com/sigstore/rekor/pkg/util"
)

// requireEvidenceMatchesEntry verifies that anon's evidence is internally
// consistent and owned by treeID, then returns the checkpoint origin tree ID so
// callers can assert shard attribution independently.
func requireEvidenceMatchesEntry(t *testing.T, h *evidenceHarness, treeID int64, anon models.LogEntryAnon, wantRootHex string) int64 {
	t.Helper()
	require.NoError(t, evidenceProblem(h.verifierForTree(t, treeID), h.foreignVerifier(t, treeID), anon))
	ip := anon.Verification.InclusionProof
	require.Equal(t, wantRootHex, *ip.RootHash, "proof root hash is not the expected shard root")
	sc := &util.SignedCheckpoint{}
	require.NoError(t, sc.UnmarshalText([]byte(*ip.Checkpoint)))
	origin := checkpointOriginTreeID(t, sc)
	require.Equal(t, treeID, origin, "checkpoint origin names the wrong shard")
	return origin
}

// getLogInfo calls the real GetLogInfo handler and decodes its payload.
func getLogInfo(t *testing.T) (*models.LogInfo, int) {
	t.Helper()
	req := newRequest(http.MethodGet, "/api/v1/log")
	resp := GetLogInfoHandler(tlog.GetLogInfoParams{HTTPRequest: req})
	rec := newRecorder()
	resp.WriteResponse(rec, runtime.JSONProducer())
	if rec.Code != http.StatusOK {
		return nil, rec.Code
	}
	var info models.LogInfo
	require.NoError(t, jsonUnmarshal(rec.Body.Bytes(), &info))
	return &info, rec.Code
}

// TestEvidenceForHistoricalEntriesUsesHistoricalShard checks that entries served
// out of a frozen historical shard carry that shard's checkpoint, not the active
// shard's, even though both shards are reachable through the same API.
func TestEvidenceForHistoricalEntriesUsesHistoricalShard(t *testing.T) {
	const inactiveID, activeID, inactiveSize = int64(11), int64(22), int64(5)
	h := newEvidenceHarness(t, inactiveID, activeID, inactiveSize)
	wantRoot := hex.EncodeToString(h.inactiveRoot)

	// Historical entries, looked up by virtual index, must be owned by the
	// inactive shard.
	for i := int64(0); i < inactiveSize; i++ {
		payload, status := getEntryByIndex(t, i)
		require.Equal(t, http.StatusOK, status, "index %d", i)
		_, anon := singleEntry(t, payload)
		require.Equal(t, i, *anon.LogIndex)
		require.Equal(t, inactiveID, requireEvidenceMatchesEntry(t, h, inactiveID, anon, wantRoot))
	}

	// Look the same entries up by EntryID; evidence must agree.
	for i, id := range h.inactiveIDs {
		payload, status := getEntryByUUID(t, id)
		require.Equal(t, http.StatusOK, status, "entry %d", i)
		entryID, anon := singleEntry(t, payload)
		require.Equal(t, id, entryID)
		require.Equal(t, inactiveID, requireEvidenceMatchesEntry(t, h, inactiveID, anon, wantRoot))
		require.Equal(t, int64(i), *anon.LogIndex)
	}
}

// TestEvidenceForActiveEntriesUsesActiveShard checks that fresh uploads carry the
// active shard's checkpoint and that their evidence stays self-consistent as the
// active tree grows underneath them.
func TestEvidenceForActiveEntriesUsesActiveShard(t *testing.T) {
	const inactiveID, activeID, inactiveSize = int64(31), int64(42), int64(3)
	h := newEvidenceHarness(t, inactiveID, activeID, inactiveSize)

	clientKey, clientPub := newClientSigningKey(t)
	const uploads = 4
	type seenEntry struct {
		id    string
		index int64
	}
	seen := make([]seenEntry, 0, uploads)
	for i := 0; i < uploads; i++ {
		payload := hashedrekordPayload(t, []byte(fmt.Sprintf("active-artifact-%d", i)), clientKey, clientPub)
		id, anon := h.uploadEntry(t, payload)
		require.NotEmpty(t, id)

		// The upload response itself must already be internally consistent.
		root := *anon.Verification.InclusionProof.RootHash
		require.Equal(t, activeID, requireEvidenceMatchesEntry(t, h, activeID, anon, root))
		wantIndex := inactiveSize + int64(i)
		require.Equal(t, wantIndex, *anon.LogIndex, "virtual index must offset by inactive length")
		seen = append(seen, seenEntry{id: id, index: wantIndex})
	}

	// Grow the tree further; re-reading earlier uploads must still yield proofs
	// consistent with the checkpoint returned alongside each proof.
	for i := 0; i < 3; i++ {
		_, _ = h.uploadEntry(t, hashedrekordPayload(t, []byte(fmt.Sprintf("active-artifact-later-%d", i)), clientKey, clientPub))
	}

	for _, s := range seen {
		entry, status := getEntryByUUID(t, s.id)
		require.Equal(t, http.StatusOK, status)
		_, anon := singleEntry(t, entry)
		require.Equal(t, s.index, *anon.LogIndex)
		root := *anon.Verification.InclusionProof.RootHash
		require.Equal(t, activeID, requireEvidenceMatchesEntry(t, h, activeID, anon, root))
	}
}

// TestConcurrentAppendsKeepEachProofsViewValid uploads concurrently while
// independently reading back a seeded entry. Every proof read must verify
// against the checkpoint returned with it; no read may pair a proof from one
// tree size with a checkpoint signed at another. This guards the original
// inclusion-proof race (sigstore/rekor#956) under sharding.
func TestConcurrentAppendsKeepEachProofsViewValid(t *testing.T) {
	const inactiveID, activeID, inactiveSize = int64(51), int64(62), int64(4)
	h := newEvidenceHarness(t, inactiveID, activeID, inactiveSize)

	clientKey, clientPub := newClientSigningKey(t)
	seedID, _ := h.uploadEntry(t, hashedrekordPayload(t, []byte("seed-artifact"), clientKey, clientPub))

	const (
		writers   = 6
		perWriter = 4
		readers   = 6
		readsEach = perWriter * 2
	)

	// Pre-build every upload payload before starting goroutines: hashedrekordPayload
	// uses *testing.T, which must not be called from a goroutine.
	payloads := make([][]byte, writers*perWriter)
	for w := 0; w < writers; w++ {
		for i := 0; i < perWriter; i++ {
			payloads[w*perWriter+i] = hashedrekordPayload(t, []byte(fmt.Sprintf("concurrent-%d-%d", w, i)), clientKey, clientPub)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, writers+readers)

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if _, _, err := uploadEntry(payloads[w*perWriter+i]); err != nil {
					errCh <- fmt.Errorf("writer %d: %w", w, err)
					return
				}
			}
		}(w)
	}

	activeVerifier := h.activeVerifier
	inactiveVerifier := h.inactiveVerifier
	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			for i := 0; i < readsEach; i++ {
				anon, _, err := fetchByUUID(seedID)
				if err != nil {
					errCh <- fmt.Errorf("reader %d: %w", r, err)
					return
				}
				// The seed lives in the active shard; its evidence must be
				// consistent and signed by the active key, never the inactive.
				if err := evidenceProblem(activeVerifier, inactiveVerifier, anon); err != nil {
					errCh <- fmt.Errorf("reader %d: %w", r, err)
					return
				}
			}
		}(r)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

// TestLogInfoCheckpointsDescribeConfiguredShards checks that GetLogInfo returns
// a checkpoint for each shard that parses, is signed by that shard's key, and
// commits to the matching root hash, size, and origin.
func TestLogInfoCheckpointsDescribeConfiguredShards(t *testing.T) {
	const inactiveID, activeID, inactiveSize = int64(71), int64(82), int64(6)
	h := newEvidenceHarness(t, inactiveID, activeID, inactiveSize)

	// Grow the active tree so its checkpoint is non-trivial.
	clientKey, clientPub := newClientSigningKey(t)
	for i := 0; i < 3; i++ {
		_, _ = h.uploadEntry(t, hashedrekordPayload(t, []byte(fmt.Sprintf("loginfo-%d", i)), clientKey, clientPub))
	}

	info, code := getLogInfo(t)
	require.Equal(t, http.StatusOK, code)
	require.NotNil(t, info)

	// Active shard checkpoint.
	activeSC := &util.SignedCheckpoint{}
	require.NoError(t, activeSC.UnmarshalText([]byte(*info.SignedTreeHead)))
	require.True(t, activeSC.Verify(h.activeVerifier), "active checkpoint not signed by active key")
	require.False(t, activeSC.Verify(h.inactiveVerifier), "active checkpoint verifies under inactive key")
	require.Equal(t, *info.RootHash, hex.EncodeToString(activeSC.Hash))
	require.Equal(t, uint64(*info.TreeSize), activeSC.Size)
	require.Equal(t, strconv.FormatInt(activeID, 10), *info.TreeID)
	require.Equal(t, activeID, checkpointOriginTreeID(t, activeSC))

	// Inactive shard checkpoint.
	require.Len(t, info.InactiveShards, 1)
	shard := info.InactiveShards[0]
	require.Equal(t, strconv.FormatInt(inactiveID, 10), *shard.TreeID)
	inactiveSC := &util.SignedCheckpoint{}
	require.NoError(t, inactiveSC.UnmarshalText([]byte(*shard.SignedTreeHead)))
	require.True(t, inactiveSC.Verify(h.inactiveVerifier), "inactive checkpoint not signed by inactive key")
	require.False(t, inactiveSC.Verify(h.activeVerifier), "inactive checkpoint verifies under active key")
	require.Equal(t, *shard.RootHash, hex.EncodeToString(inactiveSC.Hash))
	require.Equal(t, uint64(*shard.TreeSize), inactiveSC.Size)
	require.Equal(t, inactiveID, checkpointOriginTreeID(t, inactiveSC))
	require.Equal(t, inactiveSize, *shard.TreeSize)
	require.Equal(t, hex.EncodeToString(h.inactiveRoot), hex.EncodeToString(inactiveSC.Hash))
}

// TestPublicIndexStillResolvesOriginalEntry checks that the search index keeps
// pointing at the original entry after the active tree grows, and that the
// indexed EntryID still returns evidence owned by the active shard.
func TestPublicIndexStillResolvesOriginalEntry(t *testing.T) {
	const inactiveID, activeID, inactiveSize = int64(91), int64(102), int64(2)
	h := newEvidenceHarness(t, inactiveID, activeID, inactiveSize)

	// Install a recording index, since WriteIndex is best-effort and async.
	// Force the writer gate open so a prior test's StopAPI cannot suppress
	// indexing here, and restore the globals afterwards.
	index := newRecordingIndex()
	swapIndexStorage(t, index)
	previousStopped := indexStorageStopped
	indexStorageStopped = false
	t.Cleanup(func() { indexStorageStopped = previousStopped })

	clientKey, clientPub := newClientSigningKey(t)
	originalID, originalAnon := h.uploadEntry(t, hashedrekordPayload(t, []byte("indexed-artifact"), clientKey, clientPub))
	originalRoot := *originalAnon.Verification.InclusionProof.RootHash
	require.Equal(t, activeID, requireEvidenceMatchesEntry(t, h, activeID, originalAnon, originalRoot))

	// Grow the active tree; the index must not repoint the original key.
	for i := 0; i < 5; i++ {
		_, _ = h.uploadEntry(t, hashedrekordPayload(t, []byte(fmt.Sprintf("later-artifact-%d", i)), clientKey, clientPub))
	}
	indexStorageWriters.Wait()

	found := false
	for _, value := range index.writtenValues() {
		if value == originalID {
			found = true
		}
	}
	require.Truef(t, found, "index never recorded the original EntryID %s; writes=%v", originalID, index.writtenValues())

	// Re-reading the original EntryID must still return active-shard evidence.
	entry, status := getEntryByUUID(t, originalID)
	require.Equal(t, http.StatusOK, status)
	_, anon := singleEntry(t, entry)
	root := *anon.Verification.InclusionProof.RootHash
	require.Equal(t, activeID, requireEvidenceMatchesEntry(t, h, activeID, anon, root))

	// The EntryID prefix encodes the active shard; the UUID keys its leaf.
	tid, err := sharding.TreeID(originalID)
	require.NoError(t, err)
	require.Equal(t, activeID, tid)
	uuid, err := sharding.GetUUIDFromIDString(originalID)
	require.NoError(t, err)
	require.Len(t, uuid, sharding.UUIDHexStringLen)
}
