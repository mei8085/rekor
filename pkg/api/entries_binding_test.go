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

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/trillian"
	ttypes "github.com/google/trillian/types"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/sharding"
	"github.com/sigstore/rekor/pkg/signer"
	"github.com/sigstore/rekor/pkg/trillianclient"
)

const bindingTestTreeID int64 = 4242

// bindingFixture is a small, internally consistent Merkle tree together with
// the Trillian wire objects that a log server would return for it.
type bindingFixture struct {
	leaves        []*trillian.LogLeaf
	proofs        [][][]byte
	signedLogRoot *trillian.SignedLogRoot
}

func newBindingFixture(t *testing.T) *bindingFixture {
	t.Helper()
	tree := testonly.New(rfc6962.DefaultHasher)
	values := [][]byte{[]byte("leaf-0"), []byte("leaf-1"), []byte("leaf-2")}
	tree.AppendData(values...)

	lr := ttypes.LogRootV1{TreeSize: tree.Size(), RootHash: tree.Hash()}
	lrBytes, err := lr.MarshalBinary()
	if err != nil {
		t.Fatalf("marshalling log root: %v", err)
	}

	f := &bindingFixture{
		signedLogRoot: &trillian.SignedLogRoot{LogRoot: lrBytes},
	}
	for i, value := range values {
		proof, err := tree.InclusionProof(uint64(i), tree.Size())
		if err != nil {
			t.Fatalf("building proof for index %d: %v", i, err)
		}
		f.proofs = append(f.proofs, proof)
		f.leaves = append(f.leaves, &trillian.LogLeaf{
			LeafValue:      value,
			LeafIndex:      int64(i),
			MerkleLeafHash: tree.LeafHash(uint64(i)),
		})
	}
	return f
}

func (f *bindingFixture) proofFor(index int) *trillian.Proof {
	return &trillian.Proof{LeafIndex: int64(index), Hashes: f.proofs[index]}
}

func (f *bindingFixture) uuid(index int) string {
	return hex.EncodeToString(f.leaves[index].MerkleLeafHash)
}

func newBindingTestRanges(t *testing.T) *sharding.LogRanges {
	t.Helper()
	ranges, err := sharding.NewLogRanges(context.Background(), "", bindingTestTreeID, signer.SigningConfig{SigningSchemeOrKeyPath: "memory"})
	if err != nil {
		t.Fatalf("creating log ranges: %v", err)
	}
	return ranges
}

func logEntryIDs(entry models.LogEntry) []string {
	ids := make([]string, 0, len(entry))
	for id := range entry {
		ids = append(ids, id)
	}
	return ids
}

// TestLogEntryFromLeafRejectsMismatchedLeaf covers the requirement that a
// response which does not correspond to the record that was asked for must fail
// clearly instead of being returned as a trusted entry.
func TestLogEntryFromLeafRejectsMismatchedLeaf(t *testing.T) {
	f := newBindingFixture(t)
	ranges := newBindingTestRanges(t)
	ctx := context.Background()
	const hostname = "binding-test"

	valid := func() (models.LogEntry, error) {
		return logEntryFromLeaf(ctx, f.leaves[1], f.signedLogRoot, f.proofFor(1), bindingTestTreeID, ranges, nil, hostname)
	}

	t.Run("accepts_the_requested_leaf", func(t *testing.T) {
		entry, err := valid()
		if err != nil {
			t.Fatalf("expected valid leaf to be accepted, got: %v", err)
		}
		wantID, err := sharding.CreateEntryIDFromParts(fmt.Sprintf("%x", bindingTestTreeID), f.uuid(1))
		if err != nil {
			t.Fatal(err)
		}
		ids := logEntryIDs(entry)
		if len(ids) != 1 || ids[0] != wantID.ReturnEntryIDString() {
			t.Fatalf("expected entry keyed by %s, got %v", wantID.ReturnEntryIDString(), ids)
		}
	})

	mutators := map[string]func() (models.LogEntry, error){
		"leaf value does not hash to its Merkle leaf hash": func() (models.LogEntry, error) {
			leaf := proto.Clone(f.leaves[1]).(*trillian.LogLeaf)
			leaf.LeafValue = []byte("tampered-body")
			return logEntryFromLeaf(ctx, leaf, f.signedLogRoot, f.proofFor(1), bindingTestTreeID, ranges, nil, hostname)
		},
		"proof belongs to a different leaf index": func() (models.LogEntry, error) {
			return logEntryFromLeaf(ctx, f.leaves[1], f.signedLogRoot, f.proofFor(0), bindingTestTreeID, ranges, nil, hostname)
		},
		"proof does not verify against the root": func() (models.LogEntry, error) {
			badProof := &trillian.Proof{LeafIndex: 1, Hashes: [][]byte{make([]byte, 32)}}
			return logEntryFromLeaf(ctx, f.leaves[1], f.signedLogRoot, badProof, bindingTestTreeID, ranges, nil, hostname)
		},
		"missing inclusion proof": func() (models.LogEntry, error) {
			return logEntryFromLeaf(ctx, f.leaves[1], f.signedLogRoot, nil, bindingTestTreeID, ranges, nil, hostname)
		},
		"missing signed log root": func() (models.LogEntry, error) {
			return logEntryFromLeaf(ctx, f.leaves[1], nil, f.proofFor(1), bindingTestTreeID, ranges, nil, hostname)
		},
		"missing merkle leaf hash": func() (models.LogEntry, error) {
			leaf := proto.Clone(f.leaves[1]).(*trillian.LogLeaf)
			leaf.MerkleLeafHash = nil
			return logEntryFromLeaf(ctx, leaf, f.signedLogRoot, f.proofFor(1), bindingTestTreeID, ranges, nil, hostname)
		},
	}

	for name, mutate := range mutators {
		t.Run(name, func(t *testing.T) {
			entry, err := mutate()
			if err == nil {
				t.Fatalf("expected an error, got entry %v", logEntryIDs(entry))
			}
			if !errors.Is(err, ErrEntryMismatch) {
				t.Fatalf("expected ErrEntryMismatch, got %v", err)
			}
			if entry != nil {
				t.Fatalf("mismatched response must not yield an entry, got %v", logEntryIDs(entry))
			}
		})
	}
}

func TestVerifyEntryIDMatchesRequest(t *testing.T) {
	f := newBindingFixture(t)
	ranges := newBindingTestRanges(t)
	entry, err := logEntryFromLeaf(context.Background(), f.leaves[0], f.signedLogRoot, f.proofFor(0), bindingTestTreeID, ranges, nil, "binding-test")
	if err != nil {
		t.Fatalf("building entry: %v", err)
	}

	if err := verifyEntryIDMatchesRequest(entry, bindingTestTreeID, f.leaves[0].MerkleLeafHash); err != nil {
		t.Fatalf("expected matching entry ID, got: %v", err)
	}
	if err := verifyEntryIDMatchesRequest(entry, bindingTestTreeID, f.leaves[1].MerkleLeafHash); !errors.Is(err, ErrEntryMismatch) {
		t.Fatalf("expected ErrEntryMismatch for a different requested hash, got %v", err)
	}
	if err := verifyEntryIDMatchesRequest(entry, bindingTestTreeID+1, f.leaves[0].MerkleLeafHash); !errors.Is(err, ErrEntryMismatch) {
		t.Fatalf("expected ErrEntryMismatch for a different tree ID, got %v", err)
	}
	if err := verifyEntryIDMatchesRequest(models.LogEntry{}, bindingTestTreeID, f.leaves[0].MerkleLeafHash); !errors.Is(err, ErrEntryMismatch) {
		t.Fatalf("expected ErrEntryMismatch for an empty response, got %v", err)
	}
}

// fakeLogServer serves a fixed bindingFixture over gRPC so that the full
// retrieval paths can be exercised. When treeID is non-zero, the fixture is
// only served for that Trillian tree and every other tree reports NotFound,
// which lets tests model a fixture living in one shard of a sharded log.
// tamperValue, when set, replaces the leaf value while keeping the (otherwise
// valid) Merkle leaf hash and proof.
type fakeLogServer struct {
	trillian.UnimplementedTrillianLogServer
	fixture     *bindingFixture
	treeID      int64
	tamperValue []byte
}

func (s *fakeLogServer) serves(logID int64) bool {
	return s.treeID == 0 || s.treeID == logID
}

func (s *fakeLogServer) signedRoot() (*trillian.SignedLogRoot, error) {
	return s.fixture.signedLogRoot, nil
}

func (s *fakeLogServer) leaf(index int64) *trillian.LogLeaf {
	leaf := proto.Clone(s.fixture.leaves[index]).(*trillian.LogLeaf)
	if s.tamperValue != nil {
		leaf.LeafValue = s.tamperValue
	}
	return leaf
}

func (s *fakeLogServer) GetLatestSignedLogRoot(_ context.Context, req *trillian.GetLatestSignedLogRootRequest) (*trillian.GetLatestSignedLogRootResponse, error) {
	if !s.serves(req.LogId) {
		return nil, status.Errorf(codes.NotFound, "no tree %d", req.LogId)
	}
	slr, err := s.signedRoot()
	if err != nil {
		return nil, err
	}
	return &trillian.GetLatestSignedLogRootResponse{SignedLogRoot: slr}, nil
}

func (s *fakeLogServer) GetEntryAndProof(_ context.Context, req *trillian.GetEntryAndProofRequest) (*trillian.GetEntryAndProofResponse, error) {
	if !s.serves(req.LogId) || req.LeafIndex < 0 || int(req.LeafIndex) >= len(s.fixture.leaves) {
		return nil, status.Errorf(codes.NotFound, "no leaf %d in tree %d", req.LeafIndex, req.LogId)
	}
	return &trillian.GetEntryAndProofResponse{
		Leaf:          s.leaf(req.LeafIndex),
		Proof:         s.fixture.proofFor(int(req.LeafIndex)),
		SignedLogRoot: s.fixture.signedLogRoot,
	}, nil
}

func (s *fakeLogServer) GetInclusionProofByHash(_ context.Context, req *trillian.GetInclusionProofByHashRequest) (*trillian.GetInclusionProofByHashResponse, error) {
	if !s.serves(req.LogId) {
		return nil, status.Errorf(codes.NotFound, "no tree %d", req.LogId)
	}
	for i := range s.fixture.leaves {
		if bytes.Equal(s.fixture.leaves[i].MerkleLeafHash, req.LeafHash) {
			return &trillian.GetInclusionProofByHashResponse{
				Proof:         []*trillian.Proof{s.fixture.proofFor(i)},
				SignedLogRoot: s.fixture.signedLogRoot,
			}, nil
		}
	}
	return nil, status.Errorf(codes.NotFound, "no leaf for hash %s", hex.EncodeToString(req.LeafHash))
}

func (s *fakeLogServer) GetLeavesByRange(_ context.Context, req *trillian.GetLeavesByRangeRequest) (*trillian.GetLeavesByRangeResponse, error) {
	if !s.serves(req.LogId) || req.StartIndex < 0 || int(req.StartIndex) >= len(s.fixture.leaves) || req.Count <= 0 {
		return &trillian.GetLeavesByRangeResponse{}, nil
	}
	return &trillian.GetLeavesByRangeResponse{Leaves: []*trillian.LogLeaf{s.leaf(req.StartIndex)}}, nil
}

// startBindingTestServer starts srv, wires a ClientManager and global api at it,
// and restores the previous api/tree state when the test ends. When ranges is
// nil, a single-shard configuration for bindingTestTreeID is used.
func startBindingTestServer(t *testing.T, srv *fakeLogServer, ranges *sharding.LogRanges) {
	t.Helper()

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	grpcSrv := grpc.NewServer()
	trillian.RegisterTrillianLogServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()

	cm := trillianclient.NewClientManager(nil, trillianclient.GRPCConfig{
		Address: "127.0.0.1",
		Port:    uint16(lis.Addr().(*net.TCPAddr).Port),
	})
	if ranges == nil {
		ranges = newBindingTestRanges(t)
	}

	prevAPI := api
	api = &API{
		logRanges:             ranges,
		trillianClientManager: cm,
		cachedCheckpoints:     map[int64]string{},
		checkpointHostname:    "binding-test",
	}
	t.Cleanup(func() {
		api = prevAPI
		_ = cm.Close()
		grpcSrv.Stop()
		_ = lis.Close()
	})
}

// TestIndexAndUUIDRetrievalAgree checks that retrieving the same record by log
// index and by UUID yields the same legal entry.
func TestIndexAndUUIDRetrievalAgree(t *testing.T) {
	f := newBindingFixture(t)
	startBindingTestServer(t, &fakeLogServer{fixture: f}, nil)
	ctx := context.Background()

	for i := range f.leaves {
		t.Run(fmt.Sprintf("leaf-%d", i), func(t *testing.T) {
			byIndex, err := retrieveLogEntryByIndex(ctx, i)
			if err != nil {
				t.Fatalf("retrieve by index: %v", err)
			}
			byUUID, err := retrieveLogEntry(ctx, f.uuid(i))
			if err != nil {
				t.Fatalf("retrieve by uuid: %v", err)
			}
			// Also exercise the fully-qualified EntryID form.
			entryID, err := sharding.CreateEntryIDFromParts(fmt.Sprintf("%x", bindingTestTreeID), f.uuid(i))
			if err != nil {
				t.Fatal(err)
			}
			byEntryID, err := retrieveLogEntry(ctx, entryID.ReturnEntryIDString())
			if err != nil {
				t.Fatalf("retrieve by entry ID: %v", err)
			}

			if ids := logEntryIDs(byIndex); len(ids) != 1 {
				t.Fatalf("expected one entry by index, got %v", ids)
			}
			if ids := logEntryIDs(byUUID); len(ids) != 1 || ids[0] != logEntryIDs(byIndex)[0] {
				t.Fatalf("UUID lookup returned %v, index lookup returned %v", ids, logEntryIDs(byIndex))
			}
			if ids := logEntryIDs(byEntryID); len(ids) != 1 || ids[0] != logEntryIDs(byIndex)[0] {
				t.Fatalf("EntryID lookup returned %v, index lookup returned %v", ids, logEntryIDs(byIndex))
			}

			a := byIndex[logEntryIDs(byIndex)[0]]
			b := byUUID[logEntryIDs(byUUID)[0]]
			if !bytes.Equal(a.Body.([]byte), b.Body.([]byte)) {
				t.Fatalf("bodies differ between index and UUID retrieval")
			}
			if *a.LogIndex != *b.LogIndex {
				t.Fatalf("log indexes differ: %d vs %d", *a.LogIndex, *b.LogIndex)
			}
			if *a.LogID != *b.LogID {
				t.Fatalf("log IDs differ: %s vs %s", *a.LogID, *b.LogID)
			}
		})
	}
}

// TestRetrievalRejectsTamperedLeafValue verifies that a response whose body
// does not hash to the entry's Merkle leaf hash is rejected on both the index
// and UUID read paths, rather than being served as a valid entry. The rejected
// response may be caught either in the Trillian client or at the API boundary,
// but it must never surface as a trusted entry or as "not found".
func TestRetrievalRejectsTamperedLeafValue(t *testing.T) {
	f := newBindingFixture(t)
	// Keep MerkleLeafHash and proof intact, but return a different body.
	startBindingTestServer(t, &fakeLogServer{fixture: f, tamperValue: []byte("tampered-body")}, nil)
	ctx := context.Background()

	if entry, err := retrieveLogEntryByIndex(ctx, 1); err == nil {
		t.Fatalf("index retrieval accepted a mismatched leaf: %v", logEntryIDs(entry))
	} else if errors.Is(err, ErrNotFound) {
		t.Fatalf("index retrieval reported a mismatched leaf as not found, want an integrity error: %v", err)
	}

	if entry, err := retrieveLogEntry(ctx, f.uuid(1)); err == nil {
		t.Fatalf("UUID retrieval accepted a mismatched leaf: %v", logEntryIDs(entry))
	} else if errors.Is(err, ErrNotFound) {
		t.Fatalf("UUID retrieval reported a mismatched leaf as not found, want an integrity error: %v", err)
	}
}

// TestHistoricalShardRetrieval verifies that an entry living in an inactive
// (historical) shard is still retrievable, that its public EntryID keeps the
// inactive shard's tree ID, and that the historical shard's public identifier
// is unchanged by the read-side checks.
func TestHistoricalShardRetrieval(t *testing.T) {
	f := newBindingFixture(t)
	const inactiveTreeID int64 = 111
	const inactiveLength int64 = 10
	const activeTreeID int64 = 222

	// Serve the fixture only from the inactive shard; the active shard is
	// empty, so a lookup that resolved to the wrong shard would fail.
	startBindingTestServer(t, &fakeLogServer{fixture: f, treeID: inactiveTreeID}, shardedTestRanges(t, inactiveTreeID, inactiveLength, activeTreeID))
	ctx := context.Background()

	inactiveRange, err := api.logRanges.GetLogRangeByTreeID(inactiveTreeID)
	if err != nil {
		t.Fatalf("getting inactive range: %v", err)
	}

	for i := range f.leaves {
		// Inactive shards occupy the lowest virtual indexes, so the record's
		// virtual index is its shard-local index.
		virtualIndex := i
		if tid, local := api.logRanges.ResolveVirtualIndex(virtualIndex); tid != inactiveTreeID || local != int64(i) {
			t.Fatalf("virtual index %d resolved to tree %d/%d, want tree %d/%d", virtualIndex, tid, local, inactiveTreeID, i)
		}
		byIndex, err := retrieveLogEntryByIndex(ctx, virtualIndex)
		if err != nil {
			t.Fatalf("leaf %d: retrieve by virtual index %d: %v", i, virtualIndex, err)
		}
		byUUID, err := retrieveLogEntry(ctx, f.uuid(i))
		if err != nil {
			t.Fatalf("leaf %d: retrieve by bare UUID: %v", i, err)
		}

		// The public EntryID must name the inactive shard, preserving the
		// historic shard's identifier.
		wantID, err := sharding.CreateEntryIDFromParts(fmt.Sprintf("%x", inactiveTreeID), f.uuid(i))
		if err != nil {
			t.Fatal(err)
		}
		wantEntryID := wantID.ReturnEntryIDString()
		for _, entry := range []models.LogEntry{byIndex, byUUID} {
			ids := logEntryIDs(entry)
			if len(ids) != 1 || ids[0] != wantEntryID {
				t.Fatalf("leaf %d: expected entry ID %s, got %v", i, wantEntryID, ids)
			}
			anon := entry[wantEntryID]
			if *anon.LogID != inactiveRange.LogID {
				t.Fatalf("leaf %d: expected inactive shard log ID %s, got %s", i, inactiveRange.LogID, *anon.LogID)
			}
			if *anon.LogIndex != int64(virtualIndex) {
				t.Fatalf("leaf %d: expected virtual index %d, got %d", i, virtualIndex, *anon.LogIndex)
			}
		}

		// Retrieving by the fully-qualified EntryID targets the inactive shard
		// directly and must agree with the index/UUID lookups.
		byEntryID, err := retrieveLogEntry(ctx, wantEntryID)
		if err != nil {
			t.Fatalf("leaf %d: retrieve by EntryID %s: %v", i, wantEntryID, err)
		}
		if ids := logEntryIDs(byEntryID); len(ids) != 1 || ids[0] != wantEntryID {
			t.Fatalf("leaf %d: EntryID lookup returned %v, want %s", i, ids, wantEntryID)
		}
	}
}

// shardedTestRanges builds a LogRanges with one inactive shard (inactiveTreeID)
// and activeTreeID as the active shard.
func shardedTestRanges(t *testing.T, inactiveTreeID, inactiveLength, activeTreeID int64) *sharding.LogRanges {
	t.Helper()
	config := fmt.Sprintf("- treeID: %d\n  treeLength: %d\n", inactiveTreeID, inactiveLength)
	path := filepath.Join(t.TempDir(), "sharding-config.yaml")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatalf("writing sharding config: %v", err)
	}
	ranges, err := sharding.NewLogRanges(context.Background(), path, activeTreeID, signer.SigningConfig{SigningSchemeOrKeyPath: "memory"})
	if err != nil {
		t.Fatalf("creating sharded log ranges: %v", err)
	}
	return ranges
}
