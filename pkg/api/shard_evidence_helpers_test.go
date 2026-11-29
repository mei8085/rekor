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

// This file provides the in-memory Trillian double and fixtures used by
// shard_evidence_integration_test.go. The double implements just enough of the
// TrillianLogServer RPC surface for the Rekor API to run unmodified, and keeps
// a real append-only RFC6962 tree per shard so inclusion proofs, consistency
// proofs, and signed log roots are self-consistent by construction.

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
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/go-openapi/runtime"
	"github.com/google/trillian"
	ttypes "github.com/google/trillian/types"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"github.com/transparency-dev/merkle/rfc6962"
	merkletestonly "github.com/transparency-dev/merkle/testonly"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/generated/restapi/operations/entries"
	"github.com/sigstore/rekor/pkg/sharding"
	"github.com/sigstore/rekor/pkg/util"
	"github.com/sigstore/rekor/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

const evidenceHostname = "sharded-evidence-test"

// memShard is a single append-only Trillian log backed by a real RFC6962 tree.
type memShard struct {
	treeID int64

	mu     sync.Mutex
	tree   *merkletestonly.Tree
	leaves []*trillian.LogLeaf
	now    func() time.Time
}

func newMemShard(treeID int64) *memShard {
	return &memShard{
		treeID: treeID,
		tree:   merkletestonly.New(rfc6962.DefaultHasher),
		now:    func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
}

// appendValue integrates a leaf value and returns the stored leaf, including
// the Merkle leaf hash and shard-local leaf index.
func (s *memShard) appendValue(value []byte) *trillian.LogLeaf {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tree.AppendData(value)
	index := int64(s.tree.Size()) - 1 //nolint:gosec
	leaf := &trillian.LogLeaf{
		LeafValue:          append([]byte(nil), value...),
		MerkleLeafHash:     rfc6962.DefaultHasher.HashLeaf(value),
		LeafIndex:          index,
		IntegrateTimestamp: timestamppb.New(s.now()),
	}
	s.leaves = append(s.leaves, leaf)
	return leaf
}

type shardSnapshot struct {
	size   uint64
	root   []byte
	leaves []*trillian.LogLeaf
}

func (s *memShard) snapshot() shardSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	leaves := make([]*trillian.LogLeaf, len(s.leaves))
	copy(leaves, s.leaves)
	return shardSnapshot{
		size:   s.tree.Size(),
		root:   append([]byte(nil), s.tree.Hash()...),
		leaves: leaves,
	}
}

func (s *memShard) inclusionProof(index, size uint64) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if size > s.tree.Size() {
		return nil, status.Errorf(codes.OutOfRange, "tree size %d exceeds current size %d", size, s.tree.Size())
	}
	return s.tree.InclusionProof(index, size)
}

func (s *memShard) consistencyProof(first, second uint64) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if second > s.tree.Size() {
		return nil, status.Errorf(codes.OutOfRange, "tree size %d exceeds current size %d", second, s.tree.Size())
	}
	return s.tree.ConsistencyProof(first, second)
}

func (s *memShard) signedLogRoot(size uint64, root []byte) (*trillian.SignedLogRoot, error) {
	lr, err := (&ttypes.LogRootV1{TreeSize: size, RootHash: root, TimestampNanos: uint64(s.now().UnixNano())}).MarshalBinary() //nolint:gosec
	if err != nil {
		return nil, err
	}
	return &trillian.SignedLogRoot{LogRoot: lr}, nil
}

// memTrillianServer is an in-memory Trillian log server keyed by tree ID.
type memTrillianServer struct {
	trillian.UnimplementedTrillianLogServer

	mu     sync.RWMutex
	shards map[int64]*memShard
}

func newMemTrillianServer(treeIDs ...int64) *memTrillianServer {
	s := &memTrillianServer{shards: make(map[int64]*memShard, len(treeIDs))}
	for _, id := range treeIDs {
		s.shards[id] = newMemShard(id)
	}
	return s
}

func (s *memTrillianServer) shard(id int64) (*memShard, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	shard, ok := s.shards[id]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "unknown tree %d", id)
	}
	return shard, nil
}

func (s *memTrillianServer) GetLatestSignedLogRoot(_ context.Context, req *trillian.GetLatestSignedLogRootRequest) (*trillian.GetLatestSignedLogRootResponse, error) {
	shard, err := s.shard(req.GetLogId())
	if err != nil {
		return nil, err
	}
	snap := shard.snapshot()
	slr, err := shard.signedLogRoot(snap.size, snap.root)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &trillian.GetLatestSignedLogRootResponse{SignedLogRoot: slr}, nil
}

func (s *memTrillianServer) QueueLeaf(_ context.Context, req *trillian.QueueLeafRequest) (*trillian.QueueLeafResponse, error) {
	shard, err := s.shard(req.GetLogId())
	if err != nil {
		return nil, err
	}
	if req.GetLeaf() == nil {
		return nil, status.Error(codes.InvalidArgument, "missing leaf")
	}
	leaf := shard.appendValue(req.GetLeaf().GetLeafValue())
	return &trillian.QueueLeafResponse{QueuedLeaf: &trillian.QueuedLogLeaf{Leaf: leaf}}, nil
}

func (s *memTrillianServer) GetInclusionProofByHash(_ context.Context, req *trillian.GetInclusionProofByHashRequest) (*trillian.GetInclusionProofByHashResponse, error) {
	shard, err := s.shard(req.GetLogId())
	if err != nil {
		return nil, err
	}
	snap := shard.snapshot()
	slr, err := shard.signedLogRoot(snap.size, snap.root)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}

	index := int64(-1)
	for _, leaf := range snap.leaves {
		if bytes.Equal(leaf.GetMerkleLeafHash(), req.GetLeafHash()) {
			index = leaf.GetLeafIndex()
			break
		}
	}
	if index < 0 {
		return nil, status.Errorf(codes.NotFound, "no leaf for hash %x", req.GetLeafHash())
	}
	// A leaf beyond the requested tree size has no proof at that size.
	if uint64(index) >= uint64(req.GetTreeSize()) { //nolint:gosec
		return &trillian.GetInclusionProofByHashResponse{SignedLogRoot: slr}, nil
	}
	hashes, err := shard.inclusionProof(uint64(index), uint64(req.GetTreeSize())) //nolint:gosec
	if err != nil {
		return nil, err
	}
	return &trillian.GetInclusionProofByHashResponse{
		Proof:         []*trillian.Proof{{LeafIndex: index, Hashes: hashes}},
		SignedLogRoot: slr,
	}, nil
}

func (s *memTrillianServer) GetEntryAndProof(_ context.Context, req *trillian.GetEntryAndProofRequest) (*trillian.GetEntryAndProofResponse, error) {
	shard, err := s.shard(req.GetLogId())
	if err != nil {
		return nil, err
	}
	snap := shard.snapshot()
	slr, err := shard.signedLogRoot(snap.size, snap.root)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	resp := &trillian.GetEntryAndProofResponse{SignedLogRoot: slr}

	size := req.GetTreeSize()
	if uint64(size) > snap.size { //nolint:gosec
		size = int64(snap.size) //nolint:gosec
	}
	if size <= 0 || req.GetLeafIndex() < 0 || req.GetLeafIndex() >= size {
		return resp, nil
	}
	hashes, err := shard.inclusionProof(uint64(req.GetLeafIndex()), uint64(size)) //nolint:gosec
	if err != nil {
		return nil, err
	}
	for _, leaf := range snap.leaves {
		if leaf.GetLeafIndex() == req.GetLeafIndex() {
			resp.Proof = &trillian.Proof{LeafIndex: leaf.GetLeafIndex(), Hashes: hashes}
			resp.Leaf = leaf
			break
		}
	}
	return resp, nil
}

func (s *memTrillianServer) GetLeavesByRange(_ context.Context, req *trillian.GetLeavesByRangeRequest) (*trillian.GetLeavesByRangeResponse, error) {
	shard, err := s.shard(req.GetLogId())
	if err != nil {
		return nil, err
	}
	snap := shard.snapshot()
	slr, err := shard.signedLogRoot(snap.size, snap.root)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	resp := &trillian.GetLeavesByRangeResponse{SignedLogRoot: slr}
	for _, leaf := range snap.leaves {
		if leaf.GetLeafIndex() >= req.GetStartIndex() && leaf.GetLeafIndex() < req.GetStartIndex()+req.GetCount() {
			resp.Leaves = append(resp.Leaves, leaf)
		}
	}
	return resp, nil
}

func (s *memTrillianServer) GetConsistencyProof(_ context.Context, req *trillian.GetConsistencyProofRequest) (*trillian.GetConsistencyProofResponse, error) {
	shard, err := s.shard(req.GetLogId())
	if err != nil {
		return nil, err
	}
	snap := shard.snapshot()
	slr, err := shard.signedLogRoot(snap.size, snap.root)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	resp := &trillian.GetConsistencyProofResponse{SignedLogRoot: slr}
	if uint64(req.GetSecondTreeSize()) > snap.size { //nolint:gosec
		return resp, nil
	}
	hashes, err := shard.consistencyProof(uint64(req.GetFirstTreeSize()), uint64(req.GetSecondTreeSize())) //nolint:gosec
	if err != nil {
		return nil, err
	}
	resp.Proof = &trillian.Proof{Hashes: hashes}
	return resp, nil
}

// evidenceHarness wires an API instance to an in-memory Trillian with one
// frozen historical shard and one active shard, each with its own log signer.
type evidenceHarness struct {
	activeTreeID   int64
	inactiveTreeID int64
	inactiveSize   int64

	server *memTrillianServer

	activeVerifier   signature.Verifier
	inactiveVerifier signature.Verifier

	inactiveRoot []byte
	inactiveIDs  []string // full EntryIDs of the seeded historical entries
}

// newSigningKey generates an ECDSA P256 key and a PEM file the Rekor file
// signer can load, returning the public key so callers can build a verifier.
func newSigningKey(t *testing.T) (keyPath string, pubPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privPEM, err := cryptoutils.MarshalPrivateKeyToPEM(priv)
	require.NoError(t, err)
	keyPath = filepath.Join(t.TempDir(), "rekor-signer.pem")
	require.NoError(t, os.WriteFile(keyPath, privPEM, 0o600))
	pubPEM, err = cryptoutils.MarshalPublicKeyToPEM(&priv.PublicKey)
	require.NoError(t, err)
	return keyPath, pubPEM
}

func verifierForPEM(t *testing.T, pubPEM []byte) signature.Verifier {
	t.Helper()
	pub, err := cryptoutils.UnmarshalPEMToPublicKey(pubPEM)
	require.NoError(t, err)
	verifier, err := signature.LoadVerifier(pub, crypto.SHA256)
	require.NoError(t, err)
	return verifier
}

func (h *evidenceHarness) verifierForTree(t *testing.T, treeID int64) signature.Verifier {
	t.Helper()
	switch treeID {
	case h.activeTreeID:
		return h.activeVerifier
	case h.inactiveTreeID:
		return h.inactiveVerifier
	default:
		t.Fatalf("no verifier for tree %d", treeID)
		return nil
	}
}

func (h *evidenceHarness) foreignVerifier(t *testing.T, treeID int64) signature.Verifier {
	t.Helper()
	if treeID == h.activeTreeID {
		return h.inactiveVerifier
	}
	return h.activeVerifier
}

// newEvidenceHarness builds the sharded setup: a historical shard frozen at
// inactiveSize pre-existing entries and an initially empty active shard.
func newEvidenceHarness(t *testing.T, inactiveTreeID, activeTreeID, inactiveSize int64) *evidenceHarness {
	t.Helper()

	activeKeyPath, activePubPEM := newSigningKey(t)
	inactiveKeyPath, inactivePubPEM := newSigningKey(t)

	server := newMemTrillianServer(inactiveTreeID, activeTreeID)
	h := &evidenceHarness{
		activeTreeID:     activeTreeID,
		inactiveTreeID:   inactiveTreeID,
		inactiveSize:     inactiveSize,
		server:           server,
		activeVerifier:   verifierForPEM(t, activePubPEM),
		inactiveVerifier: verifierForPEM(t, inactivePubPEM),
	}

	inactive := server.shards[inactiveTreeID]
	for i := int64(0); i < inactiveSize; i++ {
		value := []byte(fmt.Sprintf("historical-entry-%d", i))
		leaf := inactive.appendValue(value)
		entryID, err := sharding.CreateEntryIDFromParts(fmt.Sprintf("%x", inactiveTreeID), hex.EncodeToString(leaf.GetMerkleLeafHash()))
		require.NoError(t, err)
		h.inactiveIDs = append(h.inactiveIDs, entryID.ReturnEntryIDString())
	}
	h.inactiveRoot = append([]byte(nil), inactive.snapshot().root...)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := lis.Addr().(*net.TCPAddr).Port
	grpcServer := grpc.NewServer()
	trillian.RegisterTrillianLogServer(grpcServer, server)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	shardConfig := fmt.Sprintf("- treeID: %d\n  treeLength: %d\n  signingConfig:\n    signingSchemeOrKeyPath: %q\n", inactiveTreeID, inactiveSize, inactiveKeyPath)
	configPath := filepath.Join(t.TempDir(), "sharding-config.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte(shardConfig), 0o600))

	viper.Set("trillian_log_server.address", "127.0.0.1")
	viper.Set("trillian_log_server.port", port)
	viper.Set("trillian_log_server.sharding_config", configPath)
	viper.Set("rekor_server.signer", activeKeyPath)
	viper.Set("rekor_server.hostname", evidenceHostname)
	t.Cleanup(viper.Reset)

	previousAPI := api
	testAPI, err := NewAPI(activeTreeID)
	require.NoError(t, err)
	api = testAPI
	t.Cleanup(func() {
		_ = testAPI.trillianClientManager.Close()
		api = previousAPI
	})

	return h
}

// hashedrekordPayload builds a valid, canonicalizable hashedrekord proposed
// entry for data, signed by priv. The client key is unrelated to the log signer.
func hashedrekordPayload(t *testing.T, data []byte, priv *ecdsa.PrivateKey, pubPEM []byte) []byte {
	t.Helper()
	signer, err := signature.LoadSigner(priv, crypto.SHA256)
	require.NoError(t, err)
	sig, err := signer.SignMessage(bytes.NewReader(data))
	require.NoError(t, err)
	digest := sha256.Sum256(data)
	body := map[string]any{
		"kind":       "hashedrekord",
		"apiVersion": "0.0.1",
		"spec": map[string]any{
			"signature": map[string]any{
				"content":   base64.StdEncoding.EncodeToString(sig),
				"publicKey": map[string]any{"content": base64.StdEncoding.EncodeToString(pubPEM)},
			},
			"data": map[string]any{
				"hash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(digest[:])},
			},
		},
	}
	out, err := json.Marshal(body)
	require.NoError(t, err)
	return out
}

// newClientSigningKey returns a key and its PEM public key for building uploads.
func newClientSigningKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pubPEM, err := cryptoutils.MarshalPublicKeyToPEM(&priv.PublicKey)
	require.NoError(t, err)
	return priv, pubPEM
}

// uploadEntry submits a proposed entry through the real HTTP upload handler and
// returns the created EntryID plus the returned anonymous log entry. The entry
// is round-tripped through JSON so it looks exactly like a client's view (in
// particular, Body is the base64 string that proof verification expects).
func (h *evidenceHarness) uploadEntry(t *testing.T, payload []byte) (string, models.LogEntryAnon) {
	t.Helper()
	id, anon, err := uploadEntry(payload)
	require.NoError(t, err)
	return id, anon
}

// uploadEntry is the goroutine-safe (no testing.T) upload path.
func uploadEntry(payload []byte) (string, models.LogEntryAnon, error) {
	pe, err := models.UnmarshalProposedEntry(bytes.NewReader(payload), runtime.JSONConsumer())
	if err != nil {
		return "", models.LogEntryAnon{}, fmt.Errorf("unmarshal proposed entry: %w", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/log/entries", nil)
	resp := CreateLogEntryHandler(entries.CreateLogEntryParams{HTTPRequest: req, ProposedEntry: pe})
	created, ok := resp.(*entries.CreateLogEntryCreated)
	if !ok {
		return "", models.LogEntryAnon{}, fmt.Errorf("upload returned %T, want 201", resp)
	}
	raw, err := json.Marshal(created.Payload)
	if err != nil {
		return "", models.LogEntryAnon{}, err
	}
	var wire models.LogEntry
	if err := json.Unmarshal(raw, &wire); err != nil {
		return "", models.LogEntryAnon{}, err
	}
	if len(wire) != 1 {
		return "", models.LogEntryAnon{}, fmt.Errorf("upload returned %d entries, want 1", len(wire))
	}
	for id, anon := range wire {
		return id, anon, nil
	}
	return "", models.LogEntryAnon{}, nil
}

// fetchByUUID is the goroutine-safe (no testing.T) by-UUID read path. It mirrors
// the handler by round-tripping the payload through JSON.
func fetchByUUID(id string) (models.LogEntryAnon, int, error) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/log/entries/"+id, nil)
	resp := GetLogEntryByUUIDHandler(entries.GetLogEntryByUUIDParams{HTTPRequest: req, EntryUUID: id})
	rec := httptest.NewRecorder()
	resp.WriteResponse(rec, runtime.JSONProducer())
	if rec.Code != http.StatusOK {
		return models.LogEntryAnon{}, rec.Code, fmt.Errorf("status %d", rec.Code)
	}
	var payload models.LogEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		return models.LogEntryAnon{}, rec.Code, err
	}
	if len(payload) != 1 {
		return models.LogEntryAnon{}, rec.Code, fmt.Errorf("got %d entries, want 1", len(payload))
	}
	for _, anon := range payload {
		return anon, rec.Code, nil
	}
	return models.LogEntryAnon{}, rec.Code, nil
}

// evidenceProblem reports the first way in which anon's evidence fails to
// describe a single, self-consistent view owned by owner. It is deliberately
// testing.T-free so it can run inside goroutines.
func evidenceProblem(owner, foreign signature.Verifier, anon models.LogEntryAnon) error {
	if anon.Verification == nil || anon.Verification.InclusionProof == nil {
		return fmt.Errorf("entry has no inclusion proof")
	}
	ip := anon.Verification.InclusionProof
	if ip.Checkpoint == nil || ip.RootHash == nil || ip.TreeSize == nil || ip.LogIndex == nil {
		return fmt.Errorf("inclusion proof is missing checkpoint/root/size/index")
	}

	if err := verify.VerifyInclusion(context.Background(), &anon); err != nil {
		return fmt.Errorf("inclusion proof does not recompute the proof root: %w", err)
	}

	sc := &util.SignedCheckpoint{}
	if err := sc.UnmarshalText([]byte(*ip.Checkpoint)); err != nil {
		return fmt.Errorf("checkpoint is not a signed note: %w", err)
	}
	if sc.Size != uint64(*ip.TreeSize) {
		return fmt.Errorf("checkpoint size %d disagrees with proof tree size %d", sc.Size, *ip.TreeSize)
	}
	if hex.EncodeToString(sc.Hash) != *ip.RootHash {
		return fmt.Errorf("checkpoint root %s disagrees with proof root %s", hex.EncodeToString(sc.Hash), *ip.RootHash)
	}
	if !sc.Verify(owner) {
		return fmt.Errorf("checkpoint is not signed by the owning shard key")
	}
	if foreign != nil && sc.Verify(foreign) {
		return fmt.Errorf("checkpoint also verifies under a foreign shard key")
	}
	if *ip.LogIndex < 0 || uint64(*ip.LogIndex) >= sc.Size {
		return fmt.Errorf("proof log index %d lies outside the checkpoint tree of size %d", *ip.LogIndex, sc.Size)
	}
	// anon.LogIndex is the virtual, cross-shard index while ip.LogIndex is the
	// shard-local leaf index the proof is computed against, so they need only
	// both be present and non-negative here.
	if anon.LogIndex == nil || *anon.LogIndex < 0 {
		return fmt.Errorf("entry is missing a valid virtual log index")
	}
	if err := verify.VerifySignedEntryTimestamp(context.Background(), &anon, owner); err != nil {
		return fmt.Errorf("signed entry timestamp does not verify: %w", err)
	}
	return nil
}

// checkpointOriginTreeID extracts the tree ID embedded in a checkpoint origin
// ("<hostname> - <treeID>"), failing the test if it is malformed.
func checkpointOriginTreeID(t *testing.T, sc *util.SignedCheckpoint) int64 {
	t.Helper()
	prefix := evidenceHostname + " - "
	require.Greater(t, len(sc.Origin), len(prefix), "malformed checkpoint origin %q", sc.Origin)
	require.Equal(t, prefix, sc.Origin[:len(prefix)], "checkpoint origin has unexpected hostname: %q", sc.Origin)
	id, err := strconv.ParseInt(sc.Origin[len(prefix):], 10, 64)
	require.NoError(t, err)
	return id
}

// singleEntry returns the only key/value in a one-entry payload.
func singleEntry(t *testing.T, payload models.LogEntry) (string, models.LogEntryAnon) {
	t.Helper()
	require.Len(t, payload, 1)
	for id, anon := range payload {
		return id, anon
	}
	t.Fatal("unreachable")
	return "", models.LogEntryAnon{}
}

// recordingIndex is a concurrency-safe IndexStorage double that records writes
// and answers lookups from an immutable seed map.
type recordingIndex struct {
	mu     sync.Mutex
	seed   map[string][]string
	writes []indexWrite
}

type indexWrite struct {
	keys  []string
	value string
}

func newRecordingIndex() *recordingIndex {
	return &recordingIndex{seed: map[string][]string{}}
}

func (r *recordingIndex) LookupIndices(_ context.Context, keys []string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, key := range keys {
		out = append(out, r.seed[key]...)
	}
	return out, nil
}

func (r *recordingIndex) WriteIndex(_ context.Context, keys []string, value string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, indexWrite{keys: append([]string(nil), keys...), value: value})
	return nil
}

func (r *recordingIndex) Shutdown() error { return nil }

func (r *recordingIndex) writtenValues() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.writes))
	for _, w := range r.writes {
		out = append(out, w.value)
	}
	return out
}

// --- handler wrappers that decode responses through JSON, like a client ---

func newRequest(method, target string) *http.Request {
	return httptest.NewRequest(method, target, nil)
}

func newRecorder() *httptest.ResponseRecorder {
	return httptest.NewRecorder()
}

func jsonUnmarshal(data []byte, out any) error {
	return json.Unmarshal(data, out)
}

// getEntryByIndex calls the real by-index handler and decodes its payload.
func getEntryByIndex(t *testing.T, index int64) (models.LogEntry, int) {
	t.Helper()
	req := newRequest(http.MethodGet, fmt.Sprintf("/api/v1/log/entries?logIndex=%d", index))
	resp := GetLogEntryByIndexHandler(entries.GetLogEntryByIndexParams{HTTPRequest: req, LogIndex: index})
	rec := newRecorder()
	resp.WriteResponse(rec, runtime.JSONProducer())
	var payload models.LogEntry
	if rec.Code == http.StatusOK {
		require.NoError(t, jsonUnmarshal(rec.Body.Bytes(), &payload))
	}
	return payload, rec.Code
}

// getEntryByUUID calls the real by-UUID handler and decodes its payload.
func getEntryByUUID(t *testing.T, id string) (models.LogEntry, int) {
	t.Helper()
	req := newRequest(http.MethodGet, "/api/v1/log/entries/"+id)
	resp := GetLogEntryByUUIDHandler(entries.GetLogEntryByUUIDParams{HTTPRequest: req, EntryUUID: id})
	rec := newRecorder()
	resp.WriteResponse(rec, runtime.JSONProducer())
	var payload models.LogEntry
	if rec.Code == http.StatusOK {
		require.NoError(t, jsonUnmarshal(rec.Body.Bytes(), &payload))
	}
	return payload, rec.Code
}
