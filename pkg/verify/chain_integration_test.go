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

package verify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-openapi/strfmt"
	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/sharding"
	"github.com/sigstore/rekor/pkg/signer"
	"github.com/sigstore/rekor/pkg/util"
	"github.com/sigstore/rekor/pkg/util/jcs"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/options"
	"github.com/transparency-dev/merkle/rfc6962"
)

// This file exercises the full client verification chain (VerifyLogEntry:
// inclusion proof + signed checkpoint + signed entry timestamp) against
// evidence produced by an in-memory RFC 6962 Merkle log. No external log
// service is involved: the tree, the checkpoints and the receipts are all
// built locally, so each layer of the chain can be constrained separately.

const testCheckpointHostname = "rekor.test"

// memLog is an in-memory append-only Merkle log as defined by RFC 6962.
// Only leaf contents are stored; root hashes and audit paths are derived
// on demand following the definitions in RFC 6962 sections 2.1 and 2.1.1.
type memLog struct {
	leaves [][]byte
}

func newMemLog(bodies ...[]byte) *memLog {
	return &memLog{leaves: bodies}
}

// splitPoint returns the largest power of two strictly smaller than n,
// the k of RFC 6962 section 2.1.
func splitPoint(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

// mth returns the Merkle Tree Hash of leaves[begin:end].
func (l *memLog) mth(begin, end int) []byte {
	if end-begin == 1 {
		return rfc6962.DefaultHasher.HashLeaf(l.leaves[begin])
	}
	k := splitPoint(end - begin)
	return rfc6962.DefaultHasher.HashChildren(l.mth(begin, begin+k), l.mth(begin+k, end))
}

// rootHash returns the root hash committing to the first size leaves.
func (l *memLog) rootHash(size int) []byte {
	return l.mth(0, size)
}

// inclusionProof returns the audit path for leaf index within the tree
// formed by the first size leaves, per RFC 6962 section 2.1.1.
func (l *memLog) inclusionProof(index, size int) [][]byte {
	return l.path(index, 0, size)
}

func (l *memLog) path(m, begin, end int) [][]byte {
	if end-begin == 1 {
		return nil
	}
	k := splitPoint(end - begin)
	if m < begin+k {
		return append(l.path(m, begin, begin+k), l.mth(begin+k, end))
	}
	return append(l.path(m, begin+k, end), l.mth(begin, begin+k))
}

// shardFixture ties one shard's signing identity to its in-memory tree,
// mirroring what a Rekor server holds per tree ID.
type shardFixture struct {
	treeID int64
	logID  string
	signer signature.Signer
	log    *memLog
}

func newShardFixture(t *testing.T, lr sharding.LogRange, bodies ...[]byte) *shardFixture {
	t.Helper()
	return &shardFixture{
		treeID: lr.TreeID,
		logID:  lr.LogID,
		signer: lr.Signer,
		log:    newMemLog(bodies...),
	}
}

func verifierOf(t *testing.T, lr sharding.LogRange) signature.Verifier {
	t.Helper()
	v, ok := lr.Signer.(signature.Verifier)
	if !ok {
		t.Fatalf("shard signer for tree %d does not implement signature.Verifier", lr.TreeID)
	}
	return v
}

// signedCheckpoint returns a signed checkpoint committing to the tree view
// of the given size, as the Rekor server would serve it.
func (f *shardFixture) signedCheckpoint(t *testing.T, ctx context.Context, size int) string {
	t.Helper()
	scBytes, err := util.CreateAndSignCheckpoint(ctx, testCheckpointHostname, f.treeID,
		uint64(size), f.log.rootHash(size), f.signer) // nolint: gosec
	if err != nil {
		t.Fatalf("creating signed checkpoint: %v", err)
	}
	return string(scBytes)
}

// inclusionProofModel assembles the inclusion proof for the shard-relative
// index against the tree view of the given size.
func (f *shardFixture) inclusionProofModel(t *testing.T, ctx context.Context, index, size int) *models.InclusionProof {
	t.Helper()
	hashes := []string{}
	for _, h := range f.log.inclusionProof(index, size) {
		hashes = append(hashes, hex.EncodeToString(h))
	}
	return &models.InclusionProof{
		LogIndex:   new(int64(index)), // nolint: gosec
		TreeSize:   new(int64(size)),  // nolint: gosec
		RootHash:   new(hex.EncodeToString(f.log.rootHash(size))),
		Hashes:     hashes,
		Checkpoint: new(f.signedCheckpoint(t, ctx, size)),
	}
}

// signSET mirrors signEntry in pkg/api/entries.go: the receipt is a
// signature over the JCS-canonicalized entry identity (body, integrated
// time, public log index, log ID), computed before any verification
// material is attached to the entry.
func signSET(t *testing.T, ctx context.Context, s signature.Signer, e *models.LogEntryAnon) strfmt.Base64 {
	t.Helper()
	payload, err := e.MarshalBinary()
	if err != nil {
		t.Fatalf("marshalling entry: %v", err)
	}
	canonicalized, err := jcs.Canonicalize(payload)
	if err != nil {
		t.Fatalf("canonicalizing entry: %v", err)
	}
	sig, err := s.SignMessage(bytes.NewReader(canonicalized), options.WithContext(ctx))
	if err != nil {
		t.Fatalf("signing entry: %v", err)
	}
	return strfmt.Base64(sig)
}

// buildEntry assembles a fully-formed log entry the way the Rekor server
// does: the inclusion proof is computed against the shard-relative leaf
// index, while the receipt binds the public (virtual) log index.
func (f *shardFixture) buildEntry(t *testing.T, ctx context.Context, leafIndex, treeSize int, virtualIndex, integratedTime int64) *models.LogEntryAnon {
	t.Helper()
	e := &models.LogEntryAnon{
		Body:           base64.StdEncoding.EncodeToString(f.log.leaves[leafIndex]),
		IntegratedTime: new(integratedTime),
		LogID:          new(f.logID),
		LogIndex:       new(virtualIndex),
	}
	set := signSET(t, ctx, f.signer, e)
	e.Verification = &models.LogEntryAnonVerification{
		InclusionProof:       f.inclusionProofModel(t, ctx, leafIndex, treeSize),
		SignedEntryTimestamp: set,
	}
	return e
}

// leafBodies returns n distinct canonical entry bodies for the in-memory log.
func leafBodies(prefix string, n int) [][]byte {
	bodies := make([][]byte, n)
	for i := range bodies {
		bodies[i] = []byte(fmt.Sprintf(`{"apiVersion":"0.0.1","kind":"rekord","spec":{"data":"%s-%d"}}`, prefix, i))
	}
	return bodies
}

// corruptHex flips one bit of the hex-encoded hash at position i in dst.
func corruptHex(t *testing.T, dst []string, i int) {
	t.Helper()
	b, err := hex.DecodeString(dst[i])
	if err != nil {
		t.Fatalf("decoding hash: %v", err)
	}
	b[0] ^= 0xff
	dst[i] = hex.EncodeToString(b)
}

// TestVerifyLogEntryJointEvidenceBinding verifies that the leaf content, the
// tree commitment (signed checkpoint) and the receipt (SET) must all belong
// to the same log record for the chain to accept. Evidence mixed from other
// records or from other tree views keeps the joint verification rejecting,
// even when individual layers still pass on their own.
func TestVerifyLogEntryJointEvidenceBinding(t *testing.T) {
	ctx := context.Background()
	ranges, err := sharding.NewLogRanges(ctx, "", 200, signer.SigningConfig{SigningSchemeOrKeyPath: "memory"})
	if err != nil {
		t.Fatalf("creating log ranges: %v", err)
	}
	lr, err := ranges.GetLogRangeByTreeID(200)
	if err != nil {
		t.Fatalf("getting log range: %v", err)
	}
	f := newShardFixture(t, lr, leafBodies("joint", 4)...)
	verifier := verifierOf(t, lr)

	const size = 4
	good := f.buildEntry(t, ctx, 1, size, 1, 1700000000)

	// Baseline: every layer, and the joint chain, accept consistent evidence.
	if err := VerifyInclusion(ctx, good); err != nil {
		t.Fatalf("VerifyInclusion on consistent evidence: %v", err)
	}
	if err := VerifyCheckpointSignature(good, verifier); err != nil {
		t.Fatalf("VerifyCheckpointSignature on consistent evidence: %v", err)
	}
	if err := VerifySignedEntryTimestamp(ctx, good, verifier); err != nil {
		t.Fatalf("VerifySignedEntryTimestamp on consistent evidence: %v", err)
	}
	if err := VerifyLogEntry(ctx, good, verifier); err != nil {
		t.Fatalf("VerifyLogEntry on consistent evidence: %v", err)
	}

	other := f.buildEntry(t, ctx, 2, size, 2, 1700000001)

	for _, test := range []struct {
		name              string
		mutate            func(e *models.LogEntryAnon)
		wantInclusionErr  bool
		wantCheckpointErr bool
		wantSETErr        bool
	}{
		{
			name: "leaf content from another record",
			mutate: func(e *models.LogEntryAnon) {
				e.Body = other.Body
			},
			wantInclusionErr: true,
			wantSETErr:       true,
		},
		{
			name: "inclusion proof from another record",
			mutate: func(e *models.LogEntryAnon) {
				e.Verification.InclusionProof.Hashes = other.Verification.InclusionProof.Hashes
			},
			wantInclusionErr: true,
		},
		{
			name: "checkpoint commits to a different tree view",
			mutate: func(e *models.LogEntryAnon) {
				// Checkpoint over the size-2 view; the proof root hash still
				// commits to the size-4 view.
				e.Verification.InclusionProof.Checkpoint = new(f.signedCheckpoint(t, ctx, 2))
			},
			wantCheckpointErr: true,
		},
		{
			name: "proof path from a different tree view",
			mutate: func(e *models.LogEntryAnon) {
				// Audit path valid for the size-3 view, presented against the
				// size-4 root hash and checkpoint.
				hashes := []string{}
				for _, h := range f.log.inclusionProof(1, 3) {
					hashes = append(hashes, hex.EncodeToString(h))
				}
				e.Verification.InclusionProof.Hashes = hashes
			},
			wantInclusionErr: true,
		},
		{
			name: "receipt issued for another record",
			mutate: func(e *models.LogEntryAnon) {
				e.Verification.SignedEntryTimestamp = other.Verification.SignedEntryTimestamp
			},
			wantSETErr: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := f.buildEntry(t, ctx, 1, size, 1, 1700000000)
			test.mutate(e)

			inclusionErr := VerifyInclusion(ctx, e)
			if (inclusionErr != nil) != test.wantInclusionErr {
				t.Errorf("VerifyInclusion err = %v, wantErr %t", inclusionErr, test.wantInclusionErr)
			}
			checkpointErr := VerifyCheckpointSignature(e, verifier)
			if (checkpointErr != nil) != test.wantCheckpointErr {
				t.Errorf("VerifyCheckpointSignature err = %v, wantErr %t", checkpointErr, test.wantCheckpointErr)
			}
			setErr := VerifySignedEntryTimestamp(ctx, e, verifier)
			if (setErr != nil) != test.wantSETErr {
				t.Errorf("VerifySignedEntryTimestamp err = %v, wantErr %t", setErr, test.wantSETErr)
			}

			// Whichever layers still pass on their own, the joint chain must
			// keep rejecting: a layer passing never downgrades a rejection.
			if err := VerifyLogEntry(ctx, e, verifier); err == nil {
				t.Error("VerifyLogEntry accepted evidence assembled from different records or tree views")
			}
		})
	}
}

// TestVerifyLogEntryShardIndexSemantics verifies that the shard-relative
// position in the inclusion proof and the public (virtual) log index bound
// by the receipt keep their distinct meanings across shards: entries from a
// legitimate historical shard still authenticate, confusing the two index
// domains is rejected, and corrupted evidence for one record does not affect
// the authentication of an independent record.
func TestVerifyLogEntryShardIndexSemantics(t *testing.T) {
	ctx := context.Background()

	// One inactive shard (tree 100, length 3) and the active shard (tree 200).
	shardConf := []byte("- treeID: 100\n  treeLength: 3\n")
	confPath := filepath.Join(t.TempDir(), "shards.yaml")
	if err := os.WriteFile(confPath, shardConf, 0o600); err != nil {
		t.Fatalf("writing shard config: %v", err)
	}
	ranges, err := sharding.NewLogRanges(ctx, confPath, 200, signer.SigningConfig{SigningSchemeOrKeyPath: "memory"})
	if err != nil {
		t.Fatalf("creating log ranges: %v", err)
	}
	inactiveLR, err := ranges.GetLogRangeByTreeID(100)
	if err != nil {
		t.Fatalf("getting inactive log range: %v", err)
	}
	activeLR, err := ranges.GetLogRangeByTreeID(200)
	if err != nil {
		t.Fatalf("getting active log range: %v", err)
	}
	inactive := newShardFixture(t, inactiveLR, leafBodies("shard100", 3)...)
	active := newShardFixture(t, activeLR, leafBodies("shard200", 4)...)

	// A historical entry in the inactive shard still authenticates against
	// that shard's own tree view and signing identity.
	histVirtual := sharding.VirtualLogIndex(1, 100, ranges)
	if histVirtual != 1 {
		t.Fatalf("virtual index for historical entry = %d, want 1", histVirtual)
	}
	hist := inactive.buildEntry(t, ctx, 1, 3, histVirtual, 1699999000)
	if err := VerifyLogEntry(ctx, hist, verifierOf(t, inactiveLR)); err != nil {
		t.Fatalf("VerifyLogEntry rejected a legitimate historical shard entry: %v", err)
	}

	// An entry in the active shard: shard-relative position 2, public index 5.
	actVirtual := sharding.VirtualLogIndex(2, 200, ranges)
	if actVirtual != 5 {
		t.Fatalf("virtual index for active entry = %d, want 5", actVirtual)
	}
	act := active.buildEntry(t, ctx, 2, 4, actVirtual, 1700000000)
	if err := VerifyLogEntry(ctx, act, verifierOf(t, activeLR)); err != nil {
		t.Fatalf("VerifyLogEntry rejected a legitimate active shard entry: %v", err)
	}

	// Presenting the public index as the shard-relative proof position must
	// fail inclusion, even though the receipt and checkpoint still verify.
	confusedProof := active.buildEntry(t, ctx, 2, 4, actVirtual, 1700000000)
	confusedProof.Verification.InclusionProof.LogIndex = new(actVirtual)
	if err := VerifyInclusion(ctx, confusedProof); err == nil {
		t.Error("VerifyInclusion accepted the public index as a shard-relative proof position")
	}
	if err := VerifySignedEntryTimestamp(ctx, confusedProof, verifierOf(t, activeLR)); err != nil {
		t.Errorf("VerifySignedEntryTimestamp should be unaffected by the proof position: %v", err)
	}
	if err := VerifyLogEntry(ctx, confusedProof, verifierOf(t, activeLR)); err == nil {
		t.Error("VerifyLogEntry accepted a proof position taken from the public index domain")
	}

	// Presenting the shard-relative position as the public index must fail
	// receipt verification, even though inclusion and checkpoint still pass.
	confusedIndex := active.buildEntry(t, ctx, 2, 4, actVirtual, 1700000000)
	confusedIndex.LogIndex = new(int64(2))
	if err := VerifyInclusion(ctx, confusedIndex); err != nil {
		t.Errorf("VerifyInclusion should be unaffected by the public index: %v", err)
	}
	if err := VerifySignedEntryTimestamp(ctx, confusedIndex, verifierOf(t, activeLR)); err == nil {
		t.Error("VerifySignedEntryTimestamp accepted the shard-relative position as the public index")
	}
	if err := VerifyLogEntry(ctx, confusedIndex, verifierOf(t, activeLR)); err == nil {
		t.Error("VerifyLogEntry accepted a receipt identity taken from the shard-relative domain")
	}

	// Corrupted evidence for one record does not affect an independent one.
	corruptHist := inactive.buildEntry(t, ctx, 1, 3, histVirtual, 1699999000)
	corruptHex(t, corruptHist.Verification.InclusionProof.Hashes, 0)
	if err := VerifyLogEntry(ctx, corruptHist, verifierOf(t, inactiveLR)); err == nil {
		t.Error("VerifyLogEntry accepted a corrupted inclusion proof")
	}
	if err := VerifyLogEntry(ctx, act, verifierOf(t, activeLR)); err != nil {
		t.Errorf("corrupted evidence for one record affected an independent record: %v", err)
	}
}

// TestVerifyLogEntryTrustAndMembershipSeparation verifies that signature
// trust and membership proof verification constrain the outcome separately:
// an untrusted signing identity invalidates the checkpoint and the receipt
// while the membership proof still holds, and corrupted membership evidence
// invalidates inclusion while the signatures still verify.
func TestVerifyLogEntryTrustAndMembershipSeparation(t *testing.T) {
	ctx := context.Background()
	ranges, err := sharding.NewLogRanges(ctx, "", 200, signer.SigningConfig{SigningSchemeOrKeyPath: "memory"})
	if err != nil {
		t.Fatalf("creating log ranges: %v", err)
	}
	lr, err := ranges.GetLogRangeByTreeID(200)
	if err != nil {
		t.Fatalf("getting log range: %v", err)
	}
	f := newShardFixture(t, lr, leafBodies("trust", 4)...)
	verifier := verifierOf(t, lr)

	good := f.buildEntry(t, ctx, 1, 4, 1, 1700000000)

	// An untrusted signing identity: membership still proven, both signature
	// layers rejected, joint chain rejects.
	untrusted, _, err := signature.NewDefaultECDSASignerVerifier()
	if err != nil {
		t.Fatalf("generating untrusted verifier: %v", err)
	}
	if err := VerifyInclusion(ctx, good); err != nil {
		t.Errorf("membership proof should not depend on signature trust: %v", err)
	}
	if err := VerifyCheckpointSignature(good, untrusted); err == nil {
		t.Error("checkpoint verified under an untrusted key")
	}
	if err := VerifySignedEntryTimestamp(ctx, good, untrusted); err == nil {
		t.Error("receipt verified under an untrusted key")
	}
	if err := VerifyLogEntry(ctx, good, untrusted); err == nil {
		t.Error("VerifyLogEntry accepted evidence under an untrusted key")
	}

	// Corrupted membership evidence under the trusted identity: inclusion
	// rejected, both signature layers still verify, joint chain rejects.
	corrupt := f.buildEntry(t, ctx, 1, 4, 1, 1700000000)
	corruptHex(t, corrupt.Verification.InclusionProof.Hashes, 0)
	if err := VerifyInclusion(ctx, corrupt); err == nil {
		t.Error("VerifyInclusion accepted a corrupted proof")
	}
	if err := VerifyCheckpointSignature(corrupt, verifier); err != nil {
		t.Errorf("checkpoint signature should not depend on the proof path: %v", err)
	}
	if err := VerifySignedEntryTimestamp(ctx, corrupt, verifier); err != nil {
		t.Errorf("receipt should not depend on the proof path: %v", err)
	}
	if err := VerifyLogEntry(ctx, corrupt, verifier); err == nil {
		t.Error("VerifyLogEntry accepted corrupted membership evidence")
	}
}
