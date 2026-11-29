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
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Search pagination freezes the set of entry IDs a query matched when its first
// page is served, and hands out a cursor that selects the following records of
// that frozen set. Two properties matter to a caller resuming a search:
//
//   - Append-only logs keep growing, and index writes land after an entry is
//     accepted. Serving pages straight from the live index would let a later
//     page include records that were not present (or not yet indexed) when the
//     earlier pages were produced. The snapshot is fixed when the first page is
//     served, so the union of all pages is exactly the frozen set: no
//     duplicates, and no records dropped between pages.
//   - A cursor is bound to the query that created it and to the log range it
//     was created under. A cursor presented with a different query, or after
//     the configured shards changed, is rejected instead of silently selecting
//     a different set.
//
// A snapshot is a best-effort statement about what the search index contained
// when it was created. It says nothing about the completeness of the index
// relative to the log: entries that were never indexed, or whose indexing
// failed, are absent from every snapshot for their query exactly as they are
// absent from an unpaginated search. Likewise, exhausting a snapshot (no
// Next-Cursor) means "this frozen set has been fully delivered", not "the log
// has no further matching entries".
//
// Snapshots live in process memory and are bounded, so they do not survive a
// restart and may be evicted under memory pressure; an evicted snapshot's
// cursors are rejected rather than silently resumed against a different set.

const (
	// searchSnapshotTTL bounds how long a snapshot remains usable. The snapshot
	// is immutable, so expiry only reclaims server memory; a caller that waits
	// longer than this must restart its search.
	searchSnapshotTTL = 15 * time.Minute
	// searchSnapshotMaxRecords bounds the frozen set retained for one snapshot, so
	// a single query that matches a large fraction of the log cannot exhaust memory.
	searchSnapshotMaxRecords = 250_000
	// searchSnapshotMaxTotalRecords bounds the IDs retained across all snapshots.
	// Least-recently-used snapshots are evicted to stay under it. At roughly 100
	// bytes per retained ID, this caps the store near 50 MB.
	searchSnapshotMaxTotalRecords = 500_000
	// searchSnapshotMaxEntries bounds the number of concurrent snapshots.
	searchSnapshotMaxEntries = 1024
	// searchCursorVersion identifies the cursor wire format.
	searchCursorVersion = 1
	// cursorPayloadLen is version + snapshot ID + offset.
	cursorPayloadLen = 1 + searchSnapshotIDLen + 8

	// maxInt is the largest value an int can hold, used to reject out-of-range
	// offsets decoded from a cursor.
	maxInt = int(^uint(0) >> 1)
)

var (
	// ErrCursorQueryMismatch is returned when a cursor is presented with a query
	// other than the one that created it.
	ErrCursorQueryMismatch = errors.New("cursor does not match the supplied search query")
	// ErrCursorUnknown is returned for a cursor that this server never issued,
	// whose snapshot has expired or been evicted, or that has been tampered with.
	ErrCursorUnknown = errors.New("search snapshot is unknown or has expired")
	// ErrCursorLogRangeChanged is returned when the log ranges (shards) configured
	// for this server differ from the ones the cursor was issued under.
	ErrCursorLogRangeChanged = errors.New("cursor was issued for a different log range")
	// ErrSearchSnapshotTooLarge is returned when a query matches more records than
	// a snapshot can retain.
	ErrSearchSnapshotTooLarge = errors.New("search query matches too many records to snapshot")
	// ErrCursorInvalid is returned for a cursor that is malformed.
	ErrCursorInvalid = errors.New("invalid search cursor")

	// searchCursorKey authenticates cursors so a client cannot forge a snapshot ID
	// or offset. It is per-process: cursors already die with the in-memory snapshot
	// store on restart.
	searchCursorKey = mustRandomBytes(32)
)

// searchSnapshotIDLen is the raw length of a snapshot identifier.
const searchSnapshotIDLen = 16

// searchSnapshot is an immutable, ordered set of entry IDs for one search.
type searchSnapshot struct {
	// id is the snapshot's identifier; cursors refer to it.
	id string
	// queryFingerprint identifies the normalized query the snapshot was built for.
	queryFingerprint [sha256.Size]byte
	// logRangeFingerprint identifies the configured log ranges at creation time.
	logRangeFingerprint [sha256.Size]byte
	// ids is the sorted, de-duplicated set of matching entry IDs.
	ids     []string
	created time.Time
	// element is this snapshot's position in the store's LRU list.
	element *list.Element
}

// searchSnapshotStore keeps a bounded, LRU-evicted cache of snapshots. Cursors
// are stateless (snapshot ID plus offset, authenticated with searchCursorKey),
// so they can be replayed without the store retaining per-cursor state. It is
// safe for concurrent use.
type searchSnapshotStore struct {
	mu sync.Mutex
	// snapshots holds snapshots by ID; lru orders them from least to most recently
	// used so the oldest is evicted first.
	snapshots map[string]*searchSnapshot
	lru       *list.List
	// totalRecords is the sum of len(ids) over all retained snapshots.
	totalRecords int
	now          func() time.Time
}

func newSearchSnapshotStore() *searchSnapshotStore {
	return &searchSnapshotStore{
		snapshots: make(map[string]*searchSnapshot),
		lru:       list.New(),
		now:       time.Now,
	}
}

// searchSnapshots is the process-wide snapshot store used by the search handler.
var searchSnapshots = newSearchSnapshotStore()

// normalizedSearchQuery is the query in the form used to fingerprint a snapshot.
// It deliberately excludes limit and cursor, which do not affect the matched set.
type normalizedSearchQuery struct {
	Operator  string `json:"operator"`
	Hash      string `json:"hash,omitempty"`
	Email     string `json:"email,omitempty"`
	Subject   string `json:"subject,omitempty"`
	PublicKey string `json:"publicKey,omitempty"`
}

// normalizeSearchQuery canonicalizes the fields that define a search so two
// requests that select the same set of records produce the same fingerprint.
func normalizeSearchQuery(q normalizedSearchQuery) normalizedSearchQuery {
	n := normalizedSearchQuery{
		Operator:  strings.ToLower(q.Operator),
		Hash:      strings.ToLower(q.Hash),
		Email:     strings.ToLower(q.Email),
		Subject:   strings.ToLower(q.Subject),
		PublicKey: q.PublicKey,
	}
	if n.Operator == "" {
		n.Operator = "or"
	}
	return n
}

// fingerprintQuery returns a stable digest of the normalized query.
func fingerprintQuery(q normalizedSearchQuery) ([sha256.Size]byte, error) {
	encoded, err := json.Marshal(normalizeSearchQuery(q))
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("encoding search query: %w", err)
	}
	return sha256.Sum256(encoded), nil
}

// logRangeFingerprint digests an ordered description of the configured shards.
// A change to the shard set (or the length of an inactive shard) invalidates
// outstanding cursors. The active shard's length is deliberately excluded: it
// grows with every append, and a snapshot is independent of that growth.
func logRangeFingerprint(shards []string) [sha256.Size]byte {
	h := sha256.New()
	for _, s := range shards {
		// length-prefix each element so distinct shard lists cannot collide by
		// concatenation (e.g. ["ab","c"] vs ["a","bc"]).
		var lp [4]byte
		binary.BigEndian.PutUint32(lp[:], uint32(len(s))) //nolint:gosec // shard descriptions are small
		h.Write(lp[:])
		h.Write([]byte(s))
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// create stores a snapshot of ids, sorted and de-duplicated, and returns it.
func (s *searchSnapshotStore) create(ids []string, queryFingerprint, logRangeFingerprint [sha256.Size]byte) (*searchSnapshot, error) {
	sorted := make([]string, len(ids))
	copy(sorted, ids)
	sort.Strings(sorted)
	sorted = dedupeSorted(sorted)
	if len(sorted) > searchSnapshotMaxRecords {
		return nil, fmt.Errorf("%w: %d records exceeds limit of %d", ErrSearchSnapshotTooLarge, len(sorted), searchSnapshotMaxRecords)
	}

	snapshotID, err := newRandomID()
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictLocked(len(sorted))
	snapshot := &searchSnapshot{
		id:                  snapshotID,
		queryFingerprint:    queryFingerprint,
		logRangeFingerprint: logRangeFingerprint,
		ids:                 sorted,
		created:             s.now(),
	}
	snapshot.element = s.lru.PushBack(snapshotID)
	s.snapshots[snapshotID] = snapshot
	s.totalRecords += len(sorted)
	return snapshot, nil
}

// resolve validates a cursor and returns the snapshot it selects together with
// the number of its records already delivered. The cursor must be presented
// with the same query and under the same log ranges as the snapshot; otherwise
// the appropriate sentinel error is returned.
func (s *searchSnapshotStore) resolve(cursor string, queryFingerprint, logRangeFingerprint [sha256.Size]byte) (*searchSnapshot, int, error) {
	snapshotID, offset, err := decodeCursor(cursor)
	if err != nil {
		return nil, 0, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot, ok := s.snapshots[snapshotID]
	if !ok {
		return nil, 0, ErrCursorUnknown
	}
	if snapshot.created.Add(searchSnapshotTTL).Before(s.now()) {
		s.dropLocked(snapshotID)
		return nil, 0, ErrCursorUnknown
	}
	if !hmac.Equal(snapshot.queryFingerprint[:], queryFingerprint[:]) {
		return nil, 0, ErrCursorQueryMismatch
	}
	if !hmac.Equal(snapshot.logRangeFingerprint[:], logRangeFingerprint[:]) {
		return nil, 0, ErrCursorLogRangeChanged
	}
	// A cursor authenticates its offset, but a snapshot may have been truncated by
	// eviction/expiry races if its offset no longer fits; reject rather than return
	// a silently shorter page.
	if offset < 0 || offset > len(snapshot.ids) {
		return nil, 0, fmt.Errorf("%w: offset out of range", ErrCursorInvalid)
	}
	s.lru.MoveToBack(snapshot.element)
	return snapshot, offset, nil
}

// cursorFor renders an authenticated cursor selecting records of snapshot
// starting at offset.
func cursorFor(snapshot *searchSnapshot, offset int) (string, error) {
	payload := make([]byte, cursorPayloadLen)
	payload[0] = searchCursorVersion
	copy(payload[1:], snapshot.id)
	binary.BigEndian.PutUint64(payload[1+searchSnapshotIDLen:], uint64(offset)) //nolint:gosec // offset is non-negative and bounded

	mac := hmac.New(sha256.New, searchCursorKey)
	mac.Write(payload)
	token := append(payload, mac.Sum(nil)...)
	return base64.RawURLEncoding.EncodeToString(token), nil
}

// decodeCursor verifies a cursor's authentication tag and returns the snapshot
// ID and offset it selects.
func decodeCursor(cursor string) (string, int, error) {
	token, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(token) != cursorPayloadLen+sha256.Size {
		return "", 0, fmt.Errorf("%w: malformed cursor", ErrCursorInvalid)
	}
	payload, tag := token[:cursorPayloadLen], token[cursorPayloadLen:]
	if payload[0] != searchCursorVersion {
		return "", 0, fmt.Errorf("%w: unrecognized cursor version", ErrCursorInvalid)
	}
	mac := hmac.New(sha256.New, searchCursorKey)
	mac.Write(payload)
	if !hmac.Equal(mac.Sum(nil), tag) {
		// Do not distinguish a forged cursor from an unknown one.
		return "", 0, ErrCursorUnknown
	}
	offset := binary.BigEndian.Uint64(payload[1+searchSnapshotIDLen:])
	if offset > uint64(maxInt) {
		return "", 0, fmt.Errorf("%w: offset out of range", ErrCursorInvalid)
	}
	return string(payload[1 : 1+searchSnapshotIDLen]), int(offset), nil
}

// dropLocked removes a snapshot, releasing its records from the total budget.
func (s *searchSnapshotStore) dropLocked(snapshotID string) {
	snapshot, ok := s.snapshots[snapshotID]
	if !ok {
		return
	}
	s.lru.Remove(snapshot.element)
	delete(s.snapshots, snapshotID)
	s.totalRecords -= len(snapshot.ids)
}

// evictLocked removes expired snapshots, then least-recently-used snapshots
// until a new snapshot of incoming records fits within the configured bounds.
func (s *searchSnapshotStore) evictLocked(incoming int) {
	cutoff := s.now().Add(-searchSnapshotTTL)
	for id, snapshot := range s.snapshots {
		if snapshot.created.Before(cutoff) {
			s.dropLocked(id)
		}
	}
	for len(s.snapshots) >= searchSnapshotMaxEntries ||
		(len(s.snapshots) > 0 && s.totalRecords+incoming > searchSnapshotMaxTotalRecords) {
		front := s.lru.Front()
		if front == nil {
			return
		}
		s.dropLocked(front.Value.(string))
	}
}

func dedupeSorted(sorted []string) []string {
	if len(sorted) < 2 {
		return sorted
	}
	out := sorted[:1]
	for _, id := range sorted[1:] {
		if id != out[len(out)-1] {
			out = append(out, id)
		}
	}
	return out
}

// newRandomID returns a URL-safe random snapshot identifier.
func newRandomID() (string, error) {
	b := mustRandomBytes(searchSnapshotIDLen)
	return string(b), nil
}

// mustRandomBytes returns n cryptographically random bytes, panicking if the
// system source of randomness is unavailable.
func mustRandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("reading random bytes: %v", err))
	}
	return b
}

// page returns up to limit records starting at offset, and whether more records
// follow. It never returns records beyond the frozen snapshot.
func (snapshot *searchSnapshot) page(offset, limit int) (ids []string, more bool) {
	if offset >= len(snapshot.ids) {
		return nil, false
	}
	end := offset + limit
	if end >= len(snapshot.ids) {
		return snapshot.ids[offset:], false
	}
	return snapshot.ids[offset:end], true
}
