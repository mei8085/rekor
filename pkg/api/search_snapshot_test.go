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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/go-openapi/runtime"
	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/generated/restapi/operations/index"
	"github.com/sigstore/rekor/pkg/sharding"
	"github.com/sigstore/rekor/pkg/signer"
)

// snapshotQuery is the fingerprint of an arbitrary test query, so tests can
// exercise the store without building a full handler request.
func snapshotQuery(t *testing.T, subject string) [32]byte {
	t.Helper()
	fp, err := fingerprintQuery(normalizedSearchQuery{Subject: subject})
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

func TestSearchSnapshotStorePagesWithoutOverlap(t *testing.T) {
	s := newSearchSnapshotStore()
	rangeFP := logRangeFingerprint([]string{"1/active"})
	queryFP := snapshotQuery(t, "alice")

	snapshot, err := s.create([]string{"c", "a", "b", "b", "e", "d"}, queryFP, rangeFP)
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	offset := 0
	for {
		page, more := snapshot.page(offset, 2)
		got = append(got, page...)
		if !more {
			break
		}
		cursor, err := cursorFor(snapshot, offset+len(page))
		if err != nil {
			t.Fatal(err)
		}
		resumed, resumedOffset, err := s.resolve(cursor, queryFP, rangeFP)
		if err != nil {
			t.Fatalf("resolving cursor %q: %v", cursor, err)
		}
		if resumed != snapshot {
			t.Fatal("cursor resolved to a different snapshot")
		}
		offset = resumedOffset
	}

	want := []string{"a", "b", "c", "d", "e"}
	if !slices.Equal(got, want) {
		t.Fatalf("pages: want %v, got %v", want, got)
	}
}

// A snapshot freezes the matched set: records added to the index after the first
// page must not appear in later pages.
func TestSearchSnapshotStoreIgnoresLaterAdditions(t *testing.T) {
	s := newSearchSnapshotStore()
	rangeFP := logRangeFingerprint([]string{"1/active"})
	queryFP := snapshotQuery(t, "alice")

	snapshot, err := s.create([]string{"a", "b"}, queryFP, rangeFP)
	if err != nil {
		t.Fatal(err)
	}
	// A concurrent request for the same query creates an overlapping snapshot that
	// includes a newly indexed record; the original snapshot is unaffected.
	if _, err := s.create([]string{"a", "b", "late"}, queryFP, rangeFP); err != nil {
		t.Fatal(err)
	}

	cursor, err := cursorFor(snapshot, 1)
	if err != nil {
		t.Fatal(err)
	}
	resumed, offset, err := s.resolve(cursor, queryFP, rangeFP)
	if err != nil {
		t.Fatal(err)
	}
	page, more := resumed.page(offset, 10)
	if !slices.Equal(page, []string{"b"}) || more {
		t.Fatalf("want exactly [b] with no continuation, got %v more=%v", page, more)
	}
}

func TestSearchSnapshotStoreRejectsMismatchedCursors(t *testing.T) {
	rangeFP := logRangeFingerprint([]string{"1/active"})
	queryFP := snapshotQuery(t, "alice")

	newCursor := func(t *testing.T) (string, *searchSnapshotStore) {
		t.Helper()
		s := newSearchSnapshotStore()
		snapshot, err := s.create([]string{"a", "b", "c"}, queryFP, rangeFP)
		if err != nil {
			t.Fatal(err)
		}
		cursor, err := cursorFor(snapshot, 1)
		if err != nil {
			t.Fatal(err)
		}
		return cursor, s
	}

	t.Run("different query", func(t *testing.T) {
		cursor, s := newCursor(t)
		otherFP := snapshotQuery(t, "bob")
		if _, _, err := s.resolve(cursor, otherFP, rangeFP); !errors.Is(err, ErrCursorQueryMismatch) {
			t.Fatalf("want ErrCursorQueryMismatch, got %v", err)
		}
	})

	t.Run("changed log range", func(t *testing.T) {
		cursor, s := newCursor(t)
		otherRange := logRangeFingerprint([]string{"2/active"})
		if _, _, err := s.resolve(cursor, queryFP, otherRange); !errors.Is(err, ErrCursorLogRangeChanged) {
			t.Fatalf("want ErrCursorLogRangeChanged, got %v", err)
		}
	})

	t.Run("unknown snapshot", func(t *testing.T) {
		cursor, _ := newCursor(t)
		empty := newSearchSnapshotStore()
		if _, _, err := empty.resolve(cursor, queryFP, rangeFP); !errors.Is(err, ErrCursorUnknown) {
			t.Fatalf("want ErrCursorUnknown, got %v", err)
		}
	})

	t.Run("garbage", func(t *testing.T) {
		_, s := newCursor(t)
		if _, _, err := s.resolve("not-a-cursor", queryFP, rangeFP); !errors.Is(err, ErrCursorInvalid) {
			t.Fatalf("want ErrCursorInvalid, got %v", err)
		}
	})

	t.Run("tampered", func(t *testing.T) {
		cursor, s := newCursor(t)
		// flip a byte in the last character of the base64 payload
		last := cursor[len(cursor)-1]
		replacement := byte('A')
		if last == replacement {
			replacement = 'B'
		}
		tampered := cursor[:len(cursor)-1] + string(replacement)
		if _, _, err := s.resolve(tampered, queryFP, rangeFP); !errors.Is(err, ErrCursorUnknown) {
			t.Fatalf("want ErrCursorUnknown for forged tag, got %v", err)
		}
	})
}

func TestSearchSnapshotStoreExpiry(t *testing.T) {
	now := time.Now()
	s := newSearchSnapshotStore()
	s.now = func() time.Time { return now }
	rangeFP := logRangeFingerprint([]string{"1/active"})
	queryFP := snapshotQuery(t, "alice")

	snapshot, err := s.create([]string{"a", "b", "c"}, queryFP, rangeFP)
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := cursorFor(snapshot, 1)
	if err != nil {
		t.Fatal(err)
	}

	now = now.Add(searchSnapshotTTL + time.Second)
	if _, _, err := s.resolve(cursor, queryFP, rangeFP); !errors.Is(err, ErrCursorUnknown) {
		t.Fatalf("want ErrCursorUnknown after expiry, got %v", err)
	}
}

func TestSearchSnapshotStoreBounds(t *testing.T) {
	s := newSearchSnapshotStore()
	rangeFP := logRangeFingerprint([]string{"1/active"})
	queryFP := snapshotQuery(t, "alice")

	tooMany := make([]string, searchSnapshotMaxRecords+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("uuid-%07d", i)
	}
	if _, err := s.create(tooMany, queryFP, rangeFP); !errors.Is(err, ErrSearchSnapshotTooLarge) {
		t.Fatalf("want ErrSearchSnapshotTooLarge, got %v", err)
	}

	// Creating more snapshots than the entry cap evicts the oldest, whose cursors
	// then fail to resolve instead of silently resuming.
	first, err := s.create([]string{"a"}, queryFP, rangeFP)
	if err != nil {
		t.Fatal(err)
	}
	firstCursor, err := cursorFor(first, 0)
	if err != nil {
		t.Fatal(err)
	}
	for range searchSnapshotMaxEntries {
		if _, err := s.create([]string{"a"}, queryFP, rangeFP); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.resolve(firstCursor, queryFP, rangeFP); !errors.Is(err, ErrCursorUnknown) {
		t.Fatalf("want evicted snapshot to be unknown, got %v", err)
	}
}

func TestSearchSnapshotStoreRejectsBadOffset(t *testing.T) {
	s := newSearchSnapshotStore()
	rangeFP := logRangeFingerprint([]string{"1/active"})
	queryFP := snapshotQuery(t, "alice")
	snapshot, err := s.create([]string{"a", "b"}, queryFP, rangeFP)
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := cursorFor(snapshot, 99)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.resolve(cursor, queryFP, rangeFP); !errors.Is(err, ErrCursorInvalid) {
		t.Fatalf("want ErrCursorInvalid for out-of-range offset, got %v", err)
	}
}

func TestLogRangeFingerprintDistinguishesShards(t *testing.T) {
	a := logRangeFingerprint([]string{"1/10", "2/active"})
	b := logRangeFingerprint([]string{"1/11", "2/active"})
	c := logRangeFingerprint([]string{"1/10", "3/active"})
	if a == b || a == c || b == c {
		t.Fatal("distinct shard configurations must fingerprint differently")
	}
	// argument order is part of the identity of the log range
	if logRangeFingerprint([]string{"1/10", "2/active"}) == logRangeFingerprint([]string{"2/active", "1/10"}) {
		t.Fatal("shard order must affect the fingerprint")
	}
}

// searchSnapshotExchange drives one handler call, returning its payload and the
// Next-Cursor header it set (if any).
func searchSnapshotExchange(t *testing.T, q models.SearchIndex) ([]string, string, int) {
	t.Helper()
	p := newSearchParams(t, q)
	resp := SearchIndexHandler(p)
	rec := httptest.NewRecorder()
	resp.WriteResponse(rec, runtime.JSONProducer())
	ok, isOK := resp.(*index.SearchIndexOK)
	if !isOK {
		return nil, "", rec.Code
	}
	return append([]string(nil), ok.Payload...), rec.Header().Get("Next-Cursor"), rec.Code
}

func TestSearchIndexHandlerPaginatedWalk(t *testing.T) {
	const sanURI = "https://github.com/o/r/.github/workflows/x.yml@refs/heads/main"
	all := []string{"uuid-5", "uuid-1", "uuid-3", "uuid-2", "uuid-4"}
	swapIndexStorage(t, &fakeIndexStorage{keyToUUIDs: map[string][]string{
		sanURI: all,
	}})

	var got []string
	query := models.SearchIndex{Subject: sanURI, Limit: 2}
	for page := 0; ; page++ {
		if page > len(all) {
			t.Fatal("pagination did not terminate")
		}
		ids, cursor, code := searchSnapshotExchange(t, query)
		if code != http.StatusOK {
			t.Fatalf("page %d: status %d", page, code)
		}
		got = append(got, ids...)
		if cursor == "" {
			break
		}
		query.Cursor = cursor
	}

	slices.Sort(got)
	want := append([]string(nil), all...)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("union of pages: want %v, got %v", want, got)
	}
	// no duplicates across pages
	if len(slices.Compact(got)) != len(got) {
		t.Fatalf("duplicate records across pages: %v", got)
	}
}

// A paginated first page must not observe records indexed after it was served.
func TestSearchIndexHandlerSnapshotIsFrozenAcrossPages(t *testing.T) {
	const sanURI = "https://github.com/o/r/x"
	fake := &fakeIndexStorage{keyToUUIDs: map[string][]string{
		sanURI: {"uuid-1", "uuid-2", "uuid-3"},
	}}
	swapIndexStorage(t, fake)

	first, cursor, code := searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI, Limit: 2})
	if code != http.StatusOK || cursor == "" {
		t.Fatalf("first page: status %d cursor %q", code, cursor)
	}

	// a later entry is added to the index after the snapshot was created
	fake.keyToUUIDs[sanURI] = append(fake.keyToUUIDs[sanURI], "uuid-4")

	rest, cursor2, code := searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI, Limit: 2, Cursor: cursor})
	if code != http.StatusOK {
		t.Fatalf("second page: status %d", code)
	}
	if cursor2 != "" {
		t.Fatalf("snapshot of 3 records should be exhausted after 2 pages, got cursor %q", cursor2)
	}
	if slices.Contains(rest, "uuid-4") {
		t.Fatalf("record indexed after the snapshot leaked into a later page: %v", rest)
	}
	got := append(append([]string(nil), first...), rest...)
	slices.Sort(got)
	if !slices.Equal(got, []string{"uuid-1", "uuid-2", "uuid-3"}) {
		t.Fatalf("pages: want all three original records, got %v", got)
	}
}

// An unpaginated search keeps its original semantics: every match, in one page,
// with no cursor.
func TestSearchIndexHandlerUnpaginatedUnchanged(t *testing.T) {
	const sanURI = "https://github.com/o/r/x"
	swapIndexStorage(t, &fakeIndexStorage{keyToUUIDs: map[string][]string{
		sanURI: {"uuid-2", "uuid-1"},
	}})

	ids, cursor, code := searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI})
	if code != http.StatusOK || cursor != "" {
		t.Fatalf("status %d cursor %q", code, cursor)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"uuid-1", "uuid-2"}) {
		t.Fatalf("want all matches, got %v", ids)
	}
}

func TestSearchIndexHandlerCursorRejections(t *testing.T) {
	const sanURI = "https://github.com/o/r/x"
	swapIndexStorage(t, &fakeIndexStorage{keyToUUIDs: map[string][]string{
		sanURI: {"uuid-1", "uuid-2", "uuid-3"},
	}})

	cases := []struct {
		name string
		q    models.SearchIndex
	}{
		{
			name: "cursor without limit",
			q:    models.SearchIndex{Subject: sanURI, Cursor: "v1.AAAAAAAAAAAAAAAAAAAAAA"},
		},
		{
			name: "unknown cursor",
			q:    models.SearchIndex{Subject: sanURI, Limit: 2, Cursor: "v1.AAAAAAAAAAAAAAAAAAAAAA"},
		},
		{
			name: "malformed cursor",
			q:    models.SearchIndex{Subject: sanURI, Limit: 2, Cursor: "garbage-cursor-value"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, code := searchSnapshotExchange(t, tc.q)
			if code != http.StatusBadRequest {
				t.Fatalf("want status %d, got %d", http.StatusBadRequest, code)
			}
		})
	}

	t.Run("query mismatch", func(t *testing.T) {
		_, cursor, code := searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI, Limit: 1})
		if code != http.StatusOK || cursor == "" {
			t.Fatalf("first page: status %d cursor %q", code, cursor)
		}
		_, _, code = searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI + "x", Limit: 1, Cursor: cursor})
		if code != http.StatusBadRequest {
			t.Fatalf("cursor with a different query: want %d, got %d", http.StatusBadRequest, code)
		}
	})
}

func TestSearchIndexHandlerCursorStableAcrossLogGrowth(t *testing.T) {
	// The active shard grows continuously; its length must not invalidate cursors.
	const sanURI = "https://github.com/o/r/x"
	prev := api
	api = &API{}
	t.Cleanup(func() { api = prev })
	swapIndexStorage(t, &fakeIndexStorage{keyToUUIDs: map[string][]string{
		sanURI: {"uuid-1", "uuid-2", "uuid-3"},
	}})

	_, cursor, code := searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI, Limit: 1})
	if code != http.StatusOK || cursor == "" {
		t.Fatalf("first page: status %d cursor %q", code, cursor)
	}
	// nil logRanges means currentShardDescriptions is empty both times; growth of a
	// real active shard is excluded from the fingerprint by construction.
	_, _, code = searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI, Limit: 1, Cursor: cursor})
	if code != http.StatusOK {
		t.Fatalf("resuming with unchanged shard set: want %d, got %d", http.StatusOK, code)
	}
}

// Concurrent readers of the same snapshot must each see the same pages and never
// race on shared state. Run with -race.
func TestSearchSnapshotStoreConcurrentReads(t *testing.T) {
	s := newSearchSnapshotStore()
	rangeFP := logRangeFingerprint([]string{"1/active"})
	queryFP := snapshotQuery(t, "alice")
	ids := make([]string, 100)
	for i := range ids {
		ids[i] = fmt.Sprintf("uuid-%03d", i)
	}
	snapshot, err := s.create(ids, queryFP, rangeFP)
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := cursorFor(snapshot, 50)
	if err != nil {
		t.Fatal(err)
	}

	const readers = 16
	errs := make(chan error, readers)
	for range readers {
		go func() {
			resumed, offset, err := s.resolve(cursor, queryFP, rangeFP)
			if err != nil {
				errs <- err
				return
			}
			if offset != 50 {
				errs <- fmt.Errorf("unexpected offset %d", offset)
				return
			}
			page, more := resumed.page(offset, 10)
			if !more || len(page) != 10 || page[0] != "uuid-050" {
				errs <- fmt.Errorf("unexpected page first=%q len=%d more=%v", page[0], len(page), more)
				return
			}
			errs <- nil
		}()
	}
	for range readers {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// Unpaginated results remain a set: repeated IDs returned by storage collapse to
// one, matching the historical collection semantics.
func TestSearchIndexHandlerUnpaginatedDeduplicates(t *testing.T) {
	const sanURI = "https://github.com/o/r/x"
	swapIndexStorage(t, &fakeIndexStorage{keyToUUIDs: map[string][]string{
		sanURI: {"uuid-1", "uuid-1", "uuid-2"},
	}})
	ids, cursor, code := searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI})
	if code != http.StatusOK || cursor != "" {
		t.Fatalf("status %d cursor %q", code, cursor)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"uuid-1", "uuid-2"}) {
		t.Fatalf("want deduplicated set, got %v", ids)
	}
}

// A public key that cannot be parsed is a client error, whether or not the
// request is paginated; refactoring must not turn it into a 500.
func TestSearchIndexHandlerMalformedPublicKey(t *testing.T) {
	swapIndexStorage(t, &fakeIndexStorage{})
	format := models.SearchIndexPublicKeyFormatX509
	key := &models.SearchIndexPublicKey{Format: &format, Content: []byte("not a key")}
	for _, tc := range []struct {
		name string
		q    models.SearchIndex
	}{
		{name: "unpaginated", q: models.SearchIndex{PublicKey: key}},
		{name: "paginated", q: models.SearchIndex{PublicKey: key, Limit: 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, code := searchSnapshotExchange(t, tc.q)
			if code != http.StatusBadRequest {
				t.Fatalf("want status %d, got %d", http.StatusBadRequest, code)
			}
		})
	}
}

func TestSearchIndexHandlerPaginatedEmpty(t *testing.T) {
	const sanURI = "https://github.com/o/r/x"
	swapIndexStorage(t, &fakeIndexStorage{})
	ids, cursor, code := searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI, Limit: 5})
	if code != http.StatusOK || cursor != "" || len(ids) != 0 {
		t.Fatalf("empty paginated search: status %d cursor %q ids %v", code, cursor, ids)
	}
}

// A cursor is bound to the configured shard set: if the server's log ranges change
// between pages, resuming is rejected rather than silently reading a different
// mapping of records.
func TestSearchIndexHandlerCursorRejectsChangedLogRange(t *testing.T) {
	const sanURI = "https://github.com/o/r/x"
	swapIndexStorage(t, &fakeIndexStorage{keyToUUIDs: map[string][]string{
		sanURI: {"uuid-1", "uuid-2", "uuid-3"},
	}})

	rangesA, err := sharding.NewLogRanges(context.Background(), "", 1, signer.SigningConfig{SigningSchemeOrKeyPath: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	rangesB, err := sharding.NewLogRanges(context.Background(), "", 2, signer.SigningConfig{SigningSchemeOrKeyPath: "memory"})
	if err != nil {
		t.Fatal(err)
	}

	prev := api
	t.Cleanup(func() { api = prev })

	api = &API{logRanges: rangesA}
	_, cursor, code := searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI, Limit: 1})
	if code != http.StatusOK || cursor == "" {
		t.Fatalf("first page: status %d cursor %q", code, cursor)
	}

	api = &API{logRanges: rangesB}
	_, _, code = searchSnapshotExchange(t, models.SearchIndex{Subject: sanURI, Limit: 1, Cursor: cursor})
	if code != http.StatusBadRequest {
		t.Fatalf("cursor under a changed log range: want %d, got %d", http.StatusBadRequest, code)
	}
}
