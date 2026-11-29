//
// Copyright 2021 The Sigstore Authors.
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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-openapi/runtime/middleware"
	"github.com/go-openapi/swag/conv"
	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/generated/restapi/operations/index"
	"github.com/sigstore/rekor/pkg/indexstorage/mysql"
	"github.com/sigstore/rekor/pkg/log"
	"github.com/sigstore/rekor/pkg/pki"
	"github.com/sigstore/rekor/pkg/types"
	"github.com/sigstore/rekor/pkg/util"
)

func SearchIndexHandler(params index.SearchIndexParams) middleware.Responder {
	query := params.Query

	// A limit or cursor turns this into a resumable snapshot search; without them
	// the endpoint keeps its original behaviour of returning every match at once.
	paginated := query.Cursor != "" || query.Limit > 0
	if query.Cursor != "" && query.Limit == 0 {
		return handleRekorAPIError(params, http.StatusBadRequest,
			errors.New("cursor requires limit"), cursorRequiresLimit)
	}

	// Resolve every query field once, so an unparsable public key is rejected with
	// the same status it always was, and so the snapshot fingerprint is derived
	// from exactly the values the lookup uses.
	resolved, responder := resolveSearchQuery(params)
	if responder != nil {
		return responder
	}
	queryFingerprint, err := fingerprintQuery(resolved.fingerprint)
	if err != nil {
		return handleRekorAPIError(params, http.StatusInternalServerError, err, indexStorageUnexpectedResult)
	}

	rangeFingerprint := logRangeFingerprint(currentShardDescriptions())

	// A continuation request selects records from the snapshot captured by the
	// first page; it never re-queries the live index, so entries added later
	// cannot join the result set.
	if query.Cursor != "" {
		snapshot, delivered, err := searchSnapshots.resolve(query.Cursor, queryFingerprint, rangeFingerprint)
		if err != nil {
			return handleRekorAPIError(params, http.StatusBadRequest, err, err.Error())
		}
		return respondWithSnapshotPage(params, snapshot, delivered)
	}

	matched, responder := searchIndexMatches(params.HTTPRequest.Context(), params, resolved)
	if responder != nil {
		return responder
	}

	if !paginated {
		return index.NewSearchIndexOK().WithPayload(matched)
	}

	// An empty result needs no snapshot; returning it directly avoids retaining a
	// store entry and matches the unpaginated empty response.
	if len(matched) == 0 {
		return index.NewSearchIndexOK().WithPayload([]string{})
	}

	snapshot, err := searchSnapshots.create(matched, queryFingerprint, rangeFingerprint)
	if err != nil {
		if errors.Is(err, ErrSearchSnapshotTooLarge) {
			return handleRekorAPIError(params, http.StatusUnprocessableEntity, err, err.Error())
		}
		return handleRekorAPIError(params, http.StatusInternalServerError, err, indexStorageUnexpectedResult)
	}
	return respondWithSnapshotPage(params, snapshot, 0)
}

// respondWithSnapshotPage returns the next page of a snapshot, issuing a
// Next-Cursor when more records remain. A snapshot that has vanished yields an
// error rather than an empty page, so a caller cannot mistake an expired cursor
// for the end of the results.
func respondWithSnapshotPage(params index.SearchIndexParams, snapshot *searchSnapshot, offset int) middleware.Responder {
	if snapshot == nil {
		return handleRekorAPIError(params, http.StatusBadRequest, ErrCursorUnknown, ErrCursorUnknown.Error())
	}
	// The generated model already bounds limit to [1, 10000]; guard the zero case
	// so a malformed request cannot produce an empty page for a non-empty snapshot.
	limit := int(params.Query.Limit)
	if limit <= 0 {
		limit = 1
	}
	page, more := snapshot.page(offset, limit)
	resp := index.NewSearchIndexOK().WithPayload(page)
	if more {
		cursor, err := cursorFor(snapshot, offset+len(page))
		if err != nil {
			return handleRekorAPIError(params, http.StatusInternalServerError, err, indexStorageUnexpectedResult)
		}
		resp.SetNextCursor(cursor)
	}
	return resp
}

// resolvedSearchQuery is a query with its lookup keys computed once. The handler
// uses the same resolved keys both to fingerprint the snapshot and to look up
// records, so the two can never disagree.
type resolvedSearchQuery struct {
	operator string
	// lookupKey maps each query field that was provided to the index key it is
	// looked up under.
	hashKey, publicKeyKey, emailKey, subjectKey string
	fingerprint                                 normalizedSearchQuery
}

// resolveSearchQuery canonicalizes a query's fields, returning the index keys to
// look up and the normalized form used to fingerprint a snapshot. A non-nil
// responder reports a bad request the same way the original handler did.
func resolveSearchQuery(params index.SearchIndexParams) (resolvedSearchQuery, middleware.Responder) {
	query := params.Query
	resolved := resolvedSearchQuery{
		operator: query.Operator,
		fingerprint: normalizedSearchQuery{
			Operator: query.Operator,
			Email:    strings.ToLower(query.Email.String()),
			Subject:  strings.ToLower(query.Subject),
		},
	}
	// default to "or" if no operator is specified
	if resolved.operator == "" {
		resolved.operator = "or"
	}
	resolved.fingerprint.Operator = resolved.operator

	if query.Hash != "" {
		// This must be a valid hash
		resolved.hashKey = strings.ToLower(util.PrefixSHA(query.Hash))
		resolved.fingerprint.Hash = resolved.hashKey
	}
	if query.PublicKey != nil {
		af, err := pki.NewArtifactFactory(pki.Format(conv.Value(query.PublicKey.Format)))
		if err != nil {
			return resolved, handleRekorAPIError(params, http.StatusBadRequest, err, unsupportedPKIFormat)
		}
		key, err := af.NewPublicKey(bytes.NewReader(query.PublicKey.Content))
		if err != nil {
			return resolved, handleRekorAPIError(params, http.StatusBadRequest, err, malformedPublicKey)
		}
		canonicalKey, err := key.CanonicalValue()
		if err != nil {
			return resolved, handleRekorAPIError(params, http.StatusInternalServerError, err, failedToGenerateCanonicalKey)
		}
		keyHash := sha256.Sum256(canonicalKey)
		resolved.publicKeyKey = strings.ToLower(hex.EncodeToString(keyHash[:]))
		resolved.fingerprint.PublicKey = resolved.publicKeyKey
	}
	if query.Email != "" {
		resolved.emailKey = strings.ToLower(query.Email.String())
	}
	if query.Subject != "" {
		resolved.subjectKey = strings.ToLower(query.Subject)
	}
	return resolved, nil
}

// currentShardDescriptions renders the configured log ranges for fingerprinting.
// Cursors are bound to this value, so a shard change invalidates them.
func currentShardDescriptions() []string {
	if api == nil || api.logRanges == nil {
		return nil
	}
	descriptions := make([]string, 0, len(api.logRanges.GetInactive())+1)
	for _, r := range api.logRanges.GetInactive() {
		descriptions = append(descriptions, fmt.Sprintf("%d/%d", r.TreeID, r.TreeLength))
	}
	active := api.logRanges.GetActive()
	descriptions = append(descriptions, fmt.Sprintf("%d/active", active.TreeID))
	return descriptions
}

// searchIndexMatches runs the query against index storage, returning the set of
// matching entry IDs. A non-nil responder reports an error to the caller.
func searchIndexMatches(httpReqCtx context.Context, params index.SearchIndexParams, resolved resolvedSearchQuery) ([]string, middleware.Responder) {
	var result = NewCollection(resolved.operator)

	// "or" unions every provided key in one batched lookup; "and" looks each key up
	// separately so the Collection can intersect the per-key subsets.
	var lookupKeys []string
	keys := []string{resolved.hashKey, resolved.publicKeyKey, resolved.emailKey, resolved.subjectKey}
	for _, key := range keys {
		if key == "" {
			continue
		}
		if resolved.operator == "or" {
			lookupKeys = append(lookupKeys, key)
			continue
		}
		resultUUIDs, err := indexStorageClient.LookupIndices(httpReqCtx, []string{key})
		if err != nil {
			return nil, handleRekorAPIError(params, http.StatusInternalServerError, fmt.Errorf("index storage error: %w", err), indexStorageUnexpectedResult)
		}
		result.Add(resultUUIDs)
	}
	if len(lookupKeys) > 0 {
		resultUUIDs, err := indexStorageClient.LookupIndices(httpReqCtx, lookupKeys)
		if err != nil {
			return nil, handleRekorAPIError(params, http.StatusInternalServerError, fmt.Errorf("index storage error: %w", err), indexStorageUnexpectedResult)
		}
		result.Add(resultUUIDs)
	}

	return result.Values(), nil
}

func SearchIndexNotImplementedHandler(_ index.SearchIndexParams) middleware.Responder {
	err := models.Error{
		Code:    http.StatusNotImplemented,
		Message: "Search Index API not enabled in this Rekor instance",
	}

	return index.NewSearchIndexDefault(http.StatusNotImplemented).WithPayload(&err)

}

func addToIndex(ctx context.Context, keys []string, value string) error {
	return indexStorageClient.WriteIndex(ctx, keys, value)
}

func storeAttestation(ctx context.Context, uuid string, attestation []byte) error {
	return attestationStorageClient.StoreAttestation(ctx, uuid, attestation)
}

// Uniq is a collection of unique elements.
type Uniq map[string]struct{}

func NewUniq() Uniq {
	return make(Uniq)
}

func (u Uniq) Add(elements ...string) {
	for _, e := range elements {
		u[e] = struct{}{}
	}
}

func (u Uniq) Values() []string {
	var result []string
	for k := range u {
		result = append(result, k)
	}
	return result
}

// Intersect returns the intersection of two collections.
func (u Uniq) Intersect(other Uniq) Uniq {
	result := make(Uniq)
	for k := range u {
		if _, ok := other[k]; ok {
			result[k] = struct{}{}
		}
	}
	return result
}

// Union returns the union of two collections.
func (u Uniq) Union(other Uniq) Uniq {
	result := make(Uniq)
	for k := range u {
		result[k] = struct{}{}
	}
	for k := range other {
		result[k] = struct{}{}
	}
	return result
}

// Collection is a collection of sets.
//
// its resulting values is a union or intersection of all the sets, depending on the operator.
type Collection struct {
	subsets  []Uniq
	operator string
}

// NewCollection creates a new collection.
func NewCollection(operator string) *Collection {
	return &Collection{
		subsets:  []Uniq{},
		operator: operator,
	}
}

// Add adds the elements into a new subset in the collection.
func (u *Collection) Add(elements []string) {
	subset := Uniq{}
	subset.Add(elements...)
	u.subsets = append(u.subsets, subset)
}

// Values flattens the subsets using the operator, and returns the collection as a slice of strings.
func (u *Collection) Values() []string {
	if len(u.subsets) == 0 {
		return []string{}
	}
	subset := u.subsets[0]
	for i := 1; i < len(u.subsets); i++ {
		if strings.EqualFold(u.operator, "and") {
			subset = subset.Intersect(u.subsets[i])
		} else {
			subset = subset.Union(u.subsets[i])
		}
	}
	return subset.Values()
}

// indexAcceptedEntry is best-effort: an indexing failure must never change the
// response for an entry already accepted by the transparency log.
func indexAcceptedEntry(ctx context.Context, entry types.EntryImpl, entryID string) {
	if indexStorageClient != nil {
		writeIndex := func() {
			start := time.Now()
			var err error
			defer func() {
				labels := map[string]string{
					"success": strconv.FormatBool(err == nil),
				}
				metricIndexStorageLatency.With(labels).Observe(float64(time.Since(start)))
			}()
			keys, err := entry.IndexKeys()
			if err != nil {
				log.ContextLogger(ctx).Errorf("getting entry index keys: %v", err)
				return
			}
			if err = addToIndex(context.WithoutCancel(ctx), keys, entryID); err != nil {
				log.ContextLogger(ctx).Errorf("adding keys to index: %v", err)
			}
		}
		// Register before computing keys, so StopAPI waits for this entry to reach the
		// backend instead of shutting it down underneath a handler that outlived the
		// HTTP shutdown deadline.
		indexStorageMu.Lock()
		stopped := indexStorageStopped
		if !stopped {
			indexStorageWriters.Add(1)
		}
		indexStorageMu.Unlock()
		if stopped {
			log.ContextLogger(ctx).Errorf("index storage is shutting down; entry %s may require backfill-index", entryID)
			return
		}
		if _, buffered := indexStorageClient.(*mysql.IndexStorageProvider); buffered {
			// MySQL only enqueues here; the bundler bounds concurrent database work.
			// Avoid one detached producer goroutine per upload.
			defer indexStorageWriters.Done()
			writeIndex()
			return
		}
		go func() {
			defer indexStorageWriters.Done()
			writeIndex()
		}()
	}
}
