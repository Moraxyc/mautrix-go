// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package crypto

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto/olm"
	"maunium.net/go/mautrix/crypto/signatures"
	"maunium.net/go/mautrix/id"
)

// keyUploadServer records the key uploads that carry keys, and answers with
// enough one-time keys that no new ones are needed.
type keyUploadServer struct {
	lock    sync.Mutex
	uploads []mautrix.ReqUploadKeys
	fail    bool
}

func (s *keyUploadServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/_matrix/client/v3/keys/upload" {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req mautrix.ReqUploadKeys
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.fail {
		http.Error(w, `{"errcode":"M_UNKNOWN","error":"failed"}`, http.StatusInternalServerError)
		return
	}
	if req.DeviceKeys != nil || len(req.OneTimeKeys) > 0 || len(req.FallbackKeys) > 0 {
		s.uploads = append(s.uploads, req)
	}
	_, _ = w.Write([]byte(`{"one_time_key_counts":{"signed_curve25519":50}}`))
}

func (s *keyUploadServer) take() []mautrix.ReqUploadKeys {
	s.lock.Lock()
	defer s.lock.Unlock()
	out := s.uploads
	s.uploads = nil
	return out
}

func newFallbackKeyMachine(t *testing.T) (*OlmMachine, *keyUploadServer) {
	srv := &keyUploadServer{}
	httpSrv := httptest.NewServer(srv)
	t.Cleanup(httpSrv.Close)
	client, err := mautrix.NewClient(httpSrv.URL, "@bob:example.org", "token")
	require.NoError(t, err)
	client.DeviceID = "BOBDEVICE"
	mach := NewOlmMachine(client, nil, NewMemoryStore(nil), mockStateStore{})
	require.NoError(t, mach.Load(context.Background()))
	// Device keys are already on the server.
	mach.account.Shared = true
	return mach, srv
}

var fullOTKs = &mautrix.OTKCount{SignedCurve25519: 50}

func onlyFallbackKey(t *testing.T, mach *OlmMachine, upload mautrix.ReqUploadKeys) (id.KeyID, id.Curve25519) {
	t.Helper()
	require.Len(t, upload.FallbackKeys, 1)
	for keyID, key := range upload.FallbackKeys {
		algorithm, _ := keyID.Parse()
		assert.Equal(t, id.KeyAlgorithmSignedCurve25519, algorithm)
		require.NotNil(t, key.Fallback)
		assert.True(t, *key.Fallback)
		ok, err := signatures.VerifySignatureJSON(&key, mach.Client.UserID, mach.Client.DeviceID.String(), mach.account.SigningKey())
		require.NoError(t, err)
		assert.True(t, ok, "fallback key signature must verify with fallback: true included")
		return keyID, key.Key
	}
	panic("unreachable")
}

// startSessionWith makes a pre-key message for mach's account using key, the
// way a device that claimed key would.
func startSessionWith(t *testing.T, mach *OlmMachine, key id.Curve25519) string {
	t.Helper()
	alice, err := olm.NewAccount()
	require.NoError(t, err)
	sess, err := alice.NewOutboundSession(mach.account.IdentityKey(), key)
	require.NoError(t, err)
	msgType, ciphertext, err := sess.Encrypt([]byte("hello"))
	require.NoError(t, err)
	require.Equal(t, id.OlmMsgTypePreKey, msgType)
	return string(ciphertext)
}

func TestFallbackKeyUploadedWhenServerHasNone(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	uploads := srv.take()
	require.Len(t, uploads, 1)
	assert.Empty(t, uploads[0].OneTimeKeys)
	assert.Nil(t, uploads[0].DeviceKeys)
	onlyFallbackKey(t, mach, uploads[0])

	unpublished, err := mach.account.Internal.FallbackKeyUnpublished()
	require.NoError(t, err)
	assert.Empty(t, unpublished, "uploaded fallback key must be marked as published")
}

func TestFallbackKeyLeftAloneWhenUnusedOrUnknown(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{id.KeyAlgorithmSignedCurve25519})
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, nil)
	mach.HandleOTKCounts(ctx, fullOTKs)
	assert.Empty(t, srv.take())
}

func TestFallbackKeyReplacedAfterUse(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	uploads := srv.take()
	require.Len(t, uploads, 1)
	firstID, firstKey := onlyFallbackKey(t, mach, uploads[0])
	claimedFirst := startSessionWith(t, mach, firstKey)

	// The server still has the key unused: nothing to do.
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{id.KeyAlgorithmSignedCurve25519})
	assert.Empty(t, srv.take())

	// Another device claimed it: replace it.
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	uploads = srv.take()
	require.Len(t, uploads, 1)
	secondID, secondKey := onlyFallbackKey(t, mach, uploads[0])
	assert.NotEqual(t, firstID, secondID)
	assert.NotEqual(t, firstKey, secondKey)

	// The replaced key still works for a session started just before.
	_, err := mach.account.Internal.NewInboundSession(claimedFirst)
	assert.NoError(t, err, "previous fallback key must stay usable for a while")

	// Once its lifetime has passed, the next sync forgets it.
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{id.KeyAlgorithmSignedCurve25519})
	_, err = mach.account.Internal.NewInboundSession(claimedFirst)
	assert.NoError(t, err, "previous fallback key must not be forgotten before its lifetime")
	mach.OldFallbackKeyLifetime = time.Nanosecond
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{id.KeyAlgorithmSignedCurve25519})
	_, err = mach.account.Internal.NewInboundSession(claimedFirst)
	assert.Error(t, err, "previous fallback key must be forgotten after its lifetime")

	// The current one is kept.
	_, err = mach.account.Internal.NewInboundSession(startSessionWith(t, mach, secondKey))
	assert.NoError(t, err)
	assert.Empty(t, srv.take())

	// The forgotten key stays forgotten in the stored account.
	stored, err := mach.CryptoStore.GetAccount(ctx)
	require.NoError(t, err)
	_, err = stored.Internal.NewInboundSession(claimedFirst)
	assert.Error(t, err)
}

func TestFallbackKeyRetriedAfterFailedUpload(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	srv.fail = true
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	srv.fail = false
	unpublished, err := mach.account.Internal.FallbackKeyUnpublished()
	require.NoError(t, err)
	require.Len(t, unpublished, 1, "failed upload must leave the key unpublished")
	var pending id.Curve25519
	for _, key := range unpublished {
		pending = key
	}

	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	uploads := srv.take()
	require.Len(t, uploads, 1)
	_, key := onlyFallbackKey(t, mach, uploads[0])
	assert.Equal(t, pending, key, "the pending key is sent again instead of a new one")
}

func TestShareKeysSendsUnpublishedFallbackKey(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	require.NoError(t, mach.account.Internal.GenFallbackKey())
	require.NoError(t, mach.ShareKeys(ctx, 50))
	uploads := srv.take()
	require.Len(t, uploads, 1)
	onlyFallbackKey(t, mach, uploads[0])

	// Nothing left to send.
	require.NoError(t, mach.ShareKeys(ctx, 50))
	assert.Empty(t, srv.take())
}

func TestProcessSyncResponseUploadsFallbackKey(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	mach.ProcessSyncResponse(ctx, &mautrix.RespSync{DeviceOTKCount: *fullOTKs, FallbackKeys: []id.KeyAlgorithm{}}, "")
	uploads := srv.take()
	require.Len(t, uploads, 1)
	onlyFallbackKey(t, mach, uploads[0])
}

func TestStoredAccountKeepsOldFallbackKeyAfterLoad(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	_, firstKey := onlyFallbackKey(t, mach, srv.take()[0])
	claimedFirst := startSessionWith(t, mach, firstKey)
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	require.Len(t, srv.take(), 1)

	// A restart doesn't know how old the previous key is, so it gets a full lifetime again.
	restarted := NewOlmMachine(mach.Client, nil, mach.CryptoStore, mockStateStore{})
	require.NoError(t, restarted.Load(ctx))
	restarted.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{id.KeyAlgorithmSignedCurve25519})
	_, err := restarted.account.Internal.NewInboundSession(claimedFirst)
	assert.NoError(t, err)
}
