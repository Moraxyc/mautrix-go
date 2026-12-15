// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package crypto

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog"

	"maunium.net/go/mautrix/crypto/attachment"
	"maunium.net/go/mautrix/crypto/olm"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

type RoomKeyBundle struct {
	RoomKeys []*ExportedSession                   `json:"room_keys,omitempty"`
	Withheld []*event.RoomKeyWithheldEventContent `json:"withheld,omitempty"`
}

func (mach *OlmMachine) BuildRoomKeyBundle(ctx context.Context, room id.RoomID) (*RoomKeyBundle, error) {
	b := &RoomKeyBundle{}
	rows := mach.CryptoStore.GetGroupSessionsForRoom(ctx, room)
	if rows == nil {
		return b, nil
	}
	sessions, err := rows.AsList()
	if err != nil {
		return nil, err
	}
	for _, s := range sessions {
		if s.RoomID != room {
			return nil, errors.New("unexpected session room")
		}
		if s.SharedHistory == nil || !*s.SharedHistory {
			b.Withheld = append(b.Withheld, &event.RoomKeyWithheldEventContent{RoomID: room, Algorithm: id.AlgorithmMegolmV1, SessionID: s.ID(), SenderKey: s.SenderKey, Code: event.RoomKeyWithheldHistoryNotShared})
			continue
		}
		k, err := s.export()
		if err != nil {
			return nil, err
		}
		k.ForwardingChains = nil
		k.SharedHistory = nil
		b.RoomKeys = append(b.RoomKeys, k)
	}
	return b, nil
}

var ErrNoEligibleBundleDevices = errors.New("no eligible devices for room key bundle")

// SendRoomKeyBundle succeeds if at least one eligible device was sent the bundle.
func (mach *OlmMachine) SendRoomKeyBundle(ctx context.Context, room id.RoomID, user id.UserID) error {
	b, err := mach.BuildRoomKeyBundle(ctx, room)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	file := attachment.NewEncryptedFile()
	upload, err := mach.Client.UploadBytes(ctx, file.Encrypt(raw), "application/octet-stream")
	if err != nil {
		return err
	}
	content := event.Content{Parsed: &event.RoomKeyBundleEventContent{RoomID: room, File: event.EncryptedFileInfo{URL: upload.ContentURI.CUString(), EncryptedFile: *file}}}
	devices, err := mach.FetchKeys(ctx, []id.UserID{user}, true)
	if err != nil {
		return err
	}
	keys, err := mach.CryptoStore.GetCrossSigningKeys(ctx, user)
	if err != nil {
		return err
	}
	sent := false
	var errs []error
	for did, d := range devices[user] {
		if d == nil || d.Deleted || d.UserID != user || d.DeviceID != did || did == "" || did == "*" || d.Trust < id.TrustStateUnset {
			continue
		}
		if err = mach.checkOwnerSignatures(ctx, d, keys[id.XSUsageMaster].Key, keys[id.XSUsageSelfSigning].Key); err != nil {
			if !errors.Is(err, errNotOwnerSigned) {
				errs = append(errs, err)
			}
			continue
		}
		if err = mach.SendEncryptedToDevice(ctx, d, event.ToDeviceRoomKeyBundle, content); err != nil {
			errs = append(errs, err)
		} else {
			sent = true
		}
	}
	if sent {
		return nil
	}
	if len(errs) == 0 {
		return ErrNoEligibleBundleDevices
	}
	return errors.Join(errs...)
}

func (mach *OlmMachine) receiveRoomKeyBundle(ctx context.Context, evt *DecryptedOlmEvent, content *event.RoomKeyBundleEventContent) {
	if evt.SenderDeviceKeys == nil {
		zerolog.Ctx(ctx).Warn().
			Stringer("room_id", content.RoomID).
			Msg("Dropping room key bundle with no sender device keys")
		return
	}
	if mach.OnRoomKeyBundle != nil {
		mach.OnRoomKeyBundle(ctx, evt, content)
	} else {
		zerolog.Ctx(ctx).Debug().
			Stringer("room_id", content.RoomID).
			Msg("No room key bundle handler set")
	}
}

func (mach *OlmMachine) DownloadRoomKeyBundle(ctx context.Context, content *event.RoomKeyBundleEventContent) (*RoomKeyBundle, error) {
	parsedURL, err := content.File.URL.Parse()
	if err != nil {
		return nil, fmt.Errorf("failed to parse file URL: %w", err)
	}
	err = content.File.PrepareForDecryption()
	if err != nil {
		return nil, fmt.Errorf("failed to parse file keys: %w", err)
	}
	resp, err := mach.Client.Download(ctx, parsedURL)
	if err != nil {
		return nil, fmt.Errorf("failed to download file: %w", err)
	}
	var bundle RoomKeyBundle
	stream := content.File.DecryptStream(resp.Body)
	err = json.UnmarshalRead(stream, &bundle)
	if err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("failed to decode room key bundle: %w", err)
	}
	err = stream.Close()
	if err != nil {
		return nil, fmt.Errorf("failed to close decryption stream: %w", err)
	}
	return &bundle, nil
}

var (
	ErrKeyBundleUnknownAlgorithm     = errors.New("ignoring room key in bundle with weird algorithm")
	ErrKeyBundleMismatchingRoomID    = errors.New("mismatching room ID in key bundle session")
	ErrKeyBundleMismatchingSessionID = errors.New("imported session from key bundle has different ID than expected")
)

func (mach *OlmMachine) ImportRoomKeyFromBundleWithoutSaving(
	session *ExportedSession,
	evt *DecryptedOlmEvent,
	config *event.EncryptionEventContent,
) (*InboundGroupSession, error) {
	bundleContent, ok := evt.Content.Parsed.(*event.RoomKeyBundleEventContent)
	if !ok {
		return nil, fmt.Errorf("invalid room key bundle event content type: %T", evt.Content.Parsed)
	}
	roomID := bundleContent.RoomID
	if session.Algorithm != id.AlgorithmMegolmV1 {
		return nil, fmt.Errorf("%w %s", ErrKeyBundleUnknownAlgorithm, session.Algorithm)
	} else if session.RoomID != roomID {
		return nil, fmt.Errorf("%w (%q != %q)", ErrKeyBundleMismatchingRoomID, session.RoomID, roomID)
	}

	igsInternal, err := olm.InboundGroupSessionImport([]byte(session.SessionKey))
	if err != nil {
		return nil, fmt.Errorf("failed to import session from bundle: %w", err)
	} else if igsInternal.ID() != session.SessionID {
		return nil, fmt.Errorf("%w (%q != %q)", ErrKeyBundleMismatchingSessionID, session.SessionID, igsInternal.ID())
	}
	var maxAge time.Duration
	var maxMessages int
	if config != nil {
		maxAge = time.Duration(config.RotationPeriodMillis) * time.Millisecond
		maxMessages = config.RotationPeriodMessages
	}
	return &InboundGroupSession{
		Internal:         igsInternal,
		SigningKey:       session.SenderClaimedKeys.Ed25519,
		SenderKey:        session.SenderKey,
		RoomID:           session.RoomID,
		ForwardingChains: []string{evt.SenderKey.String()},
		id:               session.SessionID,

		ReceivedAt:    time.Now().UTC(),
		MaxAge:        maxAge.Milliseconds(),
		MaxMessages:   maxMessages,
		SharedHistory: new(true),
		KeySource:     id.KeySourceBundle,
		SourceUser:    evt.Sender,
	}, nil
}

func (mach *OlmMachine) ImportRoomKeyFromBundle(
	ctx context.Context,
	evt *DecryptedOlmEvent,
	session *ExportedSession,
) (*InboundGroupSession, error) {
	config, err := mach.StateStore.GetEncryptionEvent(ctx, session.RoomID)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).
			Stringer("room_id", session.RoomID).
			Stringer("session_id", session.SessionID).
			Msg("Failed to get encryption event for room")
	}
	imported, err := mach.ImportRoomKeyFromBundleWithoutSaving(session, evt, config)
	if err != nil {
		return nil, err
	}
	err = mach.StoreGroupSession(ctx, imported)
	if err != nil {
		return nil, fmt.Errorf("failed to store room key from bundle: %w", err)
	}
	return imported, nil
}

func (mach *OlmMachine) ImportRoomKeyBundle(ctx context.Context, evt *DecryptedOlmEvent, bundle *RoomKeyBundle) {
	content, ok := evt.Content.Parsed.(*event.RoomKeyBundleEventContent)
	if ok {
		if err := mach.ImportRoomKeyBundleFrom(ctx, evt.Sender, evt.SenderKey, content.RoomID, bundle); err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to store bundle sessions")
		}
	}
}

// ImportRoomKeyBundleFrom imports a previously authenticated bundle. Only storage failures need retrying.
func (mach *OlmMachine) ImportRoomKeyBundleFrom(ctx context.Context, sender id.UserID, key id.SenderKey, room id.RoomID, bundle *RoomKeyBundle) error {
	evt := &DecryptedOlmEvent{Sender: sender, SenderKey: key, Content: event.Content{Parsed: &event.RoomKeyBundleEventContent{RoomID: room}}}
	for _, wh := range bundle.Withheld {
		if wh != nil && wh.RoomID == room {
			mach.HandleRoomKeyWithheld(ctx, wh)
		}
	}
	config, err := mach.StateStore.GetEncryptionEvent(ctx, room)
	if err != nil {
		return err
	}
	for _, sess := range bundle.RoomKeys {
		if sess == nil || sess.RoomID != room {
			continue
		}
		igs, err := mach.ImportRoomKeyFromBundleWithoutSaving(sess, evt, config)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Stringer("session_id", sess.SessionID).Msg("Invalid key in bundle")
			continue
		}
		if err = mach.StoreGroupSession(ctx, igs); err != nil {
			return err
		}
	}
	return nil
}
