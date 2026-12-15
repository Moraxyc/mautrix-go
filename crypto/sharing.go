// Copyright (c) 2024 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package crypto

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog"
	"go.mau.fi/util/ptr"
	"go.mau.fi/util/random"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

// Callback function to process a received secret.
//
// Returning true or an error will immediately return from the wait loop, returning false will continue waiting for new responses.
type SecretReceiverFunc func(string) (bool, error)

func (mach *OlmMachine) GetOrRequestSecret(ctx context.Context, name id.Secret, receiver SecretReceiverFunc, timeout time.Duration) (err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// always offer our stored secret first, if any
	secret, err := mach.CryptoStore.GetSecret(ctx, name)
	if err != nil {
		return err
	} else if secret != "" {
		if ok, err := receiver(secret); ok || err != nil {
			return err
		}
	}

	requestID, secretChan := random.String(64), make(chan string, 5)
	mach.secretLock.Lock()
	mach.secretListeners[requestID] = secretChan
	mach.secretLock.Unlock()
	defer func() {
		mach.secretLock.Lock()
		delete(mach.secretListeners, requestID)
		mach.secretLock.Unlock()
	}()

	// request secret from any device
	err = mach.sendToOneDevice(ctx, mach.Client.UserID, id.DeviceID("*"), event.ToDeviceSecretRequest, &event.SecretRequestEventContent{
		Action:             event.SecretRequestRequest,
		RequestID:          requestID,
		Name:               name,
		RequestingDeviceID: mach.Client.DeviceID,
	})
	if err != nil {
		return
	}

	// best effort cancel request from all devices when returning
	defer func() {
		go mach.sendToOneDevice(context.Background(), mach.Client.UserID, id.DeviceID("*"), event.ToDeviceSecretRequest, &event.SecretRequestEventContent{
			Action:             event.SecretRequestCancellation,
			RequestID:          requestID,
			RequestingDeviceID: mach.Client.DeviceID,
		})
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case secret = <-secretChan:
			if ok, err := receiver(secret); err != nil {
				return err
			} else if ok {
				return mach.CryptoStore.PutSecret(ctx, name, secret)
			}
		}
	}
}

func (mach *OlmMachine) HandleSecretRequest(ctx context.Context, userID id.UserID, content *event.SecretRequestEventContent) {
	log := mach.machOrContextLog(ctx).With().
		Stringer("user_id", userID).
		Stringer("requesting_device_id", content.RequestingDeviceID).
		Stringer("action", content.Action).
		Str("request_id", content.RequestID).
		Stringer("secret", content.Name).
		Logger()

	log.Trace().Msg("Handling secret request")

	if content.Action == event.SecretRequestCancellation {
		log.Trace().Msg("Secret request cancellation is unimplemented, ignoring")
		return
	} else if content.Action != event.SecretRequestRequest {
		log.Warn().Msg("Ignoring unknown secret request action")
		return
	}

	// immediately ignore requests from other users
	if userID != mach.Client.UserID || content.RequestingDeviceID == "" {
		log.Debug().Msg("Secret request was not from our own device, ignoring")
		return
	}

	if content.RequestingDeviceID == mach.Client.DeviceID {
		log.Debug().Msg("Secret request was from this device, ignoring")
		return
	}

	device, err := mach.GetOrFetchDevice(ctx, mach.Client.UserID, content.RequestingDeviceID)
	if err != nil {
		log.Err(err).Msg("Failed to get or fetch requesting device")
		return
	}
	trust, err := mach.ResolveTrustContext(ctx, device)
	if err != nil {
		log.Err(err).Msg("Failed to check if requesting device is verified")
		return
	}

	if trust < id.TrustStateCrossSignedVerified {
		log.Warn().Stringer("trust_level", trust).Msg("Requesting device is not verified, ignoring request")
		return
	}

	secret, err := mach.CryptoStore.GetSecret(ctx, content.Name)
	if err != nil {
		log.Err(err).Msg("Failed to get secret from store")
		return
	} else if secret != "" {
		log.Debug().Msg("Responding to secret request")
		mach.SendEncryptedToDevice(ctx, device, event.ToDeviceSecretSend, event.Content{
			Parsed: event.SecretSendEventContent{
				RequestID: content.RequestID,
				Secret:    secret,
			},
		})
	} else {
		log.Debug().Msg("No stored secret found, secret request ignored")
	}
}

func (mach *OlmMachine) receiveSecret(ctx context.Context, evt *DecryptedOlmEvent, content *event.SecretSendEventContent) {
	log := mach.machOrContextLog(ctx).With().
		Stringer("sender", evt.Sender).
		Stringer("sender_key", evt.SenderKey).
		Stringer("sender_device", ptr.Val(evt.SenderDevice).DeviceID).
		Str("request_id", content.RequestID).
		Logger()
	ctx = log.WithContext(ctx)

	if content.Secret == "" {
		log.Warn().Msg("Ignoring secret with empty value")
		return
	} else if !mach.allowReceiveSecret(ctx, evt) {
		return
	}

	mach.secretLock.Lock()
	secretChan := mach.secretListeners[content.RequestID]
	mach.secretLock.Unlock()
	if secretChan == nil {
		log.Warn().Msg("Ignoring secret with unknown request ID")
		return
	}

	// secret channel is buffered and we don't want to block
	// at worst we drop _some_ of the responses
	select {
	case secretChan <- content.Secret:
	default:
	}
}

func (mach *OlmMachine) allowReceiveSecret(ctx context.Context, evt *DecryptedOlmEvent) bool {
	log := zerolog.Ctx(ctx)
	if evt.Sender != mach.Client.UserID {
		log.Debug().Msg("Ignoring secret from another user")
	} else if evt.SenderDevice == nil {
		log.Warn().Msg("Ignoring secret from unknown device")
	} else if trust, err := mach.ResolveTrustContextWithKeys(ctx, evt.SenderDevice, evt.SenderDeviceKeys); err != nil {
		log.Err(err).Msg("Failed to resolve trust of device sending secret")
	} else if trust < id.TrustStateCrossSignedVerified {
		log.Warn().Stringer("trust_state", trust).Msg("Ignoring secret from unverified device")
	} else {
		return true
	}
	return false
}

func (mach *OlmMachine) receiveSecretPush(ctx context.Context, evt *DecryptedOlmEvent, content *event.SecretPushEventContent) {
	log := mach.machOrContextLog(ctx).With().
		Str("action", "secret_push").
		Stringer("sender", evt.Sender).
		Stringer("sender_device", ptr.Val(evt.SenderDevice).DeviceID).
		Stringer("secret_name", content.Name).
		Logger()
	ctx = log.WithContext(ctx)

	if content.Name == "" || content.Secret == "" {
		log.Warn().Msg("Ignoring secret push with empty name or value")
	} else if !mach.allowReceiveSecret(ctx, evt) {
		// This was already logged
	} else if mach.SecretPushReceiver == nil {
		log.Debug().Msg("No push callback set, ignoring received secret")
	} else {
		log.Trace().Msg("Successfully validated secret push, sending to callback")
		mach.SecretPushReceiver(ctx, evt, content)
	}
}

// PushSecret shares a stored secret with all other cross-signed devices of our own user via
// MSC4385 secret push events.
func (mach *OlmMachine) PushSecret(ctx context.Context, name id.Secret) error {
	log := mach.machOrContextLog(ctx).With().
		Str("action", "secret_push").
		Stringer("secret_name", name).
		Logger()

	secret, err := mach.CryptoStore.GetSecret(ctx, name)
	if err != nil {
		return fmt.Errorf("failed to get secret from store: %w", err)
	} else if secret == "" {
		return fmt.Errorf("no stored secret named %s", name)
	}

	// Refresh the device list so recently cross-signed devices resolve as trusted
	devices, err := mach.FetchKeys(ctx, []id.UserID{mach.Client.UserID}, true)
	if err != nil {
		return fmt.Errorf("failed to fetch own devices: %w", err)
	}

	content := &event.Content{Parsed: event.SecretPushEventContent{
		Name:   name,
		Secret: secret,
	}}
	messages := make(map[id.DeviceID]*event.Content)
	for deviceID, device := range devices[mach.Client.UserID] {
		if deviceID == mach.Client.DeviceID {
			continue
		}
		trust, err := mach.ResolveTrustContext(ctx, device)
		if err != nil {
			log.Err(err).Stringer("device_id", deviceID).Msg("Failed to resolve trust of device, not pushing secret to it")
			continue
		} else if trust < id.TrustStateCrossSignedVerified {
			log.Debug().Stringer("device_id", deviceID).Stringer("trust_state", trust).Msg("Not pushing secret to unverified device")
			continue
		}
		messages[deviceID] = content
	}
	if len(messages) == 0 {
		log.Debug().Msg("No cross-signed devices to push secret to")
		return nil
	}
	req, err := mach.EncryptToDevices(ctx, event.ToDeviceSecretPush, &mautrix.ReqSendToDevice{
		Messages: map[id.UserID]map[id.DeviceID]*event.Content{mach.Client.UserID: messages},
	})
	if err != nil {
		return fmt.Errorf("failed to encrypt secret push: %w", err)
	}
	if _, err = mach.Client.SendToDevice(ctx, event.ToDeviceEncrypted, req); err != nil {
		return fmt.Errorf("failed to send secret push: %w", err)
	}
	log.Debug().Int("device_count", len(messages)).Msg("Pushed secret to devices")
	return nil
}

// PushSecretToDevice sends the caller-validated secret via MSC4385 to one
// cross-signed device of our own user, without re-reading the secret from storage.
func (mach *OlmMachine) PushSecretToDevice(ctx context.Context, deviceID id.DeviceID, name id.Secret, secret string) error {
	if name == "" || name == id.SecretXSMaster || secret == "" {
		return fmt.Errorf("cannot push an empty secret or the master key")
	}
	if deviceID == "" || deviceID == "*" || deviceID == mach.Client.DeviceID {
		return fmt.Errorf("invalid secret push target %q", deviceID)
	}
	user := mach.Client.UserID
	device, err := mach.CryptoStore.GetDevice(ctx, user, deviceID)
	if err != nil {
		return fmt.Errorf("get secret push target: %w", err)
	}
	if device == nil || device.Deleted || device.DeviceID != deviceID || device.UserID != user || device.Trust < id.TrustStateUnset {
		return fmt.Errorf("missing or blocked own device %q", deviceID)
	}
	peer := *device
	// SAS can mark a device locally verified before either signature is available.
	if mach.CrossSigningKeys == nil {
		return fmt.Errorf("no local cross-signing identity")
	}
	own := mach.CrossSigningKeys.PublicKeys()
	keys, err := mach.CryptoStore.GetCrossSigningKeys(ctx, user)
	if err != nil {
		return fmt.Errorf("get own cross-signing keys: %w", err)
	}
	if keys[id.XSUsageMaster].Key != own.MasterKey || keys[id.XSUsageSelfSigning].Key != own.SelfSigningKey {
		return fmt.Errorf("own cross-signing keys missing or changed")
	}
	if err = mach.checkOwnerSignatures(ctx, &peer, own.MasterKey, own.SelfSigningKey); err != nil {
		return err
	}
	return mach.SendEncryptedToDevice(ctx, &peer, event.ToDeviceSecretPush, event.Content{Parsed: event.SecretPushEventContent{Name: name, Secret: secret}})
}

var errNotOwnerSigned = errors.New("device not cross-signed")

func (mach *OlmMachine) checkOwnerSignatures(ctx context.Context, peer *id.Device, master, self id.Ed25519) error {
	user := peer.UserID
	if self == "" || master == "" {
		return fmt.Errorf("%w: missing owner keys", errNotOwnerSigned)
	}
	signed, err := mach.CryptoStore.IsKeySignedBy(ctx, user, self, user, master)
	if err != nil {
		return fmt.Errorf("check self-signing key signature: %w", err)
	} else if !signed {
		return fmt.Errorf("%w: self-signing key is not signed by own master key", errNotOwnerSigned)
	}
	signed, err = mach.CryptoStore.IsKeySignedBy(ctx, user, peer.SigningKey, user, self)
	if err != nil {
		return fmt.Errorf("check device signature: %w", err)
	} else if !signed {
		return fmt.Errorf("%w: device %q is not signed by own self-signing key", errNotOwnerSigned, peer.DeviceID)
	}
	return nil
}
