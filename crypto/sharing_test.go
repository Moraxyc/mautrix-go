package crypto

import (
	"testing"

	"github.com/stretchr/testify/require"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/id"
)

func TestPushSecretToDeviceRequiresOwnSignatures(t *testing.T) {
	ctx := t.Context()
	const user id.UserID = "@me:example.org"
	store := NewMemoryStore(nil)
	mach := &OlmMachine{Log: &noopLogger, Client: &mautrix.Client{UserID: user, DeviceID: "SELF"}, CryptoStore: store}
	keys, err := mach.GenerateCrossSigningKeys()
	require.NoError(t, err)
	mach.CrossSigningKeys = keys
	own := keys.PublicKeys()
	require.NoError(t, store.PutCrossSigningKey(ctx, user, id.XSUsageMaster, own.MasterKey))
	require.NoError(t, store.PutCrossSigningKey(ctx, user, id.XSUsageSelfSigning, own.SelfSigningKey))
	peer := &id.Device{UserID: user, DeviceID: "PEER", SigningKey: "peer", Trust: id.TrustStateVerified}
	require.NoError(t, store.PutDevice(ctx, user, peer))
	push := func() error { return mach.PushSecretToDevice(ctx, peer.DeviceID, id.SecretXSSelfSigning, "test") }
	require.ErrorContains(t, push(), "not signed by own master key")
	require.NoError(t, store.PutSignature(ctx, user, own.SelfSigningKey, user, own.MasterKey, "verified"))
	require.ErrorContains(t, push(), "not signed by own self-signing key")
	require.NoError(t, store.PutSignature(ctx, user, peer.SigningKey, user, own.SelfSigningKey, "verified"))
	require.ErrorContains(t, mach.PushSecretToDevice(ctx, peer.DeviceID, id.SecretXSMaster, "test"), "master key")
	peer.Trust = id.TrustStateBlacklisted
	require.ErrorContains(t, push(), "blocked")
	for _, target := range []id.DeviceID{"", "*", "SELF"} {
		require.ErrorContains(t, mach.PushSecretToDevice(ctx, target, id.SecretXSUserSigning, "test"), "invalid")
	}
	require.NoError(t, store.PutCrossSigningKey(ctx, user, id.XSUsageMaster, "rotated"))
	peer.Trust = id.TrustStateVerified
	require.ErrorContains(t, push(), "changed")
}
