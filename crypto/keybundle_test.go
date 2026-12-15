package crypto

import (
	"context"
	"github.com/stretchr/testify/require"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto/olm"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
	"testing"
)

func TestDelayedRoomKeyBundle(t *testing.T) {
	m := newMachine(t, "@bob:test")
	ctx := t.Context()
	c := &event.RoomKeyBundleEventContent{RoomID: "!a:test"}
	evt := &DecryptedOlmEvent{Sender: "@alice:test", SenderKey: "curve"}
	var got *DecryptedOlmEvent
	m.OnRoomKeyBundle = func(_ context.Context, e *DecryptedOlmEvent, _ *event.RoomKeyBundleEventContent) { got = e }
	m.receiveRoomKeyBundle(ctx, evt, c)
	require.Nil(t, got)
	evt.SenderDeviceKeys = &mautrix.DeviceKeys{}
	m.receiveRoomKeyBundle(ctx, evt, c)
	require.Same(t, evt, got)
	b := &RoomKeyBundle{}
	for _, room := range []id.RoomID{c.RoomID, "!other:test"} {
		out, err := olm.NewOutboundGroupSession()
		require.NoError(t, err)
		in, err := NewInboundGroupSession("original", "ed", room, out.Key(), 0, 0, nil, false)
		require.NoError(t, err)
		s, err := in.export()
		require.NoError(t, err)
		b.RoomKeys = append(b.RoomKeys, s)
	}
	require.NoError(t, m.ImportRoomKeyBundleFrom(ctx, evt.Sender, evt.SenderKey, c.RoomID, b))
	for i, s := range b.RoomKeys {
		in, err := m.CryptoStore.GetGroupSession(ctx, s.RoomID, s.SessionID)
		require.NoError(t, err)
		if i == 1 {
			require.Nil(t, in)
			continue
		}
		require.NotNil(t, in)
		require.True(t, *in.SharedHistory)
		require.Equal(t, id.KeySourceForward, in.KeySource)
		require.Equal(t, evt.Sender, in.SourceUser)
		require.Equal(t, []string{"curve"}, in.ForwardingChains)
	}
}
