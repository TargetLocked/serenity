package cachefile

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/sagernet/sing/common/varbin"

	"github.com/stretchr/testify/require"
)

func TestSubscriptionBinary(t *testing.T) {
	ctx := context.Background()
	subscription := Subscription{
		LastUpdated: time.Unix(1700000000, 0),
		LastEtag:    "etag",
		URL:         "https://example.com/sub",
		UserAgent:   "ua",
	}
	data, err := subscription.MarshalBinary(ctx)
	require.NoError(t, err)
	var decoded Subscription
	require.NoError(t, decoded.UnmarshalBinary(ctx, data))
	require.Equal(t, subscription.LastUpdated, decoded.LastUpdated)
	require.Equal(t, subscription.LastEtag, decoded.LastEtag)
	require.Equal(t, subscription.URL, decoded.URL)
	require.Equal(t, subscription.UserAgent, decoded.UserAgent)
}

func TestSubscriptionBinaryVersion1(t *testing.T) {
	var buffer bytes.Buffer
	buffer.WriteByte(1)
	content := []byte("[]")
	_, err := varbin.WriteUvarint(&buffer, uint64(len(content)))
	require.NoError(t, err)
	buffer.Write(content)
	require.NoError(t, binary.Write(&buffer, binary.BigEndian, int64(1700000000)))
	require.NoError(t, varbin.Write(&buffer, binary.BigEndian, "etag")) //nolint:staticcheck // the version 1 format
	var decoded Subscription
	require.NoError(t, decoded.UnmarshalBinary(context.Background(), buffer.Bytes()))
	require.Equal(t, time.Unix(1700000000, 0), decoded.LastUpdated)
	require.Equal(t, "etag", decoded.LastEtag)
	require.Empty(t, decoded.URL)
	require.Empty(t, decoded.UserAgent)
}
