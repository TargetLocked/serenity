package parser

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/include"

	"github.com/stretchr/testify/require"
)

func TestParseBoxSubscriptionLegacyDNS(t *testing.T) {
	content := `{
  "dns": {"servers": [{"tag": "google", "address": "tls://8.8.8.8"}]},
  "outbounds": [
    {"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 8388, "method": "aes-128-gcm", "password": "p"},
    {"type": "direct", "tag": "direct"}
  ]
}`
	servers, err := ParseBoxSubscription(include.Context(context.Background()), content)
	require.NoError(t, err)
	require.Len(t, servers, 1)
	require.Equal(t, "ss", servers[0].Tag)
}
