package subscription

import (
	"testing"

	"github.com/sagernet/serenity/option"
	C "github.com/sagernet/sing-box/constant"
	boxOption "github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func TestProcessRewriteDomainResolver(t *testing.T) {
	resolver := &boxOption.DomainResolveOptions{Server: "local"}
	process, err := NewProcessOptions(option.OutboundProcessOptions{RewriteDomainResolver: resolver}, nil)
	require.NoError(t, err)

	trojan := newTestTrojan("example.com", 443)
	trojan.Options.(*boxOption.TrojanOutboundOptions).DomainResolver = &boxOption.DomainResolveOptions{
		Server:       "remote",
		DisableCache: true,
	}
	selector := boxOption.Outbound{Type: C.TypeSelector, Tag: "selector", Options: &boxOption.SelectorOutboundOptions{}}
	processed := process.Process([]boxOption.Outbound{trojan, selector})

	require.Equal(t, resolver, processed[0].Options.(*boxOption.TrojanOutboundOptions).DomainResolver, "replaced, not merged")
	require.Equal(t, selector, processed[1], "outbounds without dial fields are kept")
}
