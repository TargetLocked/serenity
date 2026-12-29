package filter

import (
	"testing"

	"github.com/sagernet/serenity/common/metadata"
	"github.com/sagernet/serenity/common/semver"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func TestFilter1140(t *testing.T) {
	t.Parallel()
	subRules := []option.DNSRule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultDNSRule{
				RawDefaultDNSRule: option.RawDefaultDNSRule{
					RuleSet:       []string{"geoip-cn"},
					MatchResponse: &option.DNSRuleMatchResponse{Enabled: true},
				},
			},
		},
	}
	options := &option.Options{
		DNS: &option.DNSOptions{
			RawDNSOptions: option.RawDNSOptions{
				Servers: []option.DNSServerOptions{
					{Type: C.DNSTypeFakeIP, Tag: "remote", Options: &option.FakeIPDNSServerOptions{}},
				},
				Rules: []option.DNSRule{
					{
						Type: C.RuleTypeDefault,
						DefaultOptions: option.DefaultDNSRule{
							DNSRuleAction: option.DNSRuleAction{
								Action:          C.RuleActionTypeEvaluate,
								EvaluateOptions: option.DNSEvaluateActionOptions{Server: "local"},
							},
						},
					},
					{
						Type: C.RuleTypeLogical,
						LogicalOptions: option.LogicalDNSRule{
							RawLogicalDNSRule: option.RawLogicalDNSRule{
								Mode:  C.LogicalTypeAnd,
								Rules: subRules,
							},
							DNSRuleAction: option.DNSRuleAction{
								Action: C.RuleActionTypeRespond,
							},
						},
					},
				},
			},
		},
		Route: &option.RouteOptions{
			RuleSet: []option.RuleSet{
				{
					Type: C.RuleSetTypeRemote,
					Tag:  []string{"geoip-cn"},
					RemoteOptions: option.RemoteRuleSet{
						HTTPClient: &option.HTTPClientOptions{
							DialerOptions: option.DialerOptions{Detour: "direct"},
						},
					},
				},
			},
		},
		Experimental: &option.ExperimentalOptions{
			CacheFile: &option.CacheFileOptions{Enabled: true, StoreDNS: true},
		},
	}
	version := semver.ParseVersion("1.13.0")
	require.NoError(t, Filter(metadata.Metadata{Version: &version}, options))

	require.Len(t, options.DNS.Rules, 1)
	rule := options.DNS.Rules[0]
	require.Equal(t, C.RuleActionTypeRoute, rule.LogicalOptions.Action)
	require.Equal(t, "local", rule.LogicalOptions.RouteOptions.Server)
	require.Nil(t, rule.LogicalOptions.Rules[0].DefaultOptions.MatchResponse)
	require.True(t, subRules[0].DefaultOptions.MatchResponse.IsEnabled(), "template rules must not be modified")
	//nolint:staticcheck
	require.True(t, options.DNS.IndependentCache)
	//nolint:staticcheck
	require.Equal(t, "direct", options.Route.RuleSet[0].RemoteOptions.DownloadDetour)
	require.Nil(t, options.Route.RuleSet[0].RemoteOptions.HTTPClient)
	//nolint:staticcheck
	require.True(t, options.Experimental.CacheFile.StoreRDRC)
	require.False(t, options.Experimental.CacheFile.StoreDNS)
}

func TestFilter1130(t *testing.T) {
	t.Parallel()
	trojanOptions := &option.TrojanOutboundOptions{
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, CertificatePublicKeySHA256: [][]byte{{1}}},
		},
	}
	options := &option.Options{
		Outbounds: []option.Outbound{{Type: C.TypeTrojan, Options: trojanOptions}},
		Route:     &option.RouteOptions{},
	}
	version := semver.ParseVersion("1.12.0")
	require.NoError(t, Filter(metadata.Metadata{Version: &version}, options))

	require.Empty(t, options.Outbounds[0].Options.(*option.TrojanOutboundOptions).TLS.CertificatePublicKeySHA256)
	require.True(t, options.Outbounds[0].Options.(*option.TrojanOutboundOptions).TLS.Enabled)
	require.Len(t, trojanOptions.TLS.CertificatePublicKeySHA256, 1, "subscription outbounds must not be modified")
}

func TestFilterDc(t *testing.T) {
	t.Parallel()
	shared := &option.URLTestOutboundOptions{
		Outbounds:             []string{"a"},
		Tolerance:             50,
		MaxSuccessiveFailures: 3,
		JitterFactor:          1,
		Bandwidth:             &option.URLTestBandwidthOptions{PauseAfter: 3},
	}
	render := func(userAgent string) *option.URLTestOutboundOptions {
		options := &option.Options{
			Outbounds: []option.Outbound{{Type: C.TypeURLTest, Tag: "auto", Options: shared}},
		}
		require.NoError(t, filterDc(metadata.Metadata{UserAgent: userAgent}, options))
		return options.Outbounds[0].Options.(*option.URLTestOutboundOptions)
	}

	filtered := render("sing-box 1.14.0")
	require.Zero(t, filtered.MaxSuccessiveFailures)
	require.Zero(t, filtered.JitterFactor)
	require.Nil(t, filtered.Bandwidth)
	require.Equal(t, uint16(50), filtered.Tolerance)
	require.Equal(t, []string{"a"}, filtered.Outbounds)

	// filtering for one client must not affect the shared options
	kept := render("sing-box 1.14.0-abcdef+dance-crate")
	require.Equal(t, uint16(3), kept.MaxSuccessiveFailures)
	require.Equal(t, float64(1), kept.JitterFactor)
	require.Equal(t, &option.URLTestBandwidthOptions{PauseAfter: 3}, kept.Bandwidth)
}
