package template

import (
	"context"
	"net/netip"
	"reflect"

	M "github.com/sagernet/serenity/common/metadata"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"

	mDNS "github.com/miekg/dns"
)

func (t *Template) renderDNS(ctx context.Context, metadata M.Metadata, options *option.Options) error {
	var domainStrategy option.DomainStrategy
	if t.DomainStrategy != option.DomainStrategy(C.DomainStrategyAsIS) {
		domainStrategy = t.DomainStrategy
	} else if t.EnableFakeIP {
		domainStrategy = option.DomainStrategy(C.DomainStrategyPreferIPv4)
	} else {
		domainStrategy = option.DomainStrategy(C.DomainStrategyIPv4Only)
	}
	options.DNS = &option.DNSOptions{
		RawDNSOptions: option.RawDNSOptions{
			ReverseMapping: !t.DisableTrafficBypass && metadata.Platform != M.PlatformUnknown && !metadata.Platform.IsApple(),
			DNSClientOptions: option.DNSClientOptions{
				Strategy: domainStrategy,
				Optimistic: &option.OptimisticDNSOptions{
					Enabled: true,
				},
			},
			Final: DNSDefaultTag,
		},
	}
	directTag := t.DirectTag
	if directTag == "" {
		directTag = DefaultDirectTag
	}
	defaultTag := t.DefaultTag
	if defaultTag == "" {
		defaultTag = DefaultDefaultTag
	}
	var defaultDNSOptions option.DNSServerOptions
	if t.DNS != nil {
		defaultDNSOptions = cloneDNSServer(*t.DNS)
	} else {
		defaultDNSOptions = option.DNSServerOptions{
			Type: C.DNSTypeTLS,
			Options: &option.RemoteTLSDNSServerOptions{
				RemoteDNSServerOptions: option.RemoteDNSServerOptions{
					DNSServerAddressOptions: option.DNSServerAddressOptions{
						Server: "8.8.8.8",
					},
				},
			},
		}
	}
	defaultDNSOptions.Tag = DNSDefaultTag
	fillDNSDialer(&defaultDNSOptions, defaultTag, DNSLocalTag)
	var localDNSOptions option.DNSServerOptions
	if t.DisableTrafficBypass {
		localDNSOptions = option.DNSServerOptions{
			Type:    C.DNSTypeLocal,
			Options: &option.LocalDNSServerOptions{},
		}
	} else if t.DNSLocal != nil {
		localDNSOptions = cloneDNSServer(*t.DNSLocal)
	} else {
		localDNSOptions = option.DNSServerOptions{
			Type: C.DNSTypeHTTPS,
			Options: &option.RemoteHTTPSDNSServerOptions{
				RemoteTLSDNSServerOptions: option.RemoteTLSDNSServerOptions{
					RemoteDNSServerOptions: option.RemoteDNSServerOptions{
						DNSServerAddressOptions: option.DNSServerAddressOptions{
							Server: "223.5.5.5",
						},
					},
				},
			},
		}
	}
	localDNSOptions.Tag = DNSLocalTag
	localDNSIsDomain := fillDNSDialer(&localDNSOptions, "", DNSLocalSetupTag)
	if !t.DisableDNS && localDNSIsDomain {
		options.DNS.Servers = append(options.DNS.Servers, option.DNSServerOptions{
			Type:    C.DNSTypeLocal,
			Tag:     DNSLocalSetupTag,
			Options: &option.LocalDNSServerOptions{},
		})
	}
	if !t.DisableDNS {
		options.DNS.Servers = append(options.DNS.Servers, localDNSOptions)
		options.DNS.Servers = append(options.DNS.Servers, defaultDNSOptions)
	}
	if t.EnableFakeIP {
		var inet4Range, inet6Range *badoption.Prefix
		if t.CustomFakeIP != nil {
			inet4Range = t.CustomFakeIP.Inet4Range
			inet6Range = t.CustomFakeIP.Inet6Range
		} else {
			inet4Range = (*badoption.Prefix)(common.Ptr(netip.MustParsePrefix("198.18.0.0/15")))
			inet6Range = (*badoption.Prefix)(common.Ptr(netip.MustParsePrefix("fc00::/18")))
		}
		options.DNS.Servers = append(options.DNS.Servers, option.DNSServerOptions{
			Tag:  DNSFakeIPTag,
			Type: C.DNSTypeFakeIP,
			Options: &option.FakeIPDNSServerOptions{
				Inet4Range: inet4Range,
				Inet6Range: inet6Range,
			},
		})
	}
	options.DNS.Servers = append(options.DNS.Servers, t.DNSServers...)
	clashModeRule := t.ClashModeRule
	if clashModeRule == "" {
		clashModeRule = "Rule"
	}
	clashModeGlobal := t.ClashModeGlobal
	if clashModeGlobal == "" {
		clashModeGlobal = "Global"
	}
	clashModeDirect := t.ClashModeDirect
	if clashModeDirect == "" {
		clashModeDirect = "Direct"
	}

	if !t.DisableClashMode {
		options.DNS.Rules = append(options.DNS.Rules, option.DNSRule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultDNSRule{
				RawDefaultDNSRule: option.RawDefaultDNSRule{
					ClashMode: clashModeGlobal,
				},
				DNSRuleAction: option.DNSRuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.DNSRouteActionOptions{
						Server: DNSDefaultTag,
					},
				},
			},
		}, option.DNSRule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultDNSRule{
				RawDefaultDNSRule: option.RawDefaultDNSRule{
					ClashMode: clashModeDirect,
				},
				DNSRuleAction: option.DNSRuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.DNSRouteActionOptions{
						Server: DNSLocalTag,
					},
				},
			},
		})
	}
	options.DNS.Rules = append(options.DNS.Rules, t.PreDNSRules...)
	if len(t.CustomDNSRules) == 0 {
		if !t.DisableTrafficBypass {
			options.DNS.Rules = append(options.DNS.Rules, option.DNSRule{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultDNSRule{
					RawDefaultDNSRule: option.RawDefaultDNSRule{
						RuleSet: []string{"geosite-geolocation-cn"},
					},
					DNSRuleAction: option.DNSRuleAction{
						Action: C.RuleActionTypeRoute,
						RouteOptions: option.DNSRouteActionOptions{
							Server: DNSLocalTag,
						},
					},
				},
			})
			if !t.DisableDNSLeak {
				options.DNS.Rules = append(options.DNS.Rules, option.DNSRule{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultDNSRule{
						RawDefaultDNSRule: option.RawDefaultDNSRule{
							ClashMode: clashModeRule,
						},
						DNSRuleAction: option.DNSRuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.DNSRouteActionOptions{
								Server: DNSDefaultTag,
							},
						},
					},
				}, option.DNSRule{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultDNSRule{
						DNSRuleAction: option.DNSRuleAction{
							Action: C.RuleActionTypeEvaluate,
							EvaluateOptions: option.DNSEvaluateActionOptions{
								Server: DNSLocalTag,
							},
						},
					},
				}, option.DNSRule{
					Type: C.RuleTypeLogical,
					LogicalOptions: option.LogicalDNSRule{
						RawLogicalDNSRule: option.RawLogicalDNSRule{
							Mode: C.LogicalTypeAnd,
							Rules: []option.DNSRule{
								{
									Type: C.RuleTypeDefault,
									DefaultOptions: option.DefaultDNSRule{
										RawDefaultDNSRule: option.RawDefaultDNSRule{
											RuleSet: []string{"geoip-cn"},
											MatchResponse: &option.DNSRuleMatchResponse{
												Enabled: true,
											},
										},
									},
								},
								{
									Type: C.RuleTypeDefault,
									DefaultOptions: option.DefaultDNSRule{
										RawDefaultDNSRule: option.RawDefaultDNSRule{
											RuleSet: []string{"geosite-geolocation-!cn"},
											Invert:  true,
										},
									},
								},
							},
						},
						DNSRuleAction: option.DNSRuleAction{
							Action: C.RuleActionTypeRespond,
						},
					},
				})
			}
		}
	} else {
		options.DNS.Rules = append(options.DNS.Rules, t.CustomDNSRules...)
	}
	if t.EnableFakeIP {
		options.DNS.Rules = append(options.DNS.Rules, option.DNSRule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultDNSRule{
				RawDefaultDNSRule: option.RawDefaultDNSRule{
					QueryType: []option.DNSQueryType{
						option.DNSQueryType(mDNS.TypeA),
						option.DNSQueryType(mDNS.TypeAAAA),
					},
				},
				DNSRuleAction: option.DNSRuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.DNSRouteActionOptions{
						Server: DNSFakeIPTag,
					},
				},
			},
		})
	}
	return nil
}

// cloneDNSServer copies the typed options so that filling defaults does not modify the shared template.
func cloneDNSServer(server option.DNSServerOptions) option.DNSServerOptions {
	serverOptions := reflect.ValueOf(server.Options)
	if serverOptions.Kind() == reflect.Pointer && !serverOptions.IsNil() {
		newOptions := reflect.New(serverOptions.Elem().Type())
		newOptions.Elem().Set(serverOptions.Elem())
		server.Options = newOptions.Interface()
	}
	return server
}

// fillDNSDialer sets detour and domain_resolver when they are unset,
// and reports whether domain_resolver was set to domainResolver.
func fillDNSDialer(server *option.DNSServerOptions, detour string, domainResolver string) bool {
	wrapper, loaded := server.Options.(option.DialerOptionsWrapper)
	if !loaded {
		return false
	}
	dialerOptions := wrapper.TakeDialerOptions()
	if dialerOptions.Detour == "" {
		dialerOptions.Detour = detour
	}
	var resolverSet bool
	if addressOptions, isRemote := server.Options.(interface{ ServerIsDomain() bool }); isRemote && addressOptions.ServerIsDomain() &&
		(dialerOptions.DomainResolver == nil || dialerOptions.DomainResolver.Server == "") {
		dialerOptions.DomainResolver = &option.DomainResolveOptions{
			Server: domainResolver,
		}
		resolverSet = true
	}
	wrapper.ReplaceDialerOptions(dialerOptions)
	return resolverSet
}
