package filter

import (
	"slices"

	"github.com/sagernet/serenity/common/metadata"
	"github.com/sagernet/serenity/common/semver"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

func init() {
	filters = append(filters, filter1140)
}

func filter1140(metadata metadata.Metadata, options *option.Options) error {
	if metadata.Version == nil || metadata.Version.GreaterThanOrEqual(semver.ParseVersion("1.14.0-alpha.13")) {
		return nil
	}
	if options.DNS != nil {
		options.DNS.Rules = filter1140DNSRules(options.DNS.Rules)
		if common.Any(options.DNS.Servers, func(it option.DNSServerOptions) bool {
			return it.Type == C.DNSTypeFakeIP
		}) {
			//nolint:staticcheck
			options.DNS.IndependentCache = true
		}
	}
	if options.Experimental != nil && options.Experimental.CacheFile != nil && options.Experimental.CacheFile.StoreDNS {
		options.Experimental.CacheFile.StoreDNS = false
		//nolint:staticcheck
		options.Experimental.CacheFile.StoreRDRC = true
	}
	if options.Route != nil {
		for i := range options.Route.RuleSet {
			remoteOptions := &options.Route.RuleSet[i].RemoteOptions
			if remoteOptions.HTTPClient != nil {
				// string: use client name
				detour := remoteOptions.HTTPClient.Tag
				if detour == "" {
					// object: use embedded detour
					detour = remoteOptions.HTTPClient.Detour
				}
				//nolint:staticcheck
				remoteOptions.DownloadDetour = detour
				remoteOptions.HTTPClient = nil
			}
		}
	}
	return nil
}

// filter1140DNSRules turns evaluate + match_response rules back into legacy address filter rules:
// the evaluate rule is dropped, and a following respond rule routes to the evaluated server instead.
func filter1140DNSRules(rules []option.DNSRule) []option.DNSRule {
	var (
		newRules       []option.DNSRule
		evaluateServer string
	)
	for _, rule := range rules {
		var ruleAction *option.DNSRuleAction
		switch rule.Type {
		case C.RuleTypeDefault:
			ruleAction = &rule.DefaultOptions.DNSRuleAction
		case C.RuleTypeLogical:
			ruleAction = &rule.LogicalOptions.DNSRuleAction
		}
		if ruleAction != nil {
			switch ruleAction.Action {
			case C.RuleActionTypeEvaluate:
				evaluateServer = ruleAction.EvaluateOptions.Server
				continue
			case C.RuleActionTypeRespond:
				*ruleAction = option.DNSRuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.DNSRouteActionOptions{
						Server: evaluateServer,
					},
				}
			}
		}
		filter1140MatchResponse(&rule)
		newRules = append(newRules, rule)
	}
	return newRules
}

func filter1140MatchResponse(rule *option.DNSRule) {
	switch rule.Type {
	case C.RuleTypeDefault:
		rule.DefaultOptions.MatchResponse = nil
	case C.RuleTypeLogical:
		// sub rules may be shared with the template
		rule.LogicalOptions.Rules = slices.Clone(rule.LogicalOptions.Rules)
		for i := range rule.LogicalOptions.Rules {
			filter1140MatchResponse(&rule.LogicalOptions.Rules[i])
		}
	}
}
