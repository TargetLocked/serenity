package template

import (
	M "github.com/sagernet/serenity/common/metadata"
	"github.com/sagernet/serenity/constant"
	"github.com/sagernet/serenity/option"
	C "github.com/sagernet/sing-box/constant"
	boxOption "github.com/sagernet/sing-box/option"
)

func (t *Template) renderGeoResources(metadata M.Metadata, options *boxOption.Options) {
	if len(t.CustomRuleSet) == 0 {
		options.Route.RuleSet = t.renderRuleSet([]option.RuleSet{
			{
				Type: constant.RuleSetTypeGitHub,
				GitHubOptions: option.GitHubRuleSetOptions{
					Repository: "SagerNet/sing-geoip",
					Path:       "rule-set/",
					RuleSet:    []string{"geoip-cn"},
				},
			},
			{
				Type: constant.RuleSetTypeGitHub,
				GitHubOptions: option.GitHubRuleSetOptions{
					Repository: "SagerNet/sing-geosite",
					Path:       "rule-set/",
					RuleSet:    []string{"geosite-geolocation-cn", "geosite-geolocation-!cn"},
				},
			},
		})
	} else {
		options.Route.RuleSet = t.renderRuleSet(t.CustomRuleSet)
	}
	options.Route.RuleSet = append(options.Route.RuleSet, t.renderRuleSet(t.PostRuleSet)...)

	directTag := t.DirectTag
	defaultTag := t.DefaultTag
	if directTag == "" {
		directTag = DefaultDirectTag
	}
	if defaultTag == "" {
		defaultTag = DefaultDefaultTag
	}
	options.HTTPClients = []boxOption.HTTPClient{
		{
			Tag:           defaultTag,
			DialerOptions: boxOption.DialerOptions{Detour: defaultTag},
		},
		{Tag: directTag},
	}
}

func (t *Template) renderRuleSet(ruleSets []option.RuleSet) []boxOption.RuleSet {
	var result []boxOption.RuleSet
	var (
		downloadURL    string
		downloadDetour string
		branchSplit    string
	)
	directTag := t.DirectTag
	defaultTag := t.DefaultTag
	if directTag == "" {
		directTag = DefaultDirectTag
	}
	if defaultTag == "" {
		defaultTag = DefaultDefaultTag
	}

	if t.EnableJSDelivr {
		downloadURL = "https://testingcf.jsdelivr.net/gh/"
		downloadDetour = directTag
		branchSplit = "@"
	} else {
		downloadURL = "https://raw.githubusercontent.com/"
		downloadDetour = defaultTag
		branchSplit = "/"
	}
	for _, ruleSet := range ruleSets {
		if ruleSet.Type == constant.RuleSetTypeGitHub {
			for _, code := range ruleSet.GitHubOptions.RuleSet {
				result = append(result, boxOption.RuleSet{
					Type:   C.RuleSetTypeRemote,
					Tag:    []string{ruleSet.GitHubOptions.Prefix + code},
					Format: C.RuleSetFormatBinary,
					RemoteOptions: boxOption.RemoteRuleSet{
						URL: downloadURL +
							ruleSet.GitHubOptions.Repository +
							branchSplit +
							ruleSet.GitHubOptions.Path +
							code + ".srs",
						HTTPClient: &boxOption.HTTPClientOptions{Tag: downloadDetour},
					},
				})
			}
		} else {
			result = append(result, ruleSet.DefaultOptions)
		}
	}
	return result
}
