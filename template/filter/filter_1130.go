package filter

import (
	"github.com/sagernet/serenity/common/clone"
	"github.com/sagernet/serenity/common/metadata"
	"github.com/sagernet/serenity/common/semver"
	"github.com/sagernet/sing-box/option"
)

func init() {
	filters = append(filters, filter1130)
}

func filter1130(metadata metadata.Metadata, options *option.Options) error {
	if metadata.Version == nil || metadata.Version.GreaterThanOrEqual(semver.ParseVersion("1.13.0-beta.1")) {
		return nil
	}
	for i, outbound := range options.Outbounds {
		tlsWrapper, isTLS := outbound.Options.(option.OutboundTLSOptionsWrapper)
		if !isTLS {
			continue
		}
		tlsOptions := tlsWrapper.TakeOutboundTLSOptions()
		if tlsOptions == nil || len(tlsOptions.CertificatePublicKeySHA256) == 0 {
			continue
		}
		// outbound options may be shared with subscriptions
		newOptions := clone.Pointer(outbound.Options)
		newTLSOptions := *tlsOptions
		newTLSOptions.CertificatePublicKeySHA256 = nil
		newOptions.(option.OutboundTLSOptionsWrapper).ReplaceOutboundTLSOptions(&newTLSOptions)
		options.Outbounds[i].Options = newOptions
	}
	return nil
}
