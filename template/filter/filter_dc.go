package filter

import (
	"github.com/sagernet/serenity/common/metadata"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func init() {
	filters = append(filters, filterDc)
}

func filterDc(metadata metadata.Metadata, options *option.Options) error {
	if metadata.IsDanceCrate() {
		return nil
	}
	for idx, outbound := range options.Outbounds {
		if outbound.Type == C.TypeURLTest {
			options.Outbounds[idx].Options = filterDcURLTest(outbound.Options.(*option.URLTestOutboundOptions))
		}
	}
	return nil
}

// filterDcURLTest returns a copy, because the options may be shared with the server configuration.
func filterDcURLTest(o *option.URLTestOutboundOptions) *option.URLTestOutboundOptions {
	filtered := *o
	filtered.MaxSuccessiveFailures = 0
	filtered.JitterFactor = 0
	filtered.Bandwidth = nil
	return &filtered
}
