package subscription

import (
	"context"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/task"

	mDNS "github.com/miekg/dns"
)

const dnsServer = "1.1.1.1:853"

var dnsClientSubnet = netip.MustParsePrefix("114.114.114.114/24")

func Deduplication(ctx context.Context, servers []option.Outbound) []option.Outbound {
	resolveCtx := &resolveContext{
		ctx:       ctx,
		dnsClient: &mDNS.Client{Net: "tcp-tls"},
	}

	uniqueServers := make([]netip.AddrPort, len(servers))
	var (
		resolveGroup task.Group
		resultAccess sync.Mutex
	)
	for index, server := range servers {
		currentIndex := index
		currentServer := server
		resolveGroup.Append0(func(ctx context.Context) error {
			destination := resolveDestination(resolveCtx, currentServer)
			if destination.IsValid() {
				resultAccess.Lock()
				uniqueServers[currentIndex] = destination
				resultAccess.Unlock()
			}
			return nil
		})
	}
	resolveGroup.Concurrency(5)
	_ = resolveGroup.Run(ctx)
	uniqueServerMap := make(map[netip.AddrPort]bool)
	var newServers []option.Outbound
	for index, server := range servers {
		destination := uniqueServers[index]
		if destination.IsValid() {
			if uniqueServerMap[destination] {
				continue
			}
			uniqueServerMap[destination] = true
		}
		newServers = append(newServers, server)
	}
	return newServers
}

type resolveContext struct {
	ctx       context.Context
	dnsClient *mDNS.Client
}

func resolveDestination(ctx *resolveContext, server option.Outbound) netip.AddrPort {
	serverOptionsWrapper, loaded := server.Options.(option.ServerOptionsWrapper)
	if !loaded {
		return netip.AddrPort{}
	}
	serverOptions := serverOptionsWrapper.TakeServerOptions().Build()
	if serverOptions.IsIP() {
		return serverOptions.AddrPort()
	}
	if serverOptions.IsDomain() {
		address := lookup(ctx, serverOptions.Fqdn)
		if address.IsValid() {
			return netip.AddrPortFrom(address, serverOptions.Port)
		}
	}
	return netip.AddrPort{}
}

func lookup(ctx *resolveContext, domain string) netip.Addr {
	for _, queryType := range []uint16{mDNS.TypeA, mDNS.TypeAAAA} {
		message := new(mDNS.Msg)
		message.SetQuestion(mDNS.Fqdn(domain), queryType)
		message.SetEdns0(mDNS.DefaultMsgSize, false)
		edns0 := message.IsEdns0()
		edns0.Option = append(edns0.Option, &mDNS.EDNS0_SUBNET{
			Code:          mDNS.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: uint8(dnsClientSubnet.Bits()),
			Address:       dnsClientSubnet.Addr().AsSlice(),
		})
		response, _, err := ctx.dnsClient.ExchangeContext(ctx.ctx, message, dnsServer)
		if err != nil || response.Rcode != mDNS.RcodeSuccess {
			continue
		}
		for _, answer := range response.Answer {
			var ip []byte
			switch record := answer.(type) {
			case *mDNS.A:
				ip = record.A
			case *mDNS.AAAA:
				ip = record.AAAA
			}
			if address, loaded := netip.AddrFromSlice(ip); loaded {
				return address.Unmap()
			}
		}
	}
	return netip.Addr{}
}
