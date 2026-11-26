package subscription

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	sHTTP "github.com/sagernet/sing/protocol/http"
	"github.com/sagernet/sing/protocol/socks"
)

// spkiProxyFunc picks the proxy for a request, or nil to connect directly, like http.ProxyFromEnvironment.
type spkiProxyFunc func(*http.Request) (*url.URL, error)

// spkiDialer returns the dialer that probes the target, or nil to probe it directly. It picks the
// proxy the subscription fetch would use for an https URL at the target, so HTTPS_PROXY and NO_PROXY
// apply. TCP probes go through any HTTP or SOCKS5 proxy, QUIC probes only through a SOCKS5 one.
func spkiDialer(proxy spkiProxyFunc, target spkiTarget) (N.Dialer, error) {
	proxyURL, err := proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: target.address}})
	if err != nil {
		return nil, E.Cause(err, "find proxy")
	}
	if proxyURL == nil {
		return nil, nil
	}
	username := proxyURL.User.Username()
	password, _ := proxyURL.User.Password()
	switch proxyURL.Scheme {
	case "socks5", "socks5h":
		// sing's client lets the proxy resolve domains, which covers socks5h
		return socks.NewClient(N.SystemDialer, proxyAddress(proxyURL, 1080), socks.Version5, username, password), nil
	case "http", "https":
		if target.network == N.NetworkUDP {
			return nil, nil
		}
		var dialer N.Dialer = N.SystemDialer
		server := proxyAddress(proxyURL, 80)
		if proxyURL.Scheme == "https" {
			server = proxyAddress(proxyURL, 443)
			dialer = &tlsDialer{N.SystemDialer, proxyURL.Hostname()}
		}
		return sHTTP.NewClient(sHTTP.Options{
			Dialer:   dialer,
			Server:   server,
			Username: username,
			Password: password,
		}), nil
	default:
		return nil, E.New("unsupported proxy scheme: ", proxyURL.Scheme)
	}
}

// proxyAddress returns the proxy's host and port, with the scheme's default port when the URL has none.
func proxyAddress(proxyURL *url.URL, defaultPort uint16) M.Socksaddr {
	address := M.ParseSocksaddrHostPort(proxyURL.Hostname(), defaultPort)
	if proxyURL.Port() != "" {
		address = M.ParseSocksaddr(proxyURL.Host)
	}
	return address
}

// tlsDialer connects to an https proxy over TLS.
type tlsDialer struct {
	N.Dialer
	serverName string
}

func (d *tlsDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: d.serverName})
	err = tlsConn.HandshakeContext(ctx)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

// boundPacketConn exchanges packets with one destination over a proxied packet conn. Replies report
// the destination as their source, so QUIC sees them come from the address it dialed even when the
// proxy reports the resolved one.
type boundPacketConn struct {
	net.PacketConn
	destination M.Socksaddr
}

func (c *boundPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, _, err := c.PacketConn.ReadFrom(p)
	return n, c.destination, err
}

func (c *boundPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.PacketConn.WriteTo(p, c.destination)
}
