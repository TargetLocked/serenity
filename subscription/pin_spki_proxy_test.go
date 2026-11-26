package subscription

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks/socks5"

	"github.com/metacubex/quic-go"
	mTLS "github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

// testSOCKS5 is a SOCKS5 proxy without auth that handles CONNECT and UDP ASSOCIATE.
type testSOCKS5 struct {
	address    string
	connects   atomic.Int32
	associates atomic.Int32
}

func newTestSOCKS5(t *testing.T) *testSOCKS5 {
	listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	proxy := &testSOCKS5{address: listener.Addr().String()}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go proxy.serve(conn)
		}
	}()
	return proxy
}

func (p *testSOCKS5) url() *url.URL {
	return &url.URL{Scheme: "socks5", Host: p.address}
}

func (p *testSOCKS5) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	_, err := socks5.ReadAuthRequest(reader)
	if err != nil {
		return
	}
	err = socks5.WriteAuthResponse(conn, socks5.AuthResponse{Method: socks5.AuthTypeNotRequired})
	if err != nil {
		return
	}
	request, err := socks5.ReadRequest(reader)
	if err != nil {
		return
	}
	switch request.Command {
	case socks5.CommandConnect:
		p.connects.Add(1)
		remote, err := net.Dial(N.NetworkTCP, request.Destination.String())
		if err != nil {
			_ = socks5.WriteResponse(conn, socks5.Response{ReplyCode: socks5.ReplyCodeFailure})
			return
		}
		defer remote.Close()
		err = socks5.WriteResponse(conn, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess})
		if err != nil {
			return
		}
		go io.Copy(remote, reader)
		_, _ = io.Copy(conn, remote)
	case socks5.CommandUDPAssociate:
		p.associates.Add(1)
		relay, err := net.ListenUDP(N.NetworkUDP, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			_ = socks5.WriteResponse(conn, socks5.Response{ReplyCode: socks5.ReplyCodeFailure})
			return
		}
		defer relay.Close()
		err = socks5.WriteResponse(conn, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess, Bind: M.SocksaddrFromNet(relay.LocalAddr())})
		if err != nil {
			return
		}
		go relayUDP(relay)
		// the association lasts as long as the control connection
		_, _ = io.Copy(io.Discard, reader)
	default:
		_ = socks5.WriteResponse(conn, socks5.Response{ReplyCode: socks5.ReplyCodeUnsupported})
	}
}

// relayUDP forwards the first sender's packets to the destinations in their headers and
// everything else back to that sender, with the source in the header.
func relayUDP(relay *net.UDPConn) {
	var (
		client *net.UDPAddr
		packet = make([]byte, 65535)
	)
	for {
		n, source, err := relay.ReadFromUDP(packet)
		if err != nil {
			return
		}
		if client == nil || source.String() == client.String() {
			client = source
			reader := bytes.NewReader(packet[3:n])
			destination, err := M.SocksaddrSerializer.ReadAddrPort(reader)
			if err != nil {
				continue
			}
			remote, err := net.ResolveUDPAddr(N.NetworkUDP, destination.String())
			if err != nil {
				continue
			}
			_, _ = relay.WriteToUDP(packet[n-reader.Len():n], remote)
			continue
		}
		var response bytes.Buffer
		response.Write([]byte{0, 0, 0})
		_ = M.SocksaddrSerializer.WriteAddrPort(&response, M.SocksaddrFromNet(source))
		response.Write(packet[:n])
		_, _ = relay.WriteToUDP(response.Bytes(), client)
	}
}

// newTestHTTPProxy returns an HTTP proxy that handles CONNECT and counts the tunnels it opens.
func newTestHTTPProxy(t *testing.T, connects *atomic.Int32) *httptest.Server {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		connects.Add(1)
		remote, err := net.Dial(N.NetworkTCP, r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer remote.Close()
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, err = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if err != nil {
			return
		}
		go io.Copy(remote, buffered)
		_, _ = io.Copy(conn, remote)
	}))
	t.Cleanup(proxy.Close)
	return proxy
}

// newTestQUICServer returns the address of a QUIC server speaking h3 and the SPKI hash of its certificate.
func newTestQUICServer(t *testing.T) (string, []byte) {
	privateKey, publicKey, err := tls.GenerateCertificate(nil, nil, time.Now, "example.com", time.Now().Add(time.Hour))
	require.NoError(t, err)
	certificate, err := mTLS.X509KeyPair(publicKey, privateKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	require.NoError(t, err)
	listener, err := quic.ListenAddr("127.0.0.1:0", &mTLS.Config{
		Certificates: []mTLS.Certificate{certificate},
		NextProtos:   []string{"h3"},
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				<-conn.Context().Done()
			}()
		}
	}()
	hash := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return listener.Addr().String(), hash[:]
}

func fixedProxy(proxyURL *url.URL) spkiProxyFunc {
	return func(*http.Request) (*url.URL, error) {
		return proxyURL, nil
	}
}

func newTestTLSTarget(t *testing.T) (spkiTarget, []byte) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	hash := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	// a domain, so the proxy resolves it
	return spkiTarget{network: N.NetworkTCP, address: net.JoinHostPort("localhost", port), serverName: "example.com"}, hash[:]
}

func TestProbeSPKIThroughSOCKS5(t *testing.T) {
	proxy := newTestSOCKS5(t)
	target, expected := newTestTLSTarget(t)
	hash, err := probeSPKI(context.Background(), fixedProxy(proxy.url()), target)
	require.NoError(t, err)
	require.Equal(t, expected, hash)
	require.EqualValues(t, 1, proxy.connects.Load())
}

func TestProbeSPKIThroughHTTPProxy(t *testing.T) {
	var connects atomic.Int32
	proxy := newTestHTTPProxy(t, &connects)
	proxyURL, err := url.Parse(proxy.URL)
	require.NoError(t, err)
	target, expected := newTestTLSTarget(t)
	hash, err := probeSPKI(context.Background(), fixedProxy(proxyURL), target)
	require.NoError(t, err)
	require.Equal(t, expected, hash)
	require.EqualValues(t, 1, connects.Load())
}

func TestProbeSPKIQUICThroughSOCKS5(t *testing.T) {
	proxy := newTestSOCKS5(t)
	address, expected := newTestQUICServer(t)
	target := spkiTarget{network: N.NetworkUDP, address: address, serverName: "example.com", alpn: []string{"h3"}}
	hash, err := probeSPKI(context.Background(), fixedProxy(proxy.url()), target)
	require.NoError(t, err)
	require.Equal(t, expected, hash)
	require.EqualValues(t, 1, proxy.associates.Load())
}

func TestProbeSPKIQUICSkipsHTTPProxy(t *testing.T) {
	var connects atomic.Int32
	proxy := newTestHTTPProxy(t, &connects)
	proxyURL, err := url.Parse(proxy.URL)
	require.NoError(t, err)
	address, expected := newTestQUICServer(t)
	target := spkiTarget{network: N.NetworkUDP, address: address, serverName: "example.com", alpn: []string{"h3"}}
	hash, err := probeSPKI(context.Background(), fixedProxy(proxyURL), target)
	require.NoError(t, err)
	require.Equal(t, expected, hash)
	require.Zero(t, connects.Load())
}

func TestSPKIDialer(t *testing.T) {
	tcpTarget := spkiTarget{network: N.NetworkTCP, address: "example.com:443"}
	udpTarget := spkiTarget{network: N.NetworkUDP, address: "example.com:443"}

	var requested *url.URL
	dialer, err := spkiDialer(func(request *http.Request) (*url.URL, error) {
		requested = request.URL
		return nil, nil
	}, tcpTarget)
	require.NoError(t, err)
	require.Nil(t, dialer, "no proxy means a direct probe")
	require.Equal(t, "https://example.com:443", requested.String(), "the lookup sees an https URL, so HTTPS_PROXY applies")

	for _, scheme := range []string{"socks5", "socks5h"} {
		for _, target := range []spkiTarget{tcpTarget, udpTarget} {
			dialer, err = spkiDialer(fixedProxy(&url.URL{Scheme: scheme, Host: "127.0.0.1:1080"}), target)
			require.NoError(t, err)
			require.NotNil(t, dialer, scheme, " proxies ", target.network)
		}
	}
	for _, scheme := range []string{"http", "https"} {
		dialer, err = spkiDialer(fixedProxy(&url.URL{Scheme: scheme, Host: "127.0.0.1:8080"}), tcpTarget)
		require.NoError(t, err)
		require.NotNil(t, dialer, scheme, " proxies tcp")
		dialer, err = spkiDialer(fixedProxy(&url.URL{Scheme: scheme, Host: "127.0.0.1:8080"}), udpTarget)
		require.NoError(t, err)
		require.Nil(t, dialer, scheme, " leaves udp direct")
	}

	_, err = spkiDialer(fixedProxy(&url.URL{Scheme: "socks4", Host: "127.0.0.1:1080"}), tcpTarget)
	require.Error(t, err)
}

func TestProxyAddress(t *testing.T) {
	require.Equal(t, "127.0.0.1:1080", proxyAddress(&url.URL{Host: "127.0.0.1"}, 1080).String())
	require.Equal(t, "proxy.example:3128", proxyAddress(&url.URL{Host: "proxy.example:3128"}, 80).String())
	require.Equal(t, "[::1]:443", proxyAddress(&url.URL{Host: "[::1]"}, 443).String())
}
