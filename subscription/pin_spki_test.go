package subscription

import (
	"context"
	"crypto/sha256"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/serenity/common/cachefile"
	"github.com/sagernet/serenity/option"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	boxOption "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func newTestPinner(t *testing.T) *spkiPinner {
	cacheFile := cachefile.New(filepath.Join(t.TempDir(), "cache.db"))
	require.NoError(t, cacheFile.Start())
	t.Cleanup(func() { cacheFile.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	pinner := newSPKIPinner(ctx, logger.NOP(), cacheFile, time.Hour)
	pinner.Start()
	return pinner
}

func newTestTrojan(server string, port int) boxOption.Outbound {
	return boxOption.Outbound{
		Type: C.TypeTrojan,
		Tag:  "trojan",
		Options: &boxOption.TrojanOutboundOptions{
			ServerOptions: boxOption.ServerOptions{Server: server, ServerPort: uint16(port)},
			OutboundTLSOptionsContainer: boxOption.OutboundTLSOptionsContainer{
				TLS: &boxOption.OutboundTLSOptions{Enabled: true, ServerName: "example.com"},
			},
		},
	}
}

func TestProcessPinSPKI(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	portNumber, err := strconv.Atoi(port)
	require.NoError(t, err)

	pinner := newTestPinner(t)
	process, err := NewProcessOptions(option.OutboundProcessOptions{PinSPKI: true}, pinner)
	require.NoError(t, err)
	raw := []boxOption.Outbound{newTestTrojan(host, portNumber)}
	processed := process.Process(raw)

	expected := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	pinned := processed[0].Options.(*boxOption.TrojanOutboundOptions).TLS.CertificatePublicKeySHA256
	require.Equal(t, [][]byte{expected[:]}, []([]byte)(pinned))
	require.NoError(t, tls.VerifyPublicKeySHA256(pinned, [][]byte{server.Certificate().Raw}))
	require.Empty(t, raw[0].Options.(*boxOption.TrojanOutboundOptions).TLS.CertificatePublicKeySHA256, "raw servers must not be modified")

	// probes store the hash after Pin returns
	target, _ := spkiTargetOf(raw[0])
	require.Eventually(t, func() bool {
		cached, loaded := pinner.cacheFile.LoadSPKIs()[target.key()]
		return loaded && string(cached.Hash) == string(expected[:])
	}, time.Second, 10*time.Millisecond)
	reloaded := newSPKIPinner(pinner.ctx, logger.NOP(), pinner.cacheFile, time.Hour)
	reloaded.Start()
	require.Equal(t, expected[:], reloaded.entries[target.key()].hash)
}

func TestPinSPKIPendingProbe(t *testing.T) {
	// accepts connections but never completes a handshake
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()
	address := listener.Addr().(*net.TCPAddr)
	outbound := newTestTrojan(address.IP.String(), address.Port)
	target, loaded := spkiTargetOf(outbound)
	require.True(t, loaded)

	pinner := newTestPinner(t)
	pinner.waitTimeout = 100 * time.Millisecond
	require.Empty(t, pinner.Pin([]spkiTarget{target}), "no hash before the first probe finishes")

	stale := []byte("stale")
	pinner.access.Lock()
	pinner.entries[target.key()].hash = stale
	pinner.entries[target.key()].expires = time.Now().Add(-time.Minute)
	pinner.access.Unlock()
	start := time.Now()
	require.Equal(t, stale, pinner.Pin([]spkiTarget{target})[target.key()], "expired hash is reused while the probe runs")
	require.Less(t, time.Since(start), spkiProbeTimeout)
}

func TestPinSPKISingleProbe(t *testing.T) {
	// counts connections and never completes a handshake
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			defer conn.Close()
		}
	}()
	address := listener.Addr().(*net.TCPAddr)
	target, _ := spkiTargetOf(newTestTrojan(address.IP.String(), address.Port))

	pinner := newTestPinner(t)
	pinner.waitTimeout = 100 * time.Millisecond
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			pinner.Pin([]spkiTarget{target, target})
		})
	}
	group.Wait()
	// the probe is still running, so a later update must not start another one
	pinner.Pin([]spkiTarget{target})
	time.Sleep(100 * time.Millisecond)
	require.EqualValues(t, 1, accepted.Load())
}

func TestSPKIRetryUpdates(t *testing.T) {
	for failures, bounds := range [][2]int{{1, 1}, {1, 1}, {1, 2}, {2, 4}, {4, 8}, {4, 8}, {4, 8}} {
		if failures == 0 {
			continue
		}
		for range 100 {
			updates := spkiRetryUpdates(failures)
			require.GreaterOrEqual(t, updates, bounds[0], "failures ", failures)
			require.LessOrEqual(t, updates, bounds[1], "failures ", failures)
		}
	}
}

func TestSPKITargetOf(t *testing.T) {
	_, loaded := spkiTargetOf(boxOption.Outbound{Type: C.TypeShadowsocks, Options: &boxOption.ShadowsocksOutboundOptions{}})
	require.False(t, loaded)

	reality := newTestTrojan("example.org", 443)
	reality.Options.(*boxOption.TrojanOutboundOptions).TLS.Reality = &boxOption.OutboundRealityOptions{Enabled: true}
	_, loaded = spkiTargetOf(reality)
	require.False(t, loaded)

	target, loaded := spkiTargetOf(boxOption.Outbound{
		Type: C.TypeHysteria2,
		Options: &boxOption.Hysteria2OutboundOptions{
			ServerOptions: boxOption.ServerOptions{Server: "example.org", ServerPort: 443},
			OutboundTLSOptionsContainer: boxOption.OutboundTLSOptionsContainer{
				TLS: &boxOption.OutboundTLSOptions{Enabled: true},
			},
		},
	})
	require.True(t, loaded)
	require.Equal(t, spkiTarget{network: "udp", address: "example.org:443", serverName: "example.org", alpn: []string{"h3"}}, target)
}
