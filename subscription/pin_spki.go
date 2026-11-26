package subscription

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/serenity/common/cachefile"
	"github.com/sagernet/serenity/common/clone"
	C "github.com/sagernet/sing-box/constant"
	boxOption "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/metacubex/quic-go"
	mTLS "github.com/metacubex/tls"
	"golang.org/x/time/rate"
)

// probes only start on updates, so these count update intervals
const (
	spkiTTLMin     = 1
	spkiTTLMax     = 3
	spkiStaleLimit = 8
	spkiRetryMin   = 1
	spkiRetryMax   = 8
)

const (
	spkiWaitTimeout      = 10 * time.Second
	spkiProbeTimeout     = 5 * time.Second
	spkiProbeRate        = 10
	spkiProbeConcurrency = 8
)

// SPKISHA256 returns the SHA-256 hash of the certificate's DER-encoded SubjectPublicKeyInfo,
// the value sing-box checks certificate_public_key_sha256 against. It equals
// `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary`.
func SPKISHA256(certificate *x509.Certificate) ([]byte, error) {
	publicKey, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(publicKey)
	return hash[:], nil
}

type spkiTarget struct {
	network    string
	address    string
	serverName string
	alpn       []string
}

func (t spkiTarget) key() string {
	return t.network + "/" + t.address + "/" + t.serverName
}

// spkiTargetOf returns where to probe the outbound's certificate, or false
// if the outbound has no TLS certificate to pin.
func spkiTargetOf(outbound boxOption.Outbound) (spkiTarget, bool) {
	tlsWrapper, isTLS := outbound.Options.(boxOption.OutboundTLSOptionsWrapper)
	serverWrapper, hasServer := outbound.Options.(boxOption.ServerOptionsWrapper)
	if !isTLS || !hasServer {
		return spkiTarget{}, false
	}
	tlsOptions := tlsWrapper.TakeOutboundTLSOptions()
	if tlsOptions == nil || !tlsOptions.Enabled ||
		tlsOptions.Reality != nil && tlsOptions.Reality.Enabled ||
		tlsOptions.ECH != nil && tlsOptions.ECH.Enabled ||
		len(tlsOptions.Certificate) > 0 || tlsOptions.CertificatePath != "" ||
		len(tlsOptions.CertificatePublicKeySHA256) > 0 {
		return spkiTarget{}, false
	}
	server := serverWrapper.TakeServerOptions()
	if server.Server == "" || server.ServerPort == 0 {
		return spkiTarget{}, false
	}
	target := spkiTarget{
		network:    N.NetworkTCP,
		address:    net.JoinHostPort(server.Server, strconv.Itoa(int(server.ServerPort))),
		serverName: tlsOptions.ServerName,
		alpn:       tlsOptions.ALPN,
	}
	if target.serverName == "" {
		target.serverName = server.Server
	}
	if tlsOptions.DisableSNI {
		target.serverName = ""
	}
	var defaultALPN string
	switch options := outbound.Options.(type) {
	case *boxOption.HysteriaOutboundOptions:
		if options.Obfs != "" {
			return spkiTarget{}, false
		}
		target.network = N.NetworkUDP
		defaultALPN = "hysteria"
	case *boxOption.Hysteria2OutboundOptions:
		if options.Obfs != nil && options.Obfs.Type != "" {
			return spkiTarget{}, false
		}
		target.network = N.NetworkUDP
		defaultALPN = "h3"
	case *boxOption.TUICOutboundOptions:
		target.network = N.NetworkUDP
	case *boxOption.NaiveOutboundOptions:
		if options.QUIC {
			target.network = N.NetworkUDP
			defaultALPN = "h3"
		}
	case *boxOption.VMessOutboundOptions:
		if isQUICTransport(options.Transport) {
			return spkiTarget{}, false
		}
	case *boxOption.VLESSOutboundOptions:
		if isQUICTransport(options.Transport) {
			return spkiTarget{}, false
		}
	case *boxOption.TrojanOutboundOptions:
		if isQUICTransport(options.Transport) {
			return spkiTarget{}, false
		}
	}
	if len(target.alpn) == 0 && defaultALPN != "" {
		target.alpn = []string{defaultALPN}
	}
	return target, true
}

func isQUICTransport(transport *boxOption.V2RayTransportOptions) bool {
	return transport != nil && transport.Type == C.V2RayTransportTypeQUIC
}

// pinSPKI returns the outbound with the hash pinned, leaving the options it shares with raw servers untouched.
func pinSPKI(outbound boxOption.Outbound, hash []byte) boxOption.Outbound {
	options := clone.Pointer(outbound.Options)
	tlsWrapper := options.(boxOption.OutboundTLSOptionsWrapper)
	tlsOptions := *tlsWrapper.TakeOutboundTLSOptions()
	tlsOptions.CertificatePublicKeySHA256 = [][]byte{hash}
	tlsWrapper.ReplaceOutboundTLSOptions(&tlsOptions)
	outbound.Options = options
	return outbound
}

func probeSPKI(ctx context.Context, proxy spkiProxyFunc, target spkiTarget) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, spkiProbeTimeout)
	defer cancel()
	dialer, err := spkiDialer(proxy, target)
	if err != nil {
		return nil, err
	}
	var certificates []*x509.Certificate
	if target.network == N.NetworkUDP {
		certificates, err = probeQUICCertificates(ctx, dialer, target)
	} else {
		certificates, err = probeTLSCertificates(ctx, dialer, target)
	}
	if err != nil {
		return nil, err
	}
	if len(certificates) == 0 {
		return nil, E.New("missing peer certificate")
	}
	return SPKISHA256(certificates[0])
}

// probeTLSCertificates reads the target's certificates through the dialer, or directly if it is nil.
func probeTLSCertificates(ctx context.Context, dialer N.Dialer, target spkiTarget) ([]*x509.Certificate, error) {
	if dialer == nil {
		dialer = N.SystemDialer
	}
	conn, err := dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(target.address))
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: target.serverName,
		NextProtos: target.alpn,
		// the probe reads the certificate to pin, it does not trust it
		InsecureSkipVerify: true, //nolint:gosec
	})
	defer tlsConn.Close()
	err = tlsConn.HandshakeContext(ctx)
	if err != nil {
		return nil, err
	}
	return tlsConn.ConnectionState().PeerCertificates, nil
}

// probeQUICCertificates reads the target's certificates through the dialer, or directly if it is nil.
func probeQUICCertificates(ctx context.Context, dialer N.Dialer, target spkiTarget) ([]*x509.Certificate, error) {
	tlsConfig := &mTLS.Config{
		ServerName: target.serverName,
		NextProtos: target.alpn,
		// the probe reads the certificate to pin, it does not trust it
		InsecureSkipVerify: true, //nolint:gosec
	}
	var (
		conn *quic.Conn
		err  error
	)
	if dialer == nil {
		conn, err = quic.DialAddr(ctx, target.address, tlsConfig, nil)
	} else {
		destination := M.ParseSocksaddr(target.address)
		var packetConn net.PacketConn
		packetConn, err = dialer.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		// quic.Dial leaves closing the packet conn to the caller
		defer packetConn.Close()
		conn, err = quic.Dial(ctx, &boundPacketConn{packetConn, destination}, destination, tlsConfig, nil)
	}
	if err != nil {
		return nil, err
	}
	defer conn.CloseWithError(0, "")
	return conn.ConnectionState().TLS.PeerCertificates, nil
}

type spkiEntry struct {
	hash     []byte
	expires  time.Time
	failures int
	retryAt  time.Time
	// closed when the running probe finishes, nil when no probe is running
	done chan struct{}
}

type spkiPinner struct {
	ctx            context.Context
	logger         logger.Logger
	cacheFile      *cachefile.CacheFile
	updateInterval time.Duration
	limiter        *rate.Limiter
	proxy          spkiProxyFunc
	waitTimeout    time.Duration
	access         sync.Mutex
	entries        map[string]*spkiEntry
	queue          []spkiTarget
	running        int
}

func newSPKIPinner(ctx context.Context, logger logger.Logger, cacheFile *cachefile.CacheFile, updateInterval time.Duration) *spkiPinner {
	return &spkiPinner{
		ctx:            ctx,
		logger:         logger,
		cacheFile:      cacheFile,
		updateInterval: updateInterval,
		limiter:        rate.NewLimiter(spkiProbeRate, spkiProbeRate),
		proxy:          http.ProxyFromEnvironment,
		waitTimeout:    spkiWaitTimeout,
		entries:        make(map[string]*spkiEntry),
	}
}

// afterUpdates returns when the given number of updates after now have started. It leaves half an
// interval for probes finishing after their update started, so the deadline has passed by that update.
func (p *spkiPinner) afterUpdates(now time.Time, updates int) time.Time {
	return now.Add(time.Duration(updates)*p.updateInterval - p.updateInterval/2)
}

func (p *spkiPinner) staleAt(expires time.Time) time.Time {
	return expires.Add(spkiStaleLimit * p.updateInterval)
}

func (p *spkiPinner) Start() {
	var (
		now     = time.Now()
		expired []string
	)
	for key, cached := range p.cacheFile.LoadSPKIs() {
		if now.After(p.staleAt(cached.Expires)) {
			expired = append(expired, key)
			continue
		}
		p.entries[key] = &spkiEntry{
			hash:    cached.Hash,
			expires: cached.Expires,
		}
	}
	if len(expired) > 0 {
		err := p.cacheFile.DeleteSPKIs(expired)
		if err != nil {
			p.logger.Error(E.Cause(err, "delete expired spki"))
		}
	}
}

// Pin returns the hashes of the targets by target key. It probes the targets whose hashes are
// missing or expired and waits for them for a while; targets still being probed after that
// get their previous hash, which stays usable for spkiStaleLimit updates after it expires.
func (p *spkiPinner) Pin(targets []spkiTarget) map[string][]byte {
	var pending []chan struct{}
	now := time.Now()
	p.access.Lock()
	for _, target := range targets {
		key := target.key()
		entry := p.entries[key]
		if entry == nil {
			entry = &spkiEntry{}
			p.entries[key] = entry
		}
		if entry.done == nil && !now.Before(entry.retryAt) && (entry.hash == nil || now.After(entry.expires)) {
			entry.done = make(chan struct{})
			p.queue = append(p.queue, target)
		}
		if entry.done != nil {
			pending = append(pending, entry.done)
		}
	}
	p.scheduleLocked()
	p.access.Unlock()
	if len(pending) > 0 {
		p.wait(pending)
	}
	hashes := make(map[string][]byte)
	now = time.Now()
	p.access.Lock()
	defer p.access.Unlock()
	for _, target := range targets {
		key := target.key()
		entry := p.entries[key]
		if entry.hash != nil && now.Before(p.staleAt(entry.expires)) {
			hashes[key] = entry.hash
		}
	}
	return hashes
}

func (p *spkiPinner) wait(pending []chan struct{}) {
	timer := time.NewTimer(p.waitTimeout)
	defer timer.Stop()
	for _, done := range pending {
		select {
		case <-done:
		case <-timer.C:
			return
		case <-p.ctx.Done():
			return
		}
	}
}

func (p *spkiPinner) scheduleLocked() {
	for p.running < spkiProbeConcurrency && len(p.queue) > 0 {
		target := p.queue[0]
		p.queue = p.queue[1:]
		p.running++
		go p.probe(target)
	}
}

func (p *spkiPinner) probe(target spkiTarget) {
	err := p.limiter.Wait(p.ctx)
	var hash []byte
	if err == nil {
		hash, err = probeSPKI(p.ctx, p.proxy, target)
	}
	var (
		key      = target.key()
		now      = time.Now()
		changed  bool
		failures int
		expires  time.Time
	)
	p.access.Lock()
	entry := p.entries[key]
	close(entry.done)
	entry.done = nil
	if err != nil {
		entry.failures++
		entry.retryAt = p.afterUpdates(now, spkiRetryUpdates(entry.failures))
		failures = entry.failures
	} else {
		changed = !bytes.Equal(entry.hash, hash)
		entry.hash = hash
		entry.expires = p.afterUpdates(now, spkiTTLMin+rand.IntN(spkiTTLMax-spkiTTLMin+1))
		entry.failures = 0
		entry.retryAt = time.Time{}
		expires = entry.expires
	}
	p.running--
	p.scheduleLocked()
	p.access.Unlock()
	if p.ctx.Err() != nil {
		return
	}
	if err != nil {
		err = E.Cause(err, "probe spki of ", key)
		if failures == 1 {
			p.logger.Warn(err)
		} else {
			p.logger.Debug(err)
		}
		return
	}
	if changed {
		p.logger.Info("pinned spki of ", key, ": ", base64.StdEncoding.EncodeToString(hash))
	}
	err = p.cacheFile.StoreSPKI(key, cachefile.SPKI{Hash: hash, Expires: expires})
	if err != nil {
		p.logger.Error(E.Cause(err, "store spki of ", key))
	}
}

// spkiRetryUpdates returns after how many updates to retry a target, doubling with each
// failure up to spkiRetryMax and picked randomly from the upper half of that.
func spkiRetryUpdates(failures int) int {
	updates := spkiRetryMin
	for i := 1; i < failures && updates < spkiRetryMax; i++ {
		updates *= 2
	}
	updates = min(updates, spkiRetryMax)
	return (updates+1)/2 + rand.IntN(updates/2+1)
}
