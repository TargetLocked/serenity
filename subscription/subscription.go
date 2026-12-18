package subscription

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/sagernet/serenity/common/cachefile"
	C "github.com/sagernet/serenity/constant"
	"github.com/sagernet/serenity/option"
	"github.com/sagernet/serenity/subscription/parser"
	boxOption "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
)

type Manager struct {
	ctx            context.Context
	cancel         context.CancelFunc
	logger         logger.Logger
	cacheFile      *cachefile.CacheFile
	spkiPinner     *spkiPinner
	subscriptions  []*Subscription
	updateInterval time.Duration
	updateTicker   *time.Ticker
	forceUpdate    chan struct{}
	httpClient     http.Client
}

type Subscription struct {
	option.Subscription
	rawServers  []boxOption.Outbound
	processes   []*ProcessOptions
	Servers     []boxOption.Outbound
	LastUpdated time.Time
	LastEtag    string
}

func NewSubscriptionManager(ctx context.Context, logger logger.Logger, cacheFile *cachefile.CacheFile, rawSubscriptions []option.Subscription) (*Manager, error) {
	var (
		subscriptions []*Subscription
		interval      time.Duration
		pinner        *spkiPinner
	)
	ctx, cancel := context.WithCancel(ctx)
	if common.Any(rawSubscriptions, func(it option.Subscription) bool {
		return common.Any(it.Process, func(process option.OutboundProcessOptions) bool {
			return process.PinSPKI
		})
	}) {
		pinner = newSPKIPinner(ctx, logger, cacheFile, 0)
	}
	for index, subscription := range rawSubscriptions {
		if subscription.Name == "" {
			cancel()
			return nil, E.New("initialize subscription[", index, "]: missing name")
		}
		var processes []*ProcessOptions
		if interval == 0 || time.Duration(subscription.UpdateInterval) < interval {
			interval = time.Duration(subscription.UpdateInterval)
		}
		for processIndex, process := range subscription.Process {
			processOptions, err := NewProcessOptions(process, pinner)
			if err != nil {
				cancel()
				return nil, E.Cause(err, "initialize subscription[", subscription.Name, "]: parse process[", processIndex, "]")
			}
			processes = append(processes, processOptions)
		}
		subscriptions = append(subscriptions, &Subscription{
			Subscription: subscription,
			processes:    processes,
		})
	}
	if interval == 0 {
		interval = option.DefaultSubscriptionUpdateInterval
	}
	if pinner != nil {
		pinner.updateInterval = interval
	}
	return &Manager{
		ctx:            ctx,
		cancel:         cancel,
		logger:         logger,
		cacheFile:      cacheFile,
		spkiPinner:     pinner,
		subscriptions:  subscriptions,
		updateInterval: interval,
		forceUpdate:    make(chan struct{}, 1),
	}, nil
}

func (m *Manager) Start() error {
	if m.spkiPinner != nil {
		m.spkiPinner.Start()
	}
	for _, subscription := range m.subscriptions {
		savedSubscription := m.cacheFile.LoadSubscription(m.ctx, subscription.Name)
		if savedSubscription != nil {
			subscription.rawServers = savedSubscription.Content
			// keep serving the saved servers until the first update, but fetch them again
			// if the request changed: the old ETag and update time belong to the old one
			if savedSubscription.URL == subscription.URL && savedSubscription.UserAgent == subscription.UserAgent {
				subscription.LastUpdated = savedSubscription.LastUpdated
				subscription.LastEtag = savedSubscription.LastEtag
			} else {
				m.logger.Info("subscription ", subscription.Name, " changed, updating")
			}
			m.processSubscription(subscription, false)
		}
	}
	return nil
}

func (m *Manager) processSubscription(s *Subscription, onUpdate bool) {
	servers := s.rawServers
	for _, process := range s.processes {
		servers = process.Process(servers)
	}
	if s.DeDuplication {
		originLen := len(servers)
		servers = Deduplication(m.ctx, servers)
		if onUpdate && originLen != len(servers) {
			m.logger.Info("excluded ", originLen-len(servers), " duplicated servers in ", s.Name)
		}
	}
	s.Servers = servers
}

func (m *Manager) PostStart(headless bool) error {
	m.updateAll(false)
	if !headless {
		m.updateTicker = time.NewTicker(m.updateInterval)
		go m.loopUpdate()
	}
	return nil
}

func (m *Manager) Close() error {
	if m.updateTicker != nil {
		m.updateTicker.Stop()
	}
	m.cancel()
	m.httpClient.CloseIdleConnections()
	return nil
}

func (m *Manager) Subscriptions() []*Subscription {
	return m.subscriptions
}

// UpdateNow makes the update loop fetch every subscription, however recently it was updated.
// A request made while one is pending is merged into it.
func (m *Manager) UpdateNow() {
	select {
	case m.forceUpdate <- struct{}{}:
	default:
	}
}

func (m *Manager) loopUpdate() {
	for {
		select {
		case <-m.updateTicker.C:
			m.updateAll(false)
		case <-m.forceUpdate:
			m.logger.Info("forced update of all subscriptions")
			m.updateAll(true)
		case <-m.ctx.Done():
			return
		}
	}
}

func (m *Manager) updateAll(force bool) {
	for _, subscription := range m.subscriptions {
		// ticks come an interval apart but LastUpdated is set when an update finishes,
		// so the next tick finds slightly less than an interval since then
		if !force && time.Since(subscription.LastUpdated) < m.updateInterval/2 {
			continue
		}
		err := m.update(subscription)
		if err != nil {
			m.logger.Error(E.Cause(err, "update subscription ", subscription.Name))
		}
	}
}

func (m *Manager) update(subscription *Subscription) error {
	request, err := http.NewRequest("GET", subscription.URL, nil)
	if err != nil {
		return err
	}
	if subscription.UserAgent != "" {
		request.Header.Set("User-Agent", subscription.UserAgent)
	} else {
		request.Header.Set("User-Agent", F.ToString("serenity/", C.Version, " (sing-box ", C.CoreVersion(), "; Clash compatible)"))
	}
	if subscription.LastEtag != "" {
		request.Header.Set("If-None-Match", subscription.LastEtag)
	}
	response, err := m.httpClient.Do(request.WithContext(m.ctx))
	if err != nil {
		return err
	}
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		if subscription.pinsSPKI() {
			// probe the pins that expired since the last update
			m.processSubscription(subscription, false)
		}
		subscription.LastUpdated = time.Now()
		err = m.storeSubscription(subscription)
		if err != nil {
			return err
		}
		m.logger.Info("updated subscription ", subscription.Name, ": not modified")
		return nil
	default:
		return E.New("unexpected status: ", response.Status)
	}
	content, err := io.ReadAll(response.Body)
	if err != nil {
		response.Body.Close()
		return err
	}
	rawServers, err := parser.ParseSubscription(m.ctx, string(content))
	if err != nil {
		response.Body.Close()
		return err
	}
	response.Body.Close()
	subscription.rawServers = rawServers
	m.processSubscription(subscription, true)
	eTagHeader := response.Header.Get("Etag")
	if eTagHeader != "" {
		subscription.LastEtag = eTagHeader
	}
	subscription.LastUpdated = time.Now()
	err = m.storeSubscription(subscription)
	if err != nil {
		return err
	}
	m.logger.Info("updated subscription ", subscription.Name, ": ", len(subscription.rawServers), " servers")
	return nil
}

func (m *Manager) storeSubscription(subscription *Subscription) error {
	return m.cacheFile.StoreSubscription(m.ctx, subscription.Name, &cachefile.Subscription{
		Content:     subscription.rawServers,
		LastUpdated: subscription.LastUpdated,
		LastEtag:    subscription.LastEtag,
		URL:         subscription.URL,
		UserAgent:   subscription.UserAgent,
	})
}

func (s *Subscription) pinsSPKI() bool {
	return common.Any(s.processes, func(it *ProcessOptions) bool {
		return it.PinSPKI
	})
}
