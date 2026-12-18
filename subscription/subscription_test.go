package subscription

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/serenity/common/cachefile"
	"github.com/sagernet/serenity/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestUpdateAllInterval(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		writer.Write([]byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`))
	}))
	defer server.Close()
	cacheFile := cachefile.New(filepath.Join(t.TempDir(), "cache.db"))
	require.NoError(t, cacheFile.Start())
	defer cacheFile.Close()
	manager, err := NewSubscriptionManager(context.Background(), logger.NOP(), cacheFile, []option.Subscription{{
		Name:           "s",
		URL:            server.URL,
		UpdateInterval: badoption.Duration(time.Hour),
	}})
	require.NoError(t, err)
	defer manager.Close()
	subscription := manager.subscriptions[0]

	// a fresh cache at startup is not updated
	subscription.LastUpdated = time.Now().Add(-time.Minute)
	manager.updateAll(false)
	require.Equal(t, 0, requests)

	// the update took a while, so the next tick comes slightly less than an interval after it finished
	subscription.LastUpdated = time.Now().Add(-time.Hour + 10*time.Second)
	manager.updateAll(false)
	require.Equal(t, 1, requests)
}

func TestUpdateAllForce(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		writer.Write([]byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`))
	}))
	defer server.Close()
	cacheFile := cachefile.New(filepath.Join(t.TempDir(), "cache.db"))
	require.NoError(t, cacheFile.Start())
	defer cacheFile.Close()
	manager, err := NewSubscriptionManager(context.Background(), logger.NOP(), cacheFile, []option.Subscription{{
		Name:           "s",
		URL:            server.URL,
		UpdateInterval: badoption.Duration(time.Hour),
	}})
	require.NoError(t, err)
	defer manager.Close()

	manager.subscriptions[0].LastUpdated = time.Now()
	manager.updateAll(true)
	require.Equal(t, 1, requests)
}

func TestStartRequestChanged(t *testing.T) {
	cacheFile := cachefile.New(filepath.Join(t.TempDir(), "cache.db"))
	require.NoError(t, cacheFile.Start())
	defer cacheFile.Close()
	lastUpdated := time.Unix(time.Now().Unix(), 0)
	saved := option.Subscription{Name: "s", URL: "http://a/", UserAgent: "ua"}
	start := func(t *testing.T, subscription option.Subscription) *Subscription {
		require.NoError(t, cacheFile.StoreSubscription(context.Background(), "s", &cachefile.Subscription{
			LastUpdated: lastUpdated,
			LastEtag:    "etag",
			URL:         saved.URL,
			UserAgent:   saved.UserAgent,
		}))
		manager, err := NewSubscriptionManager(context.Background(), logger.NOP(), cacheFile, []option.Subscription{subscription})
		require.NoError(t, err)
		t.Cleanup(func() { manager.Close() })
		require.NoError(t, manager.Start())
		return manager.subscriptions[0]
	}

	t.Run("unchanged", func(t *testing.T) {
		subscription := start(t, saved)
		require.Equal(t, lastUpdated, subscription.LastUpdated)
		require.Equal(t, "etag", subscription.LastEtag)
	})
	for name, changed := range map[string]option.Subscription{
		"url":        {Name: "s", URL: "http://b/", UserAgent: "ua"},
		"user agent": {Name: "s", URL: "http://a/", UserAgent: "other"},
	} {
		t.Run(name, func(t *testing.T) {
			subscription := start(t, changed)
			require.True(t, subscription.LastUpdated.IsZero())
			require.Empty(t, subscription.LastEtag)
		})
	}
}
