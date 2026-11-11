package httpx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/torob/mirror-sync/internal/config"
	"github.com/torob/mirror-sync/internal/limit"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func cooldownFactory(t *testing.T, retries int, logger *slog.Logger) (*Factory, *fakeClock) {
	t.Helper()
	oldBackoff := retryBackoff
	retryBackoff = func(int) time.Duration { return 0 }
	t.Cleanup(func() { retryBackoff = oldBackoff })

	factory := NewFactory(retries, limit.New(10), logger)
	clock := newFakeClock()
	factory.cooldowns.now = clock.now
	return factory, clock
}

func cooldownClient(t *testing.T, factory *Factory, url string, primary bool) *Client {
	t.Helper()
	role := config.SourceMirror
	if primary {
		role = config.SourcePrimary
	}
	client, err := factory.Client(config.EffectiveSource{
		RepoName:            "repo",
		Role:                role,
		URL:                 url,
		PrimaryURL:          primary,
		MaxConnections:      10,
		MaxInFlightRequests: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestCooldownDurationParsesRetryAfter(t *testing.T) {
	now := time.Date(2015, 10, 21, 7, 27, 0, 0, time.UTC)
	tests := []struct {
		name   string
		header string
		want   time.Duration
	}{
		{"missing", "", 24 * time.Hour},
		{"blank", "   ", 24 * time.Hour},
		{"seconds", "30", 30 * time.Second},
		{"seconds with spaces", " 30 ", 30 * time.Second},
		{"zero", "0", 0},
		{"exactly cap", "86400", 24 * time.Hour},
		{"above cap", "86401", 24 * time.Hour},
		{"overflowing seconds", "99999999999999999999999999", 24 * time.Hour},
		{"negative", "-5", 24 * time.Hour},
		{"fraction", "1.5", 24 * time.Hour},
		{"garbage", "soon", 24 * time.Hour},
		{"http date", "Wed, 21 Oct 2015 07:28:00 GMT", time.Minute},
		{"past http date", "Wed, 21 Oct 2015 07:00:00 GMT", 0},
		{"far future http date", "Wed, 21 Oct 2025 07:28:00 GMT", 24 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cooldownDuration(tt.header, now); got != tt.want {
				t.Fatalf("cooldownDuration(%q) = %s, want %s", tt.header, got, tt.want)
			}
		})
	}
}

func TestMirror429WithRetryAfterCoolsDownUntilRetryAfter(t *testing.T) {
	var hits atomic.Int32
	var limited atomic.Bool
	limited.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if limited.Load() {
			w.Header().Set("Retry-After", "120")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, "payload")
	}))
	defer server.Close()

	var logs bytes.Buffer
	factory, clock := cooldownFactory(t, 3, slog.New(slog.NewTextHandler(&logs, nil)))
	credentialURL := strings.Replace(server.URL, "http://", "http://user:cooldown-secret@", 1)
	client := cooldownClient(t, factory, credentialURL, false)

	_, err := client.GetBytes(context.Background(), "payload", 0)
	if !IsStatus(err, http.StatusTooManyRequests) {
		t.Fatalf("first GetBytes error = %v, want HTTP 429", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("server hits after 429 = %d, want 1 (a mirror is not retried on 429)", got)
	}

	limited.Store(false)
	clock.advance(119 * time.Second)
	_, err = client.GetBytes(context.Background(), "payload", 0)
	var cooldownErr *CooldownError
	if !errors.As(err, &cooldownErr) || !IsCooldown(err) {
		t.Fatalf("GetBytes during cooldown error = %v, want CooldownError", err)
	}
	if want := clock.now().Add(time.Second); !cooldownErr.Until.Equal(want) {
		t.Fatalf("cooldown until = %s, want %s", cooldownErr.Until, want)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("server hits during cooldown = %d, want 1", got)
	}

	clock.advance(2 * time.Second)
	data, err := client.GetBytes(context.Background(), "payload", 0)
	if err != nil || string(data) != "payload" {
		t.Fatalf("GetBytes after cooldown = %q, %v, want payload", data, err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("server hits after cooldown = %d, want 2", got)
	}

	for _, secret := range []string{"cooldown-secret", "user:"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("log exposed %q: %s", secret, logs.String())
		}
	}
	for _, want := range []string{"cooling down", "retry_after=120", "path=payload"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log does not contain %q: %s", want, logs.String())
		}
	}
}

func TestMirror429WithoutRetryAfterCoolsDownForTwentyFourHours(t *testing.T) {
	var hits atomic.Int32
	var limited atomic.Bool
	limited.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if limited.Load() {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, "payload")
	}))
	defer server.Close()

	factory, clock := cooldownFactory(t, 2, nil)
	client := cooldownClient(t, factory, server.URL, false)
	if _, err := client.GetBytes(context.Background(), "payload", 0); !IsStatus(err, http.StatusTooManyRequests) {
		t.Fatalf("first GetBytes error = %v, want HTTP 429", err)
	}

	limited.Store(false)
	clock.advance(24*time.Hour - time.Second)
	if _, err := client.GetBytes(context.Background(), "payload", 0); !IsCooldown(err) {
		t.Fatalf("GetBytes before 24 hours error = %v, want CooldownError", err)
	}
	clock.advance(time.Second)
	if _, err := client.GetBytes(context.Background(), "payload", 0); err != nil {
		t.Fatalf("GetBytes after 24 hours error = %v, want success", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("server hits = %d, want 2", got)
	}
}

func TestMirror429HTTPDateCoolsDownUntilDate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "Fri, 02 Jan 2026 03:09:05 GMT")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer server.Close()

	factory, clock := cooldownFactory(t, 0, nil)
	client := cooldownClient(t, factory, server.URL, false)
	if _, err := client.GetBytes(context.Background(), "payload", 0); !IsStatus(err, http.StatusTooManyRequests) {
		t.Fatalf("GetBytes error = %v, want HTTP 429", err)
	}
	clock.advance(5*time.Minute - time.Second)
	if _, err := client.GetBytes(context.Background(), "payload", 0); !IsCooldown(err) {
		t.Fatalf("GetBytes before the date error = %v, want CooldownError", err)
	}
	clock.advance(time.Second)
	if _, err := client.GetBytes(context.Background(), "payload", 0); IsCooldown(err) {
		t.Fatalf("GetBytes at the date error = %v, want a sent request", err)
	}
}

func TestMirrorCooldownIsSharedByHostAndNotByOtherHosts(t *testing.T) {
	var limitedHits, otherHits atomic.Int32
	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limitedHits.Add(1)
		w.Header().Set("Retry-After", "60")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer limited.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer other.Close()

	factory, _ := cooldownFactory(t, 0, nil)
	first := cooldownClient(t, factory, limited.URL+"/ubuntu", false)
	// A different path and different connection limits make a separate client for
	// the same host.
	second, err := factory.Client(config.EffectiveSource{
		RepoName:            "other-repo",
		Role:                config.SourceMirror,
		URL:                 limited.URL + "/debian",
		MaxConnections:      3,
		MaxInFlightRequests: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	unaffected := cooldownClient(t, factory, other.URL, false)

	if _, err := first.GetBytes(context.Background(), "a", 0); !IsStatus(err, http.StatusTooManyRequests) {
		t.Fatalf("first GetBytes error = %v, want HTTP 429", err)
	}
	if _, err := second.GetBytes(context.Background(), "b", 0); !IsCooldown(err) {
		t.Fatalf("second client GetBytes error = %v, want CooldownError", err)
	}
	if got := limitedHits.Load(); got != 1 {
		t.Fatalf("limited host hits = %d, want 1", got)
	}
	if _, err := unaffected.GetBytes(context.Background(), "c", 0); err != nil {
		t.Fatalf("other host GetBytes error = %v, want success", err)
	}
	if got := otherHits.Load(); got != 1 {
		t.Fatalf("other host hits = %d, want 1", got)
	}
}

func TestLaterCooldownDoesNotShortenActiveCooldown(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "3600")
		} else {
			w.Header().Set("Retry-After", "10")
		}
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer server.Close()

	factory, clock := cooldownFactory(t, 0, nil)
	client := cooldownClient(t, factory, server.URL, false)
	if _, err := client.GetBytes(context.Background(), "a", 0); !IsStatus(err, http.StatusTooManyRequests) {
		t.Fatalf("first GetBytes error = %v, want HTTP 429", err)
	}
	// A request that was already in flight returns a shorter Retry-After later.
	client.startCooldown("b", "10")
	clock.advance(11 * time.Second)
	if _, err := client.GetBytes(context.Background(), "c", 0); !IsCooldown(err) {
		t.Fatalf("GetBytes error = %v, want CooldownError from the longer cooldown", err)
	}
}

func TestPrimary429IsRetriedAndNeverEntersCooldown(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "3600")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer server.Close()

	factory, _ := cooldownFactory(t, 2, nil)
	client := cooldownClient(t, factory, server.URL, true)
	for call := 1; call <= 2; call++ {
		_, err := client.GetBytes(context.Background(), "payload", 0)
		if !IsStatus(err, http.StatusTooManyRequests) || IsCooldown(err) {
			t.Fatalf("call %d error = %v, want HTTP 429 and no cooldown", call, err)
		}
	}
	if got := hits.Load(); got != 6 {
		t.Fatalf("server hits = %d, want 6 (3 attempts for each of 2 calls)", got)
	}
}

func TestMirrorWithPrimaryURLNeverEntersCooldown(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer server.Close()

	factory, _ := cooldownFactory(t, 1, nil)
	// A mirror entry with the primary URL has Role mirror and PrimaryURL true.
	client, err := factory.Client(config.EffectiveSource{
		RepoName:            "repo",
		Role:                config.SourceMirror,
		URL:                 server.URL,
		PrimaryURL:          true,
		MaxConnections:      10,
		MaxInFlightRequests: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	for call := 1; call <= 2; call++ {
		if _, err := client.GetBytes(context.Background(), "payload", 0); !IsStatus(err, http.StatusTooManyRequests) {
			t.Fatalf("call %d error = %v, want HTTP 429", call, err)
		}
	}
	if got := hits.Load(); got != 4 {
		t.Fatalf("server hits = %d, want 4 (2 attempts for each of 2 calls)", got)
	}
}

func TestPrimaryHostIsExemptEvenWhenMirrorOnSameHostCoolsDown(t *testing.T) {
	var mirrorHits, primaryHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/mirror/") {
			mirrorHits.Add(1)
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		primaryHits.Add(1)
		fmt.Fprint(w, "primary")
	}))
	defer server.Close()

	factory, _ := cooldownFactory(t, 0, nil)
	mirror := cooldownClient(t, factory, server.URL+"/mirror", false)
	primary := cooldownClient(t, factory, server.URL+"/primary", true)

	if _, err := mirror.GetBytes(context.Background(), "a", 0); !IsStatus(err, http.StatusTooManyRequests) {
		t.Fatalf("mirror GetBytes error = %v, want HTTP 429", err)
	}
	if _, err := mirror.GetBytes(context.Background(), "a", 0); !IsCooldown(err) {
		t.Fatalf("second mirror GetBytes error = %v, want CooldownError", err)
	}
	data, err := primary.GetBytes(context.Background(), "a", 0)
	if err != nil || string(data) != "primary" {
		t.Fatalf("primary GetBytes = %q, %v, want primary", data, err)
	}
	if got := mirrorHits.Load(); got != 1 {
		t.Fatalf("mirror hits = %d, want 1", got)
	}
}

func TestQueuedMirrorRequestSkipsAfterCooldownStarts(t *testing.T) {
	var hits atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			close(started)
			<-release
		}
		w.Header().Set("Retry-After", "60")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer server.Close()

	factory, _ := cooldownFactory(t, 0, nil)
	client, err := factory.Client(config.EffectiveSource{
		RepoName:            "repo",
		Role:                config.SourceMirror,
		URL:                 server.URL,
		MaxConnections:      1,
		MaxInFlightRequests: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	firstErr := make(chan error, 1)
	go func() {
		_, err := client.GetBytes(context.Background(), "a", 0)
		firstErr <- err
	}()
	<-started
	secondErr := make(chan error, 1)
	go func() {
		_, err := client.GetBytes(context.Background(), "b", 0)
		secondErr <- err
	}()
	time.Sleep(50 * time.Millisecond)
	close(release)

	if err := <-firstErr; !IsStatus(err, http.StatusTooManyRequests) {
		t.Fatalf("first GetBytes error = %v, want HTTP 429", err)
	}
	if err := <-secondErr; !IsCooldown(err) {
		t.Fatalf("queued GetBytes error = %v, want CooldownError", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("server hits = %d, want 1", got)
	}
}

func TestIsCooldownRecognizesWrappedCooldownOnly(t *testing.T) {
	err := fmt.Errorf("fetch: %w", &CooldownError{RepoName: "repo", SourceHost: "mirror.example", Until: time.Unix(0, 0)})
	if !IsCooldown(err) {
		t.Fatalf("IsCooldown(%v) = false, want true", err)
	}
	if IsCooldown(context.DeadlineExceeded) {
		t.Fatal("IsCooldown(deadline exceeded) = true, want false")
	}
	if !strings.Contains(err.Error(), "mirror.example") || !strings.Contains(err.Error(), "1970-01-01T00:00:00Z") {
		t.Fatalf("error text = %q, want host and end time", err)
	}
}
