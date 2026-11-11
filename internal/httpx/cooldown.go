package httpx

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// defaultCooldown is the cooldown for an HTTP 429 response that has no
	// valid Retry-After header.
	defaultCooldown = 24 * time.Hour
	// maxCooldown caps a Retry-After value so one response cannot disable a
	// mirror for longer than the default cooldown.
	maxCooldown = 24 * time.Hour
)

// CooldownError reports that a mirror host is skipped because an earlier
// request to it returned HTTP 429. The request was not sent.
type CooldownError struct {
	RepoName   string
	SourceHost string
	Until      time.Time
}

func (e *CooldownError) Error() string {
	return fmt.Sprintf("%s request source %s skipped: cooling down until %s after HTTP 429",
		e.RepoName, e.SourceHost, e.Until.UTC().Format(time.RFC3339))
}

// IsCooldown reports whether err is a CooldownError.
func IsCooldown(err error) bool {
	var cooldownErr *CooldownError
	return errors.As(err, &cooldownErr)
}

// cooldowns tracks hosts that are out of rotation after an HTTP 429 response.
// It also records the primary source URLs. A primary source never enters
// cooldown, because the primary is the authoritative source.
type cooldowns struct {
	mu      sync.Mutex
	now     func() time.Time
	until   map[string]time.Time
	primary map[string]struct{}
}

func newCooldowns() *cooldowns {
	return &cooldowns{
		now:     time.Now,
		until:   map[string]time.Time{},
		primary: map[string]struct{}{},
	}
}

func normalizeSourceURL(url string) string {
	return strings.TrimRight(url, "/")
}

func (c *cooldowns) addPrimary(url string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.primary[normalizeSourceURL(url)] = struct{}{}
}

func (c *cooldowns) isPrimary(url string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.primary[normalizeSourceURL(url)]
	return ok
}

// start puts host in cooldown for d. A new cooldown never shortens an active
// cooldown. It returns the effective end time.
func (c *cooldowns) start(host string, d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	until := c.now().Add(d)
	if current, ok := c.until[host]; ok && current.After(until) {
		return current
	}
	c.until[host] = until
	return until
}

// active returns the cooldown end time when host is in cooldown now. It
// removes an expired entry.
func (c *cooldowns) active(host string) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	until, ok := c.until[host]
	if !ok {
		return time.Time{}, false
	}
	if !c.now().Before(until) {
		delete(c.until, host)
		return time.Time{}, false
	}
	return until, true
}

// cooldownDuration returns the cooldown for a Retry-After header value. The
// header is a number of seconds or an HTTP date. A missing or invalid header
// gives defaultCooldown. The result never exceeds maxCooldown.
func cooldownDuration(header string, now time.Time) time.Duration {
	header = strings.TrimSpace(header)
	if header == "" {
		return defaultCooldown
	}
	if seconds, err := strconv.ParseUint(header, 10, 64); err == nil {
		if seconds >= uint64(maxCooldown/time.Second) {
			return maxCooldown
		}
		return time.Duration(seconds) * time.Second
	} else if errors.Is(err, strconv.ErrRange) {
		return maxCooldown
	}
	if t, err := http.ParseTime(header); err == nil {
		d := t.Sub(now)
		if d < 0 {
			return 0
		}
		if d > maxCooldown {
			return maxCooldown
		}
		return d
	}
	return defaultCooldown
}
