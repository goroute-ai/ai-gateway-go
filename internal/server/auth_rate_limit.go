package server

import (
	"container/list"
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

const (
	authStartRateWindow     = time.Minute
	maxLocalRateLimitBucket = 10000
	fallbackLogCooldownSec  = 30
)

var authStartRateLimitLua = redis.NewScript(`
local current = redis.call('INCR', KEYS[1])
if current == 1 then
	redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
return {current, ttl}
`)

type localRateBucket struct {
	key     string
	count   int
	resetAt time.Time
}

type authStartRateLimiter struct {
	redis       *storage.RedisFabric
	limitPerMin int
	maxBuckets  int

	mu                 sync.Mutex
	buckets            map[string]*list.Element
	lru                *list.List
	now                func() time.Time
	redisFallbackCount atomic.Uint64
	lastFallbackLogSec atomic.Int64
}

func newAuthStartRateLimiter(redisFabric *storage.RedisFabric, limitPerMin int) *authStartRateLimiter {
	return newAuthStartRateLimiterWithCap(redisFabric, limitPerMin, maxLocalRateLimitBucket)
}

func newAuthStartRateLimiterWithCap(redisFabric *storage.RedisFabric, limitPerMin, maxBuckets int) *authStartRateLimiter {
	if limitPerMin <= 0 {
		limitPerMin = 30
	}
	if maxBuckets <= 0 {
		maxBuckets = maxLocalRateLimitBucket
	}
	return &authStartRateLimiter{
		redis:       redisFabric,
		limitPerMin: limitPerMin,
		maxBuckets:  maxBuckets,
		buckets:     make(map[string]*list.Element),
		lru:         list.New(),
		now:         time.Now,
	}
}

func (l *authStartRateLimiter) RedisFallbackCount() uint64 {
	if l == nil {
		return 0
	}
	return l.redisFallbackCount.Load()
}

func (l *authStartRateLimiter) LocalBucketCount() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *authStartRateLimiter) wrap(next http.HandlerFunc) http.HandlerFunc {
	if l == nil || l.limitPerMin <= 0 {
		return next
	}
	return l.middleware(next).ServeHTTP
}

func (l *authStartRateLimiter) middleware(next http.Handler) http.Handler {
	if l == nil || l.limitPerMin <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := "unknown"
		if ip := extractRemoteIP(r.RemoteAddr); ip != nil {
			clientIP = ip.String()
		}
		allowed, retryAfter := l.allow(r.Context(), clientIP)
		if !allowed {
			secs := int(retryAfter.Seconds())
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			domain.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusTooManyRequests,
				Type:       domain.ErrorTypeRateLimit,
				Code:       "auth_rate_limit_exceeded",
				Message:    "Too many authentication initiation requests; please retry shortly",
				Retryable:  true,
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (l *authStartRateLimiter) allow(ctx context.Context, clientIP string) (bool, time.Duration) {
	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		ip = "unknown"
	}
	key := "gw:auth:start_rl:" + ip
	if l.redis != nil && l.redis.Client() != nil {
		res, err := l.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
			return authStartRateLimitLua.Run(ctx, rdb, []string{key}, authStartRateWindow.Milliseconds()).Result()
		})
		if err == nil {
			if arr, ok := res.([]any); ok && len(arr) == 2 {
				cnt, _ := arr[0].(int64)
				ttlMs, _ := arr[1].(int64)
				if cnt > int64(l.limitPerMin) {
					if ttlMs <= 0 {
						ttlMs = authStartRateWindow.Milliseconds()
					}
					return false, time.Duration(ttlMs) * time.Millisecond
				}
				return true, 0
			}
		} else {
			l.recordRedisFallback(ctx, err)
		}
	}

	now := l.now().UTC()
	return l.allowLocal(ip, now)
}

func (l *authStartRateLimiter) recordRedisFallback(ctx context.Context, err error) {
	count := l.redisFallbackCount.Add(1)
	nowSec := l.now().UTC().Unix()
	prev := l.lastFallbackLogSec.Load()
	if nowSec-prev >= fallbackLogCooldownSec && l.lastFallbackLogSec.CompareAndSwap(prev, nowSec) {
		slog.WarnContext(ctx, "auth start rate limiter degraded to bounded local LRU buckets after Redis failure",
			"fallback_count", count,
			"error", err)
	}
}

func (l *authStartRateLimiter) allowLocal(clientIP string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if el, ok := l.buckets[clientIP]; ok {
		b := el.Value.(*localRateBucket)
		l.lru.MoveToFront(el)
		if !now.Before(b.resetAt) {
			b.count = 1
			b.resetAt = now.Add(authStartRateWindow)
			return true, 0
		}
		if b.count >= l.limitPerMin {
			return false, b.resetAt.Sub(now)
		}
		b.count++
		return true, 0
	}

	// Hard-bound local state in O(1) by evicting least-recently-used buckets whenever at capacity.
	for l.lru.Len() >= l.maxBuckets {
		oldest := l.lru.Back()
		if oldest == nil {
			break
		}
		ob := oldest.Value.(*localRateBucket)
		delete(l.buckets, ob.key)
		l.lru.Remove(oldest)
	}

	el := l.lru.PushFront(&localRateBucket{
		key:     clientIP,
		count:   1,
		resetAt: now.Add(authStartRateWindow),
	})
	l.buckets[clientIP] = el
	return true, 0
}
