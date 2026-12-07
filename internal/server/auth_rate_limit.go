package server

import (
	"bufio"
	"container/list"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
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

var invalidAuthCheckLua = redis.NewScript(`
local current = tonumber(redis.call('GET', KEYS[1]) or '0')
local ttl = redis.call('PTTL', KEYS[1])
return {current, ttl}
`)

type localRateBucket struct {
	key     string
	count   int
	resetAt time.Time
}

type authStartRateLimiter struct {
	redis                  *storage.RedisFabric
	limitPerMin            int
	degradedLimitPerMin    int
	failClosedOnRedisError bool
	maxBuckets             int

	mu                 sync.Mutex
	buckets            map[string]*list.Element
	lru                *list.List
	now                func() time.Time
	redisFallbackCount atomic.Uint64
	lastFallbackLogSec atomic.Int64
}

func newAuthStartRateLimiterWithCap(redisFabric *storage.RedisFabric, limitPerMin, maxBuckets int) *authStartRateLimiter {
	return newAuthStartRateLimiterWithOptions(redisFabric, limitPerMin, 0, false, maxBuckets)
}

func newAuthStartRateLimiterWithOptions(
	redisFabric *storage.RedisFabric,
	limitPerMin int,
	degradedLimitPerMin int,
	failClosedOnRedisError bool,
	maxBuckets int,
) *authStartRateLimiter {
	if limitPerMin <= 0 {
		limitPerMin = 30
	}
	if maxBuckets <= 0 {
		maxBuckets = maxLocalRateLimitBucket
	}
	return &authStartRateLimiter{
		redis:                  redisFabric,
		limitPerMin:            limitPerMin,
		degradedLimitPerMin:    degradedLimitPerMin,
		failClosedOnRedisError: failClosedOnRedisError,
		maxBuckets:             maxBuckets,
		buckets:                make(map[string]*list.Element),
		lru:                    list.New(),
		now:                    time.Now,
	}
}

func (l *authStartRateLimiter) effectiveDegradedLimit() int {
	if l.degradedLimitPerMin > 0 {
		return l.degradedLimitPerMin
	}
	return max(1, l.limitPerMin/4)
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
		allowed, retryAfter, unavailable := l.allowWithStatus(r.Context(), clientIP)
		if !allowed {
			secs := int(retryAfter.Seconds())
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			if unavailable {
				httpx.WriteHTTPError(w, &domain.GatewayError{
					StatusCode: http.StatusServiceUnavailable,
					Type:       domain.ErrorTypeServer,
					Code:       "auth_rate_limit_unavailable",
					Message:    "Authentication rate limiting backend is temporarily unavailable; please retry shortly",
					Retryable:  true,
				})
				return
			}
			httpx.WriteHTTPError(w, &domain.GatewayError{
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
	allowed, retryAfter, _ := l.allowWithStatus(ctx, clientIP)
	return allowed, retryAfter
}

func (l *authStartRateLimiter) allowWithStatus(ctx context.Context, clientIP string) (bool, time.Duration, bool) {
	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		ip = "unknown"
	}
	key := "gw:auth:start_rl:" + ip
	if l.redis != nil && l.redis.Client() != nil {
		res, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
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
					return false, time.Duration(ttlMs) * time.Millisecond, false
				}
				return true, 0, false
			}
		} else {
			l.recordRedisFallback(ctx, err)
			if l.failClosedOnRedisError {
				return false, 5 * time.Second, true
			}
			now := l.now().UTC()
			allowed, retryAfter := l.allowLocalWithLimit(ip, now, l.effectiveDegradedLimit())
			return allowed, retryAfter, false
		}
	}

	now := l.now().UTC()
	allowed, retryAfter := l.allowLocalWithLimit(ip, now, l.limitPerMin)
	return allowed, retryAfter, false
}

func (l *authStartRateLimiter) recordRedisFallback(ctx context.Context, err error) {
	count := l.redisFallbackCount.Add(1)
	nowSec := l.now().UTC().Unix()
	prev := l.lastFallbackLogSec.Load()
	if nowSec-prev >= fallbackLogCooldownSec && l.lastFallbackLogSec.CompareAndSwap(prev, nowSec) {
		logger.WarnContext(ctx, "Auth start rate limiter degraded after Redis failure",
			slog.String("component", "auth_rate_limit"),
			slog.Uint64("fallback_count", count),
			slog.Bool("fail_closed", l.failClosedOnRedisError),
			slog.Int("degraded_limit_per_min", l.effectiveDegradedLimit()),
			slog.String("error", err.Error()),
		)
	}
}

func (l *authStartRateLimiter) allowLocalWithLimit(clientIP string, now time.Time, limit int) (bool, time.Duration) {
	if limit < 1 {
		limit = 1
	}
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
		if b.count >= limit {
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

// preAuthInvalidRateLimiter enforces a bounded distributed per-IP limit on failed
// authentication attempts (HTTP 401) before downstream auth and database lookups execute.
// Valid authenticated requests do not consume the invalid-auth budget.
type preAuthInvalidRateLimiter struct {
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

func newPreAuthInvalidRateLimiter(redisFabric *storage.RedisFabric, limitPerMin int) *preAuthInvalidRateLimiter {
	return newPreAuthInvalidRateLimiterWithCap(redisFabric, limitPerMin, maxLocalRateLimitBucket)
}

func newPreAuthInvalidRateLimiterWithCap(redisFabric *storage.RedisFabric, limitPerMin, maxBuckets int) *preAuthInvalidRateLimiter {
	if limitPerMin <= 0 {
		return nil
	}
	if maxBuckets <= 0 {
		maxBuckets = maxLocalRateLimitBucket
	}
	return &preAuthInvalidRateLimiter{
		redis:       redisFabric,
		limitPerMin: limitPerMin,
		maxBuckets:  maxBuckets,
		buckets:     make(map[string]*list.Element),
		lru:         list.New(),
		now:         time.Now,
	}
}

func (l *preAuthInvalidRateLimiter) effectiveDegradedLimit() int {
	return max(1, l.limitPerMin/4)
}

func (l *preAuthInvalidRateLimiter) middleware(next http.Handler) http.Handler {
	if l == nil || l.limitPerMin <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := "unknown"
		if ip := extractRemoteIP(r.RemoteAddr); ip != nil {
			clientIP = ip.String()
		}
		if blocked, retryAfter := l.isBlocked(r.Context(), clientIP); blocked {
			secs := max(1, int(retryAfter.Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			if strings.HasPrefix(r.URL.Path, "/scim/") {
				writeSCIMError(w, http.StatusTooManyRequests, "", "Too many failed authentication attempts; please retry shortly")
				return
			}
			httpx.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusTooManyRequests,
				Type:       domain.ErrorTypeRateLimit,
				Code:       "invalid_auth_rate_limit_exceeded",
				Message:    "Too many failed authentication attempts; please retry shortly",
				Retryable:  true,
			})
			return
		}

		capture := &statusCaptureResponseWriter{ResponseWriter: w}
		next.ServeHTTP(capture, r)
		if capture.statusCode == http.StatusUnauthorized {
			l.recordFailure(r.Context(), clientIP)
		}
	})
}

func (l *preAuthInvalidRateLimiter) isBlocked(ctx context.Context, clientIP string) (bool, time.Duration) {
	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		ip = "unknown"
	}
	if l.redis == nil || l.redis.Client() == nil {
		return l.isBlockedLocal(ip, l.now().UTC(), l.limitPerMin)
	}
	key := "gw:auth:invalid_rl:" + ip
	res, err := l.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
		return invalidAuthCheckLua.Run(ctx, rdb, []string{key}).Result()
	})
	if err != nil {
		l.recordRedisFallback(ctx, err)
		return l.isBlockedLocal(ip, l.now().UTC(), l.effectiveDegradedLimit())
	}
	arr, ok := res.([]any)
	if !ok || len(arr) != 2 {
		return false, 0
	}
	cnt, _ := arr[0].(int64)
	ttlMs, _ := arr[1].(int64)
	if cnt < int64(l.limitPerMin) {
		return false, 0
	}
	if ttlMs <= 0 {
		ttlMs = authStartRateWindow.Milliseconds()
	}
	return true, time.Duration(ttlMs) * time.Millisecond
}

func (l *preAuthInvalidRateLimiter) recordFailure(ctx context.Context, clientIP string) {
	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		ip = "unknown"
	}
	key := "gw:auth:invalid_rl:" + ip
	if l.redis != nil && l.redis.Client() != nil {
		_, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
			return authStartRateLimitLua.Run(ctx, rdb, []string{key}, authStartRateWindow.Milliseconds()).Result()
		})
		if err == nil {
			return
		}
		l.recordRedisFallback(ctx, err)
	}
	l.recordFailureLocal(ip, l.now().UTC())
}

func (l *preAuthInvalidRateLimiter) recordRedisFallback(ctx context.Context, err error) {
	count := l.redisFallbackCount.Add(1)
	nowSec := l.now().UTC().Unix()
	prev := l.lastFallbackLogSec.Load()
	if nowSec-prev >= fallbackLogCooldownSec && l.lastFallbackLogSec.CompareAndSwap(prev, nowSec) {
		logger.WarnContext(ctx, "Pre-auth invalid-token rate limiter degraded to local buckets after Redis failure",
			slog.String("component", "auth_rate_limit"),
			slog.Uint64("fallback_count", count),
			slog.Int("degraded_limit_per_min", l.effectiveDegradedLimit()),
			slog.String("error", err.Error()),
		)
	}
}

func (l *preAuthInvalidRateLimiter) isBlockedLocal(clientIP string, now time.Time, limit int) (bool, time.Duration) {
	if limit < 1 {
		limit = 1
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	el, ok := l.buckets[clientIP]
	if !ok {
		return false, 0
	}
	b := el.Value.(*localRateBucket)
	if !now.Before(b.resetAt) {
		delete(l.buckets, clientIP)
		l.lru.Remove(el)
		return false, 0
	}
	l.lru.MoveToFront(el)
	if b.count >= limit {
		return true, b.resetAt.Sub(now)
	}
	return false, 0
}

func (l *preAuthInvalidRateLimiter) recordFailureLocal(clientIP string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if el, ok := l.buckets[clientIP]; ok {
		b := el.Value.(*localRateBucket)
		l.lru.MoveToFront(el)
		if !now.Before(b.resetAt) {
			b.count = 1
			b.resetAt = now.Add(authStartRateWindow)
			return
		}
		b.count++
		return
	}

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
}

// statusCaptureResponseWriter records the HTTP status code while preserving
// http.Flusher, http.Hijacker, and http.ResponseController (Unwrap) for SSE and WebSockets.
type statusCaptureResponseWriter struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

func (w *statusCaptureResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.statusCode = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.statusCode = http.StatusOK
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusCaptureResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusCaptureResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusCaptureResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("http.Hijacker not supported")
}
