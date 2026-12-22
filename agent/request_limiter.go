package agent

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"sync"
	"time"
)

// RequestLimiter enforces rolling second/minute rate windows AND an optional
// max in-flight concurrency semaphore across all callers sharing a profile.
// Keep it outside provider caches so rebuilding a provider does not reset quota
// or active concurrency tracking. Its zero value is ready for use.
type RequestLimiter struct {
	mu             sync.Mutex
	windows        [2]requestWindow
	maxConcurrency int
	inFlight       int
	sent           []time.Time
	changed        chan struct{}
}

type requestWindow struct {
	period time.Duration
	limit  float64
}

func (l *RequestLimiter) configure(perSecond, perMinute float64) error {
	return l.Configure(perSecond, perMinute, 0)
}

// Configure updates rolling rate limits and max in-flight concurrency (0 = unlimited).
// Safe to call concurrently with Acquire/release; wakes waiting callers immediately.
func (l *RequestLimiter) Configure(perSecond, perMinute float64, maxConcurrency int) error {
	if maxConcurrency < 0 {
		return fmt.Errorf("LLM max_concurrency must be >= 0")
	}
	var windows [2]requestWindow
	for i, rate := range [2]float64{perSecond, perMinute} {
		if math.IsNaN(rate) || math.IsInf(rate, 0) {
			return fmt.Errorf("LLM request rate must be finite")
		}
		if rate <= 0 {
			continue
		}
		period := [2]time.Duration{time.Second, time.Minute}[i]
		// Whole HTTP attempts cannot exceed a fractional window capacity.
		limit := math.Floor(rate)
		if rate < 1 {
			// Preserve fractional rates such as 0.5/s as one attempt per 2s.
			d := math.Ceil(float64(period) / rate)
			if d >= float64(math.MaxInt64) {
				return fmt.Errorf("LLM request rate is too small")
			}
			period, limit = time.Duration(d), 1
		}
		windows[i] = requestWindow{period: period, limit: limit}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.windows == windows && l.maxConcurrency == maxConcurrency && l.changed != nil {
		return nil
	}
	l.windows = windows
	l.maxConcurrency = maxConcurrency
	l.broadcastLocked()
	return nil
}

func (l *RequestLimiter) broadcastLocked() {
	if l.changed != nil {
		close(l.changed)
	}
	l.changed = make(chan struct{})
}

func (l *RequestLimiter) waitChanLocked() chan struct{} {
	if l.changed == nil {
		l.changed = make(chan struct{})
	}
	return l.changed
}

// Acquire waits until BOTH a concurrency slot (when maxConcurrency > 0) AND
// both rolling rate windows permit a request to proceed. Callers MUST invoke
// the returned release function (idempotent) once the HTTP attempt/stream ends.
func (l *RequestLimiter) Acquire(ctx context.Context) (func(), error) {
	if l == nil {
		return func() {}, ctx.Err()
	}
	for {
		l.mu.Lock()
		if err := ctx.Err(); err != nil {
			l.mu.Unlock()
			return nil, err
		}
		if l.maxConcurrency > 0 && l.inFlight >= l.maxConcurrency {
			changed := l.waitChanLocked()
			l.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-changed:
				continue
			}
		}
		now := time.Now()
		// Retain at least a minute across limit changes, including while limits
		// are disabled. Fractional rates may need a longer history.
		retention := time.Minute
		for _, w := range l.windows {
			if w.period > retention {
				retention = w.period
			}
		}
		first := 0
		// Keep the last attempt even when older than retention: a subsequent
		// switch to a fractional rate may need to space requests further apart.
		for first+1 < len(l.sent) && !l.sent[first].After(now.Add(-retention)) {
			first++
		}
		l.sent = l.sent[first:]
		var delay time.Duration
		for _, w := range l.windows {
			if w.limit == 0 {
				continue
			}
			start := len(l.sent)
			for start > 0 && l.sent[start-1].After(now.Add(-w.period)) {
				start--
			}
			count := len(l.sent) - start
			if float64(count) >= w.limit {
				// If a limit was lowered, enough old requests must expire to
				// leave room for this attempt, not just the oldest request.
				d := l.sent[len(l.sent)-int(w.limit)].Add(w.period).Sub(now)
				if d > delay {
					delay = d
				}
			}
		}
		if delay <= 0 {
			l.sent = append(l.sent, now)
			l.inFlight++
			l.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					l.mu.Lock()
					if l.inFlight > 0 {
						l.inFlight--
					}
					if l.maxConcurrency > 0 {
						l.broadcastLocked()
					}
					l.mu.Unlock()
				})
			}, nil
		}
		changed := l.waitChanLocked()
		l.mu.Unlock()
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-changed:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// wait checks rolling windows (used by rate-only unit tests).
func (l *RequestLimiter) wait(ctx context.Context) error {
	release, err := l.Acquire(ctx)
	if err != nil {
		return err
	}
	release()
	return nil
}

type releaseOnCloseBody struct {
	io.ReadCloser
	release func()
}

func (b *releaseOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

type rateLimitedTransport struct {
	base    http.RoundTripper
	limiter *RequestLimiter
}

func (t rateLimitedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	release, err := t.limiter.Acquire(req.Context())
	if err != nil {
		return nil, err
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil {
		release()
		return resp, err
	}
	resp.Body = &releaseOnCloseBody{ReadCloser: resp.Body, release: release}
	return resp, nil
}
