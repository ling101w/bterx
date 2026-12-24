package evidence

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/vault"
	"golang.org/x/net/http2"
)

const (
	RaceProbeMinConcurrency = 2
	RaceProbeMaxConcurrency = 20
	raceProbeMaxBodyBytes   = 256 * 1024
)

// RaceProbeSpec configures a synchronized concurrent burst probe for TOCTOU /
// limit-overrun / double-spend / coupon-redeem race conditions.
type RaceProbeSpec struct {
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	Concurrency    int               `json:"concurrency"` // clamped 2..20
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	PreferHTTP2    bool              `json:"prefer_http2,omitempty"`
	// PerSlotMutator re-invokes Mutator independently per slot (generating unique
	// nonces/timestamps) before synchronizing the final release barrier.
	PerSlotMutator bool                  `json:"per_slot_mutator,omitempty"`
	Identity       *vault.SessionJar     `json:"-"`
	IdentityID     string                `json:"-"`
	Mutator        *vault.RequestMutator `json:"-"`
}

// RaceSlotOutcome captures one concurrent slot's timing and denoised body hash.
type RaceSlotOutcome struct {
	Slot           int    `json:"slot"`
	StatusCode     int    `json:"status_code"`
	BodyBytes      int    `json:"body_bytes"`
	BodySHA256     string `json:"body_sha256,omitempty"`
	BodyPreview    string `json:"body_preview,omitempty"`
	TTFBMs         int64  `json:"ttfb_ms"`
	Error          string `json:"error,omitempty"`
}

// RaceProbeResult summarizes synchronization mode, response clustering, and
// divergence indicators (denoised against volatile response headers).
type RaceProbeResult struct {
	SyncMode            string            `json:"sync_mode"` // http1_last_byte_barrier | http2_single_conn_barrier
	Concurrency         int               `json:"concurrency"`
	ReleaseSpreadUs     int64             `json:"release_spread_us"`
	StatusHistogram     map[string]int    `json:"status_histogram"`
	BodyDigestHistogram map[string]int    `json:"body_digest_histogram"`
	SuccessCount2xx     int               `json:"success_count_2xx"`
	DistinctBodyDigests int               `json:"distinct_body_digests"`
	ResponsesDiverged   bool              `json:"responses_diverged"`
	Slots               []RaceSlotOutcome `json:"slots"`
}

type racePreparedReq struct {
	url     *url.URL
	headers http.Header
	body    []byte
	wire    []byte
}

// RunRaceProbe executes a true synchronized race burst:
// - HTTP/1.1: pre-connects all N TCP(+TLS) sockets, writes all request bytes
//   EXCEPT the final byte, waits at a ready barrier, then flushes the final
//   byte simultaneously across all N sockets.
// - HTTP/2 (when PreferHTTP2 && HTTPS): establishes a single shared HTTP/2 TLS
//   connection and releases all N concurrent streams simultaneously at the barrier.
func RunRaceProbe(ctx context.Context, spec RaceProbeSpec) (*RaceProbeResult, error) {
	u, err := url.Parse(strings.TrimSpace(spec.URL))
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid race probe URL %q", spec.URL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	n := spec.Concurrency
	if n < RaceProbeMinConcurrency {
		n = RaceProbeMinConcurrency
	}
	if n > RaceProbeMaxConcurrency {
		n = RaceProbeMaxConcurrency
	}
	timeout := time.Duration(spec.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodPost
	}

	// Build per-slot prepared requests BEFORE opening sockets or entering barrier.
	prepared := make([]racePreparedReq, n)
	var sharedURL *url.URL
	var sharedHdr http.Header
	var sharedBody []byte

	for i := range n {
		if i == 0 || spec.PerSlotMutator {
			uCopy := *u
			hdr := make(http.Header, len(spec.Headers)+4)
			for k, v := range spec.Headers {
				hdr.Set(k, v)
			}
			bodyBytes := []byte(spec.Body)
			if spec.Identity != nil {
				spec.Identity.ApplyToHeaders(&uCopy, hdr, spec.IdentityID, time.Now())
			}
			if spec.Mutator != nil {
				mReq := &vault.MutableHTTPRequest{Method: method, URL: &uCopy, Headers: hdr, Body: bodyBytes}
				if _, merr := spec.Mutator.Apply(ctx, mReq, time.Now()); merr != nil {
					return nil, fmt.Errorf("slot %d mutator failed: %w", i, merr)
				}
				bodyBytes = mReq.Body
			}
			if i == 0 {
				sharedURL, sharedHdr, sharedBody = &uCopy, hdr.Clone(), append([]byte(nil), bodyBytes...)
			}
			prepared[i] = racePreparedReq{
				url:     &uCopy,
				headers: hdr,
				body:    bodyBytes,
				wire:    buildRawHTTP1Wire(method, &uCopy, hdr, bodyBytes),
			}
		} else {
			uCopy := *sharedURL
			prepared[i] = racePreparedReq{
				url:     &uCopy,
				headers: sharedHdr.Clone(),
				body:    append([]byte(nil), sharedBody...),
				wire:    buildRawHTTP1Wire(method, &uCopy, sharedHdr, sharedBody),
			}
		}
	}

	// Try HTTP/2 single-connection multiplexed burst when requested on HTTPS.
	if spec.PreferHTTP2 && strings.EqualFold(u.Scheme, "https") {
		if h2Res, ok := tryRunHTTP2Race(ctx, method, prepared, timeout); ok {
			return h2Res, nil
		}
	}

	// HTTP/1.1 pre-connected TCP/TLS + last-byte simultaneous release barrier.
	slots := make([]RaceSlotOutcome, n)
	readyCh := make(chan struct{}, n)
	releaseCh := make(chan struct{})
	var (
		wg        sync.WaitGroup
		spreadMu  sync.Mutex
		minRel    time.Time
		maxRel    time.Time
	)

	for i := range n {
		wg.Add(1)
		go func(idx int, pr racePreparedReq) {
			defer wg.Done()
			conn, derr := dialRaceSocket(ctx, pr.url, timeout)
			if derr != nil {
				readyCh <- struct{}{}
				<-releaseCh
				slots[idx] = RaceSlotOutcome{Slot: idx, Error: "dial: " + derr.Error()}
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(timeout))

			if len(pr.wire) < 2 {
				readyCh <- struct{}{}
				<-releaseCh
				slots[idx] = RaceSlotOutcome{Slot: idx, Error: "empty HTTP wire payload"}
				return
			}
			// Pre-send all bytes EXCEPT the final byte before the barrier!
			prefix := pr.wire[:len(pr.wire)-1]
			lastByte := pr.wire[len(pr.wire)-1:]
			if _, werr := conn.Write(prefix); werr != nil {
				readyCh <- struct{}{}
				<-releaseCh
				slots[idx] = RaceSlotOutcome{Slot: idx, Error: "pre-write: " + werr.Error()}
				return
			}

			// Signal ready and wait for simultaneous release.
			readyCh <- struct{}{}
			<-releaseCh

			relTime := time.Now()
			spreadMu.Lock()
			if minRel.IsZero() || relTime.Before(minRel) {
				minRel = relTime
			}
			if relTime.After(maxRel) {
				maxRel = relTime
			}
			spreadMu.Unlock()

			if _, werr := conn.Write(lastByte); werr != nil {
				slots[idx] = RaceSlotOutcome{Slot: idx, Error: "release-write: " + werr.Error()}
				return
			}
			slots[idx] = readRaceHTTP1Response(idx, conn, relTime)
		}(i, prepared[i])
	}

	// Wait until all N sockets are pre-connected and pre-loaded, then release all at once.
	for range n {
		<-readyCh
	}
	close(releaseCh)
	wg.Wait()

	var spreadUs int64
	if !minRel.IsZero() && !maxRel.IsZero() {
		spreadUs = maxRel.Sub(minRel).Microseconds()
	}
	return summarizeRaceProbe("http1_last_byte_barrier", n, spreadUs, slots), nil
}

func tryRunHTTP2Race(ctx context.Context, method string, prepared []racePreparedReq, timeout time.Duration) (*RaceProbeResult, bool) {
	u := prepared[0].url
	hostPort := u.Host
	if u.Port() == "" {
		hostPort = net.JoinHostPort(u.Hostname(), "443")
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: min(timeout, 10*time.Second)},
		Config: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         u.Hostname(),
			NextProtos:         []string{http2.NextProtoTLS},
		},
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, false
	}
	tlsConn, ok := rawConn.(*tls.Conn)
	if !ok || tlsConn.ConnectionState().NegotiatedProtocol != http2.NextProtoTLS {
		_ = rawConn.Close()
		return nil, false
	}
	h2t := &http2.Transport{}
	cc, err := h2t.NewClientConn(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, false
	}
	defer cc.Close()

	n := len(prepared)
	slots := make([]RaceSlotOutcome, n)
	readyCh := make(chan struct{}, n)
	releaseCh := make(chan struct{})
	var (
		wg       sync.WaitGroup
		spreadMu sync.Mutex
		minRel   time.Time
		maxRel   time.Time
	)
	for i := range n {
		wg.Add(1)
		go func(idx int, pr racePreparedReq) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			req, rerr := http.NewRequestWithContext(reqCtx, method, pr.url.String(), bytes.NewReader(pr.body))
			if rerr != nil {
				readyCh <- struct{}{}
				<-releaseCh
				slots[idx] = RaceSlotOutcome{Slot: idx, Error: rerr.Error()}
				return
			}
			req.Header = pr.headers.Clone()
			readyCh <- struct{}{}
			<-releaseCh

			relTime := time.Now()
			spreadMu.Lock()
			if minRel.IsZero() || relTime.Before(minRel) {
				minRel = relTime
			}
			if relTime.After(maxRel) {
				maxRel = relTime
			}
			spreadMu.Unlock()

			resp, derr := cc.RoundTrip(req)
			if derr != nil {
				slots[idx] = RaceSlotOutcome{Slot: idx, Error: derr.Error()}
				return
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, raceProbeMaxBodyBytes))
			_ = resp.Body.Close()
			if readErr != nil {
				slots[idx] = RaceSlotOutcome{Slot: idx, StatusCode: resp.StatusCode, Error: readErr.Error()}
				return
			}
			slots[idx] = buildRaceSlotOutcome(idx, resp.StatusCode, body, time.Since(relTime))
		}(i, prepared[i])
	}
	for range n {
		<-readyCh
	}
	close(releaseCh)
	wg.Wait()

	var spreadUs int64
	if !minRel.IsZero() && !maxRel.IsZero() {
		spreadUs = maxRel.Sub(minRel).Microseconds()
	}
	return summarizeRaceProbe("http2_single_conn_barrier", n, spreadUs, slots), true
}

func dialRaceSocket(ctx context.Context, u *url.URL, timeout time.Duration) (net.Conn, error) {
	hostPort := u.Host
	if u.Port() == "" {
		if strings.EqualFold(u.Scheme, "https") {
			hostPort = net.JoinHostPort(u.Hostname(), "443")
		} else {
			hostPort = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	d := &net.Dialer{Timeout: min(timeout, 10*time.Second)}
	conn, err := d.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if strings.EqualFold(u.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         u.Hostname(),
			NextProtos:         []string{"http/1.1"},
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return conn, nil
}

func buildRawHTTP1Wire(method string, u *url.URL, hdr http.Header, body []byte) []byte {
	var buf bytes.Buffer
	uri := u.RequestURI()
	if uri == "" {
		uri = "/"
	}
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\n", method, uri)
	fmt.Fprintf(&buf, "Host: %s\r\n", u.Host)
	for k, vals := range hdr {
		low := strings.ToLower(k)
		if low == "host" || low == "content-length" || low == "connection" {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
		}
	}
	if len(body) > 0 || (method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions) {
		fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	}
	buf.WriteString("Connection: close\r\n\r\n")
	buf.Write(body)
	return buf.Bytes()
}

func readRaceHTTP1Response(slot int, conn net.Conn, start time.Time) RaceSlotOutcome {
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return RaceSlotOutcome{Slot: slot, Error: "read-resp: " + err.Error()}
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, raceProbeMaxBodyBytes))
	_ = resp.Body.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return RaceSlotOutcome{Slot: slot, StatusCode: resp.StatusCode, Error: readErr.Error()}
	}
	return buildRaceSlotOutcome(slot, resp.StatusCode, body, time.Since(start))
}

func buildRaceSlotOutcome(slot, status int, body []byte, elapsed time.Duration) RaceSlotOutcome {
	// Hash ONLY the trimmed body (NOT volatile HTTP headers like Date / Set-Cookie / X-Request-Id).
	sum := sha256.Sum256(bytes.TrimSpace(body))
	preview := string(body)
	if len(preview) > 240 {
		preview = preview[:240] + "…"
	}
	return RaceSlotOutcome{
		Slot:        slot,
		StatusCode:  status,
		BodyBytes:   len(body),
		BodySHA256:  hex.EncodeToString(sum[:8]),
		BodyPreview: strings.TrimSpace(preview),
		TTFBMs:      elapsed.Milliseconds(),
	}
}

func summarizeRaceProbe(syncMode string, n int, spreadUs int64, slots []RaceSlotOutcome) *RaceProbeResult {
	statusHist := make(map[string]int)
	digestHist := make(map[string]int)
	ok2xx := 0
	for _, s := range slots {
		if s.Error != "" {
			statusHist["error"]++
			continue
		}
		statusHist[strconv.Itoa(s.StatusCode)]++
		if s.StatusCode >= 200 && s.StatusCode < 300 {
			ok2xx++
		}
		if s.BodySHA256 != "" {
			digestHist[s.BodySHA256]++
		}
	}
	return &RaceProbeResult{
		SyncMode:            syncMode,
		Concurrency:         n,
		ReleaseSpreadUs:     spreadUs,
		StatusHistogram:     statusHist,
		BodyDigestHistogram: digestHist,
		SuccessCount2xx:     ok2xx,
		DistinctBodyDigests: len(digestHist),
		ResponsesDiverged:   len(statusHist) > 1 || len(digestHist) > 1,
		Slots:               slots,
	}
}
