package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"zhixu/vault"
	"github.com/gorilla/websocket"
)

const (
	maxStreamFrames     = 64
	maxStreamFrameBytes = 64 * 1024
)

// StreamFrame records one captured WebSocket frame or SSE event.
type StreamFrame struct {
	Direction string    `json:"direction"` // send | recv
	EventType string    `json:"event_type,omitempty"`
	EventID   string    `json:"event_id,omitempty"`
	Payload   string    `json:"payload"`
	Replayed  bool      `json:"replayed,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// StreamProbeRequest configures one bounded WebSocket or SSE capture session.
type StreamProbeRequest struct {
	Protocol       string            `json:"protocol"` // ws | sse
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers,omitempty"`
	SendMessages   []string          `json:"send_messages,omitempty"` // WS only
	LastEventID    string            `json:"last_event_id,omitempty"` // SSE reconnect resume
	MaxFrames      int               `json:"max_frames,omitempty"`    // 1..64 (default 16)
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	ProxyURL       string            `json:"-"`
	Identity       *vault.SessionJar `json:"-"`
	IdentityID     string            `json:"-"`
}

// StreamProbeResult captures handshake status, rolling frames, and disconnect gaps.
type StreamProbeResult struct {
	Protocol        string        `json:"protocol"`
	URL             string        `json:"url"`
	HandshakeStatus int           `json:"handshake_status"`
	Frames          []StreamFrame `json:"frames"`
	LastEventID     string        `json:"last_event_id,omitempty"`
	Gaps            []string      `json:"gaps,omitempty"`
}

// ProbeProtocolStream runs a bounded WebSocket or SSE session, injecting sealed
// identity credentials (redacting secrets from output) and recording frames + gaps.
func ProbeProtocolStream(ctx context.Context, req StreamProbeRequest) (*StreamProbeResult, error) {
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid stream URL %q", req.URL)
	}
	maxFrames := req.MaxFrames
	if maxFrames <= 0 {
		maxFrames = 16
	}
	if maxFrames > maxStreamFrames {
		maxFrames = maxStreamFrames
	}
	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}

	hdr := make(http.Header, len(req.Headers)+2)
	for k, v := range req.Headers {
		hdr.Set(k, v)
	}
	var secretVals []string
	if req.Identity != nil {
		inj := req.Identity.ApplyToHeaders(u, hdr, req.IdentityID, time.Now())
		secretVals = append(secretVals, inj.Values...)
	}

	switch strings.ToLower(strings.TrimSpace(req.Protocol)) {
	case "ws", "wss", "websocket":
		return probeWebSocket(ctx, u, hdr, req.SendMessages, maxFrames, timeout, req.ProxyURL, secretVals)
	case "sse", "eventsource":
		return probeSSE(ctx, u, hdr, req.LastEventID, maxFrames, timeout, req.ProxyURL, secretVals)
	default:
		return nil, fmt.Errorf("unsupported stream protocol %q (use ws or sse)", req.Protocol)
	}
}

func probeWebSocket(ctx context.Context, u *url.URL, hdr http.Header, sendMsgs []string, maxFrames int, timeout time.Duration, proxyURL string, secrets []string) (*StreamProbeResult, error) {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := websocket.Dialer{
		HandshakeTimeout: min(timeout, 10*time.Second),
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
	}
	if p := strings.TrimSpace(proxyURL); p != "" {
		if pu, perr := url.Parse(p); perr == nil && pu.Scheme != "" && pu.Host != "" {
			dialer.Proxy = http.ProxyURL(pu)
		}
	}
	conn, resp, err := dialer.DialContext(pctx, u.String(), hdr)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	if err != nil {
		return nil, fmt.Errorf("websocket dial failed (status=%d): %w", status, err)
	}
	defer conn.Close()
	conn.SetReadLimit(maxStreamFrameBytes)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))

	res := &StreamProbeResult{
		Protocol:        "ws",
		URL:             u.String(),
		HandshakeStatus: status,
	}

	for _, msg := range sendMsgs {
		if err := conn.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
			res.Gaps = append(res.Gaps, "write_error: "+err.Error())
			return res, nil
		}
		res.Frames = append(res.Frames, StreamFrame{
			Direction: "send",
			EventType: "text",
			Payload:   vault.RedactSensitiveText(msg, secrets),
			Timestamp: time.Now().UTC(),
		})
	}

	for len(res.Frames) < maxFrames {
		mt, data, rerr := conn.ReadMessage()
		if rerr != nil {
			var ce *websocket.CloseError
			if errors.As(rerr, &ce) && ce.Code == websocket.CloseNormalClosure {
				break
			}
			res.Gaps = append(res.Gaps, "disconnect: "+rerr.Error())
			break
		}
		kind := "text"
		if mt == websocket.BinaryMessage {
			kind = "binary"
		}
		res.Frames = append(res.Frames, StreamFrame{
			Direction: "recv",
			EventType: kind,
			Payload:   vault.RedactSensitiveText(string(data), secrets),
			Timestamp: time.Now().UTC(),
		})
	}
	return res, nil
}

func probeSSE(ctx context.Context, u *url.URL, hdr http.Header, lastEventID string, maxFrames int, timeout time.Duration, proxyURL string, secrets []string) (*StreamProbeResult, error) {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header = hdr.Clone()
	req.Header.Set("Accept", "text/event-stream")
	if strings.TrimSpace(lastEventID) != "" {
		req.Header.Set("Last-Event-ID", strings.TrimSpace(lastEventID))
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		IdleConnTimeout: 30 * time.Second,
	}
	defer tr.CloseIdleConnections()
	if p := strings.TrimSpace(proxyURL); p != "" {
		if pu, perr := url.Parse(p); perr == nil && pu.Scheme != "" && pu.Host != "" {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sse connect failed: %w", err)
	}
	defer resp.Body.Close()

	res := &StreamProbeResult{
		Protocol:        "sse",
		URL:             u.String(),
		HandshakeStatus: resp.StatusCode,
		LastEventID:     strings.TrimSpace(lastEventID),
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.Gaps = append(res.Gaps, fmt.Sprintf("non_2xx_handshake: HTTP %d", resp.StatusCode))
		return res, nil
	}

	seenIDs := map[string]bool{}
	if res.LastEventID != "" {
		seenIDs[res.LastEventID] = true
	}

	scanner := bufio.NewScanner(io.LimitReader(resp.Body, 4*1024*1024))
	scanner.Buffer(make([]byte, 32*1024), 256*1024)

	var (
		evType string
		evID   string
		data   []string
	)
	flush := func() {
		if len(data) == 0 && evType == "" && evID == "" {
			return
		}
		replayed := false
		if evID != "" {
			if seenIDs[evID] {
				replayed = true
			}
			seenIDs[evID] = true
			res.LastEventID = evID
		}
		if evType == "" {
			evType = "message"
		}
		res.Frames = append(res.Frames, StreamFrame{
			Direction: "recv",
			EventType: evType,
			EventID:   evID,
			Payload:   vault.RedactSensitiveText(strings.Join(data, "\n"), secrets),
			Replayed:  replayed,
			Timestamp: time.Now().UTC(),
		})
		evType, evID, data = "", "", nil
	}

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			flush()
			if len(res.Frames) >= maxFrames {
				break
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, ok := strings.Cut(line, ":")
		if !ok {
			field = line
			val = ""
		}
		val = strings.TrimPrefix(val, " ")
		switch field {
		case "event":
			evType = val
		case "id":
			evID = val
		case "data":
			data = append(data, val)
		}
	}
	if len(data) > 0 {
		res.Gaps = append(res.Gaps, "unterminated_partial_sse_frame")
		flush()
	}
	if serr := scanner.Err(); serr != nil && !errors.Is(serr, context.DeadlineExceeded) {
		res.Gaps = append(res.Gaps, "stream_read_error: "+serr.Error())
	}
	return res, nil
}
