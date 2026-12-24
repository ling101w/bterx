package oast

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	maxRawCallbackBytes = 256 * 1024
	maxEventsPerAlloc   = 200
)

// Allocation represents one issued OAST correlation token bound to a task.
type Allocation struct {
	ID                string            `json:"id"`
	TaskID            int64             `json:"task_id"`
	Token             string            `json:"token"`
	HMACSignature     string            `json:"hmac_signature"`
	HTTPURL           string            `json:"http_url,omitempty"`
	DNSName           string            `json:"dns_name,omitempty"`
	TriggerExchangeID string            `json:"trigger_exchange_id,omitempty"`
	Correlation       map[string]string `json:"correlation,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
	ExpiresAt         time.Time         `json:"expires_at"`
}

// CallbackEvent is an immutable observed OOB interaction correlated to a token.
type CallbackEvent struct {
	Seq          int64     `json:"seq"`
	AllocationID string    `json:"allocation_id"`
	TaskID       int64     `json:"task_id"`
	Token        string    `json:"token"`
	Protocol     string    `json:"protocol"` // http | dns | external
	RemoteAddr   string    `json:"remote_addr"`
	Summary      string    `json:"summary"`
	RawWire      string    `json:"raw_wire,omitempty"`
	ReceivedAt   time.Time `json:"received_at"`
	Late         bool      `json:"late,omitempty"`
}

// Config controls optional local HTTP/DNS receivers and external base URLs.
type Config struct {
	HTTPListenAddr  string // e.g. "127.0.0.1:0" or ":8880"
	PublicHTTPBase  string // e.g. "http://oast.example.com:8880" (defaults to http://<boundAddr>)
	DNSListenAddr   string // e.g. "127.0.0.1:0" or ":5353"
	DNSBaseDomain   string // e.g. "oast.example.com" (defaults to "oast.local")
	DNSAnswerIP     string // IPv4 returned for A queries (defaults to "127.0.0.1")
	ExternalBaseURL string // optional external webhook/interactsh base URL
	HMACKey         []byte // optional; random 32-byte key generated if empty
}

// Manager runs lightweight embedded HTTP and DNS OAST listeners and manages
// correlation tokens, HMAC verification, and bounded event polling.
type Manager struct {
	cfg     Config
	hmacKey []byte

	mu          sync.RWMutex
	seq         int64
	byToken     map[string]*Allocation
	eventsByTok map[string][]CallbackEvent

	httpLn     net.Listener
	httpAddr   string
	dnsServer  *dns.Server
	dnsAddr    string
	closeOnce  sync.Once
	closed     chan struct{}
	wg         sync.WaitGroup
}

// NewManager creates an OAST Manager (call StartHTTP / StartDNS as desired).
func NewManager(cfg Config) *Manager {
	key := append([]byte(nil), cfg.HMACKey...)
	if len(key) == 0 {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	if strings.TrimSpace(cfg.DNSBaseDomain) == "" {
		cfg.DNSBaseDomain = "oast.local"
	}
	if strings.TrimSpace(cfg.DNSAnswerIP) == "" {
		cfg.DNSAnswerIP = "127.0.0.1"
	}
	return &Manager{
		cfg:         cfg,
		hmacKey:     key,
		byToken:     make(map[string]*Allocation),
		eventsByTok: make(map[string][]CallbackEvent),
		closed:      make(chan struct{}),
	}
}

// StartHTTP starts the embedded raw HTTP/1.x callback listener.
func (m *Manager) StartHTTP(addr string) (string, error) {
	if addr == "" {
		addr = m.cfg.HTTPListenAddr
	}
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("oast http listen %s: %w", addr, err)
	}
	m.mu.Lock()
	m.httpLn = ln
	m.httpAddr = ln.Addr().String()
	m.mu.Unlock()

	m.wg.Add(1)
	go m.serveHTTP(ln)
	return m.httpAddr, nil
}

// StartDNS starts the embedded UDP DNS callback listener using github.com/miekg/dns.
func (m *Manager) StartDNS(addr string) (string, error) {
	if addr == "" {
		addr = m.cfg.DNSListenAddr
	}
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return "", fmt.Errorf("oast dns listen %s: %w", addr, err)
	}
	bound := pc.LocalAddr().String()
	mux := dns.NewServeMux()
	mux.HandleFunc(".", m.handleDNS)
	srv := &dns.Server{
		PacketConn: pc,
		Handler:    mux,
	}
	m.mu.Lock()
	m.dnsServer = srv
	m.dnsAddr = bound
	m.mu.Unlock()

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		_ = srv.ActivateAndServe()
	}()
	return bound, nil
}

// HTTPAddr returns the active HTTP listener host:port (empty if not started).
func (m *Manager) HTTPAddr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.httpAddr
}

// DNSAddr returns the active DNS listener host:port (empty if not started).
func (m *Manager) DNSAddr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.dnsAddr
}

// Close gracefully shuts down HTTP and DNS listeners and waits for active handlers.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		close(m.closed)
		m.mu.RLock()
		httpLn := m.httpLn
		dnsSrv := m.dnsServer
		m.mu.RUnlock()
		if httpLn != nil {
			_ = httpLn.Close()
		}
		if dnsSrv != nil {
			_ = dnsSrv.Shutdown()
		}
		m.wg.Wait()
	})
}

// Allocate issues a fresh 32-hex correlation token with HMAC signature and TTL.
func (m *Manager) Allocate(taskID int64, ttl time.Duration, triggerExchangeID string, correlation map[string]string) *Allocation {
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	token := hex.EncodeToString(raw[:])
	allocID := "oast-" + token[:16]
	now := time.Now().UTC()

	sig := m.sign(taskID, allocID, token)
	m.mu.RLock()
	httpAddr := m.httpAddr
	m.mu.RUnlock()

	httpBase := strings.TrimRight(strings.TrimSpace(m.cfg.PublicHTTPBase), "/")
	if httpBase == "" && strings.TrimSpace(m.cfg.ExternalBaseURL) != "" {
		httpBase = strings.TrimRight(strings.TrimSpace(m.cfg.ExternalBaseURL), "/")
	}
	if httpBase == "" && httpAddr != "" {
		httpBase = "http://" + httpAddr
	}
	httpURL := ""
	if httpBase != "" {
		httpURL = httpBase + "/" + token
	}
	dnsBase := strings.Trim(strings.TrimSpace(m.cfg.DNSBaseDomain), ".")
	dnsName := token + "." + dnsBase

	corrCopy := make(map[string]string, len(correlation))
	for k, v := range correlation {
		corrCopy[k] = v
	}

	alloc := &Allocation{
		ID:                allocID,
		TaskID:            taskID,
		Token:             token,
		HMACSignature:     sig,
		HTTPURL:           httpURL,
		DNSName:           dnsName,
		TriggerExchangeID: strings.TrimSpace(triggerExchangeID),
		Correlation:       corrCopy,
		CreatedAt:         now,
		ExpiresAt:         now.Add(ttl),
	}
	m.mu.Lock()
	m.byToken[token] = alloc
	m.mu.Unlock()
	return alloc
}

// VerifyHMAC validates an external webhook signature against an Allocation.
func (m *Manager) VerifyHMAC(token, signature string) bool {
	m.mu.RLock()
	alloc := m.byToken[strings.ToLower(strings.TrimSpace(token))]
	m.mu.RUnlock()
	if alloc == nil {
		return false
	}
	return hmac.Equal([]byte(alloc.HMACSignature), []byte(strings.TrimSpace(signature)))
}

// IngestExternalCallback records an external OAST/webhook callback (optionally
// requiring HMAC verification).
func (m *Manager) IngestExternalCallback(token, remoteAddr, protocol, summary, rawWire, signature string, requireHMAC bool) (*CallbackEvent, error) {
	token = strings.ToLower(strings.TrimSpace(token))
	if requireHMAC && !m.VerifyHMAC(token, signature) {
		return nil, errors.New("invalid OAST HMAC signature")
	}
	if protocol == "" {
		protocol = "external"
	}
	ev, ok := m.recordCallback(token, protocol, remoteAddr, summary, rawWire)
	if !ok {
		return nil, fmt.Errorf("unknown OAST token %q", token)
	}
	return &ev, nil
}

// Events returns all captured callbacks for token (with optional afterSeq cursor).
func (m *Manager) Events(token string, afterSeq int64) []CallbackEvent {
	token = strings.ToLower(strings.TrimSpace(token))
	m.mu.RLock()
	defer m.mu.RUnlock()
	list := m.eventsByTok[token]
	out := make([]CallbackEvent, 0, len(list))
	for _, ev := range list {
		if ev.Seq > afterSeq {
			out = append(out, ev)
		}
	}
	return out
}

// Poll waits up to waitDuration for at least one callback with seq > afterSeq.
func (m *Manager) Poll(ctx context.Context, token string, afterSeq int64, waitDuration time.Duration) []CallbackEvent {
	if evs := m.Events(token, afterSeq); len(evs) > 0 || waitDuration <= 0 {
		return evs
	}
	deadline := time.NewTimer(waitDuration)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return m.Events(token, afterSeq)
		case <-m.closed:
			return m.Events(token, afterSeq)
		case <-deadline.C:
			return m.Events(token, afterSeq)
		case <-ticker.C:
			if evs := m.Events(token, afterSeq); len(evs) > 0 {
				return evs
			}
		}
	}
}

func (m *Manager) sign(taskID int64, allocID, token string) string {
	mac := hmac.New(sha256.New, m.hmacKey)
	_, _ = fmt.Fprintf(mac, "%d:%s:%s", taskID, allocID, token)
	return hex.EncodeToString(mac.Sum(nil))
}

func (m *Manager) recordCallback(token, protocol, remoteAddr, summary, rawWire string) (CallbackEvent, bool) {
	token = strings.ToLower(strings.TrimSpace(token))
	now := time.Now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	alloc := m.byToken[token]
	if alloc == nil {
		return CallbackEvent{}, false
	}
	m.seq++
	ev := CallbackEvent{
		Seq:          m.seq,
		AllocationID: alloc.ID,
		TaskID:       alloc.TaskID,
		Token:        token,
		Protocol:     protocol,
		RemoteAddr:   remoteAddr,
		Summary:      summary,
		RawWire:      rawWire,
		ReceivedAt:   now,
		Late:         now.After(alloc.ExpiresAt),
	}
	list := m.eventsByTok[token]
	if len(list) >= maxEventsPerAlloc {
		list = list[1:]
	}
	m.eventsByTok[token] = append(list, ev)
	return ev, true
}

func (m *Manager) serveHTTP(ln net.Listener) {
	defer m.wg.Done()
	sem := make(chan struct{}, 64)
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-m.closed:
				return
			default:
				return
			}
		}
		select {
		case sem <- struct{}{}:
			m.wg.Add(1)
			go func(c net.Conn) {
				defer m.wg.Done()
				defer func() { <-sem }()
				m.handleHTTPConn(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (m *Manager) handleHTTPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))

	var wireBuf bytes.Buffer
	tee := io.TeeReader(io.LimitReader(conn, maxRawCallbackBytes), &wireBuf)
	br := bufio.NewReader(tee)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, maxRawCallbackBytes))
		_ = req.Body.Close()
	}

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if req.URL.Path == "/health" {
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
		return
	}

	token := extractTokenFromHTTP(req)
	if token != "" {
		summary := fmt.Sprintf("HTTP %s %s (Host=%s)", req.Method, req.URL.RequestURI(), req.Host)
		m.recordCallback(token, "http", conn.RemoteAddr().String(), summary, wireBuf.String())
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
}

func extractTokenFromHTTP(req *http.Request) string {
	// 1. Check first path segment /<32-hex>...
	seg := strings.TrimPrefix(req.URL.Path, "/")
	if idx := strings.IndexByte(seg, '/'); idx > 0 {
		seg = seg[:idx]
	}
	if isHexToken(seg) {
		return strings.ToLower(seg)
	}
	// 2. Check subdomain label <32-hex>.oast.domain
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if label, _, ok := strings.Cut(host, "."); ok && isHexToken(label) {
		return strings.ToLower(label)
	}
	return ""
}

func (m *Manager) handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true

	answerIP := net.ParseIP(m.cfg.DNSAnswerIP)
	if answerIP == nil {
		answerIP = net.ParseIP("127.0.0.1")
	}
	remote := ""
	if w.RemoteAddr() != nil {
		remote = w.RemoteAddr().String()
	}

	for _, q := range r.Question {
		qname := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		qtype := dns.TypeToString[q.Qtype]
		if tok := extractTokenFromDNSName(qname); tok != "" {
			summary := fmt.Sprintf("DNS %s %s", qtype, qname)
			m.recordCallback(tok, "dns", remote, summary, r.String())
		}
		if q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   answerIP.To4(),
			})
		}
	}
	_ = w.WriteMsg(resp)
}

func extractTokenFromDNSName(qname string) string {
	for _, label := range strings.Split(qname, ".") {
		if isHexToken(label) {
			return strings.ToLower(label)
		}
	}
	return ""
}

func isHexToken(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
