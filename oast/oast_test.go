package oast

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestOASTLocalHTTPAndDNSListenersAndHMAC(t *testing.T) {
	mgr := NewManager(Config{
		DNSBaseDomain: "oast.example.test",
		DNSAnswerIP:   "127.0.0.1",
	})
	defer mgr.Close()

	httpAddr, err := mgr.StartHTTP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartHTTP: %v", err)
	}
	dnsAddr, err := mgr.StartDNS("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartDNS: %v", err)
	}

	alloc := mgr.Allocate(7, 5*time.Minute, "ex-1", map[string]string{"finding": "ssrf"})
	if !strings.HasPrefix(alloc.HTTPURL, "http://"+httpAddr+"/") {
		t.Fatalf("unexpected HTTPURL: %s", alloc.HTTPURL)
	}
	if !strings.HasSuffix(alloc.DNSName, ".oast.example.test") {
		t.Fatalf("unexpected DNSName: %s", alloc.DNSName)
	}
	if !mgr.VerifyHMAC(alloc.Token, alloc.HMACSignature) {
		t.Fatalf("expected valid HMAC")
	}

	// Trigger real HTTP callback.
	resp, err := http.Get(alloc.HTTPURL + "/ssrf-check?k=1")
	if err != nil {
		t.Fatalf("HTTP callback failed: %v", err)
	}
	_ = resp.Body.Close()

	// Trigger real DNS callback.
	c := new(dns.Client)
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn("sub."+alloc.DNSName), dns.TypeA)
	r, _, err := c.Exchange(msg, dnsAddr)
	if err != nil || len(r.Answer) == 0 {
		t.Fatalf("DNS callback failed: err=%v ans=%d", err, len(r.Answer))
	}

	evs := mgr.Poll(context.Background(), alloc.Token, 0, 2*time.Second)
	if len(evs) < 2 {
		t.Fatalf("expected >=2 OAST events (http + dns), got %d: %+v", len(evs), evs)
	}
	var sawHTTP, sawDNS bool
	for _, ev := range evs {
		if ev.Protocol == "http" && strings.Contains(ev.RawWire, "/ssrf-check") {
			sawHTTP = true
		}
		if ev.Protocol == "dns" && strings.Contains(ev.Summary, alloc.Token) {
			sawDNS = true
		}
		if ev.Late {
			t.Fatalf("active callback should not be marked late")
		}
	}
	if !sawHTTP || !sawDNS {
		t.Fatalf("expected both HTTP and DNS callbacks, got %+v", evs)
	}

	// Expired allocation tags callbacks as late=true.
	expired := mgr.Allocate(7, 1*time.Millisecond, "", nil)
	time.Sleep(5 * time.Millisecond)
	lateEv, err := mgr.IngestExternalCallback(expired.Token, "1.2.3.4", "external", "late ping", "raw", expired.HMACSignature, true)
	if err != nil {
		t.Fatalf("IngestExternalCallback: %v", err)
	}
	if !lateEv.Late {
		t.Fatalf("expected late=true for expired allocation")
	}
}
