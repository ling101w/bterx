package traffic

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestProbeProtocolStreamWebSocketAndSSE(t *testing.T) {
	// 1. WebSocket echo server.
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		mt, msg, err := c.ReadMessage()
		if err != nil {
			return
		}
		_ = c.WriteMessage(mt, []byte("echo:"+string(msg)))
		_ = c.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"))
	}))
	defer wsSrv.Close()

	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	wsRes, err := ProbeProtocolStream(context.Background(), StreamProbeRequest{
		Protocol:     "ws",
		URL:          wsURL,
		SendMessages: []string{"hello-ws"},
		MaxFrames:    4,
	})
	if err != nil {
		t.Fatalf("ProbeProtocolStream WS: %v", err)
	}
	if wsRes.HandshakeStatus != 101 || len(wsRes.Frames) < 2 || wsRes.Frames[1].Payload != "echo:hello-ws" {
		t.Fatalf("unexpected WS result: %+v", wsRes)
	}

	// 2. SSE stream with Last-Event-ID replay detection.
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "id: ev-1\nevent: update\ndata: first\n\n")
		fmt.Fprintf(w, "id: ev-2\nevent: update\ndata: second\n\n")
	}))
	defer sseSrv.Close()

	sseRes, err := ProbeProtocolStream(context.Background(), StreamProbeRequest{
		Protocol:    "sse",
		URL:         sseSrv.URL,
		LastEventID: "ev-1",
		MaxFrames:   4,
	})
	if err != nil {
		t.Fatalf("ProbeProtocolStream SSE: %v", err)
	}
	if len(sseRes.Frames) != 2 || !sseRes.Frames[0].Replayed || sseRes.Frames[1].Replayed || sseRes.LastEventID != "ev-2" {
		t.Fatalf("unexpected SSE result: %+v", sseRes)
	}
}
