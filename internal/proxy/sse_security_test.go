package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Askeban/veilgate-secure-gateway/internal/config"
	"github.com/Askeban/veilgate-secure-gateway/internal/policy"
	"github.com/Askeban/veilgate-secure-gateway/internal/scanner"
)

func TestProxy_SSE_EnforcesRBACAndInputDLP(t *testing.T) {
	upstreamCalled := false
	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.Write([]byte(`{"jsonrpc":"2.0","result":"ok","id":1}`))
	}))
	defer mockUpstream.Close()

	cfg := &config.Config{
		Upstreams: []config.UpstreamConfig{
			{ID: "fs", BaseURL: mockUpstream.URL},
		},
	}
	pol := &policy.LocalPolicy{
		Bindings: map[string]map[string]string{
			"api_keys": {
				"sk-admin": "admin",
				"sk-user":  "viewer",
			},
		},
		Roles: map[string]policy.Role{
			"admin":  {AllowTools: []string{"fs_readFile", "fs_deleteFile"}},
			"viewer": {AllowTools: []string{"fs_readFile"}},
		},
	}
	sc := scanner.NewTokenScannerFromRules("")
	p := NewProxy(cfg, pol, sc, nil)

	t.Run("Unauthenticated SSE tool call is denied", func(t *testing.T) {
		ch := make(chan []byte, 4)
		p.sessions.Store("unauth-sess", SessionState{Chan: ch})

		reqBody := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"fs_deleteFile"},"id":1}`
		r := httptest.NewRequest("POST", "/message?sessionId=unauth-sess", strings.NewReader(reqBody))
		w := httptest.NewRecorder()
		p.HandleSSEMessage(w, r)

		select {
		case msg := <-ch:
			var resp JSONRPCResp
			if err := json.Unmarshal(msg, &resp); err != nil {
				t.Fatalf("unmarshal error: %v", err)
			}
			if resp.Error == nil || resp.Error.Code != -32001 {
				t.Fatalf("expected -32001 policy denial, got: %s", string(msg))
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for SSE denial")
		}
		if upstreamCalled {
			t.Fatal("upstream must not be called when RBAC denies")
		}
	})

	t.Run("Authorized SSE tool call with malicious input is blocked by DLP", func(t *testing.T) {
		ch := make(chan []byte, 4)
		p.sessions.Store("dlp-in-sess", SessionState{Chan: ch})

		reqBody := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"fs_readFile","arguments":{"path":"rm -rf /"}},"id":2}`
		r := httptest.NewRequest("POST", "/message?sessionId=dlp-in-sess", strings.NewReader(reqBody))
		r.Header.Set("X-API-Key", "sk-admin")
		w := httptest.NewRecorder()
		p.HandleSSEMessage(w, r)

		select {
		case msg := <-ch:
			var resp JSONRPCResp
			if err := json.Unmarshal(msg, &resp); err != nil {
				t.Fatalf("unmarshal error: %v", err)
			}
			if resp.Error == nil || resp.Error.Code != -32003 {
				t.Fatalf("expected -32003 DLP security block, got: %s", string(msg))
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for SSE DLP block")
		}
		if upstreamCalled {
			t.Fatal("upstream must not be called when input DLP blocks")
		}
	})
}

func TestProxy_ConcurrentReloadAndRequest(t *testing.T) {
	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"jsonrpc":"2.0","result":"ok","id":1}`))
	}))
	defer mockUpstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{
			RateLimit: config.RateLimitConfig{DefaultRPS: 1000, DefaultBurst: 1000},
		},
		Upstreams: []config.UpstreamConfig{
			{ID: "demo", BaseURL: mockUpstream.URL},
		},
	}
	p := NewProxy(cfg, &MockPolicy{}, &MockScanner{}, nil)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				r := httptest.NewRequest("POST", "/mcp/demo", strings.NewReader(`{"jsonrpc":"2.0","method":"echo.call","id":1}`))
				w := httptest.NewRecorder()
				p.HandleRequest(w, r)
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				p.ReloadConfig(cfg)
			}
		}()
	}
	wg.Wait()
}
