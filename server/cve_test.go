package server

// CVE 接口层回归: DB 未就绪时的 503 契约、参数夹取与 host 归一。全部不碰库。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func cveTestServer() *Server { return &Server{m: &Manager{}} }

func TestCveHandlersNeedDB(t *testing.T) {
	s := cveTestServer()
	cases := []struct {
		name string
		h    http.HandlerFunc
		path string
	}{
		{"list", s.listCVEs, "/api/cve"},
		{"detail", s.getCVE, "/api/cve/CVE-2024-0001"},
		{"status", s.cveStatus, "/api/cve/status"},
		{"sync", s.cveSyncNow, "/api/cve/sync"},
		{"match", s.cveMatch, "/api/cve/match?host=example.com"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		c.h(rec, httptest.NewRequest("GET", c.path, nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: code = %d, want 503", c.name, rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] == nil {
			t.Errorf("%s: 响应应是 {\"error\":...}: %s", c.name, rec.Body.String())
		}
	}
}

func TestCveClampLimit(t *testing.T) {
	if got := cveClampLimit(0, 50); got != 50 {
		t.Errorf("0 → 默认, got %d", got)
	}
	if got := cveClampLimit(-3, 50); got != 50 {
		t.Errorf("负数 → 默认, got %d", got)
	}
	if got := cveClampLimit(999, 50); got != cveMaxLimit {
		t.Errorf("超上限 → 夹取, got %d", got)
	}
	if got := cveClampLimit(20, 50); got != 20 {
		t.Errorf("正常值应保留, got %d", got)
	}
}

func TestCveIntParam(t *testing.T) {
	q := url.Values{"limit": {"7"}, "offset": {"abc"}}
	if got := cveIntParam(q, "limit", 50); got != 7 {
		t.Errorf("limit = %d", got)
	}
	if got := cveIntParam(q, "offset", 0); got != 0 {
		t.Errorf("坏值应回落默认, got %d", got)
	}
	if got := cveIntParam(q, "missing", 42); got != 42 {
		t.Errorf("缺省 = %d", got)
	}
}

func TestCveNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"https://example.com/path?x=1": "example.com",
		"http://example.com:8080":      "example.com",
		"example.com:8443":             "example.com",
		"  Example.com  ":              "Example.com",
		"":                             "",
	}
	for in, want := range cases {
		if got := normalizeCVEHost(in); got != want {
			t.Errorf("normalizeCVEHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestCveRoutesRegistered 确认 5 条路由挂在 mux 上(DB 未就绪时是 503/401,不是 404)。
func TestCveRoutesRegistered(t *testing.T) {
	s := cveTestServer()
	h := s.Handler()
	cases := []struct{ method, path string }{
		{"GET", "/api/cve"},
		{"GET", "/api/cve/status"},
		{"GET", "/api/cve/match?host=example.com"},
		{"GET", "/api/cve/CVE-2024-0001"},
		{"POST", "/api/cve/sync"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code == http.StatusNotFound {
			t.Errorf("%s %s 未注册", c.method, c.path)
		}
	}
}
