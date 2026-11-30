package agent

// tempmail_test.go：temp_email 全链路走 httptest 假 mail.tm（不连真网）——建号、收信、
// 读信截断、销号、401 重取 token、429 限流、服务不可达。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// mailStub 是一个最小 mail.tm 兼容服务：单账号、单 token，可手动让 token 失效或返回 429。
type mailStub struct {
	mu        sync.Mutex
	address   string
	password  string
	token     string
	issued    int
	rateLimit bool
	deleted   bool
	msgs      []map[string]any
}

func (s *mailStub) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		writeJSON := func(code int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(v)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/domains":
			if s.rateLimit {
				w.Header().Set("Retry-After", "7")
				writeJSON(http.StatusTooManyRequests, map[string]any{"message": "Too many requests"})
				return
			}
			writeJSON(http.StatusOK, map[string]any{
				"hydra:member": []map[string]any{
					{"domain": "stub.test", "isActive": true},
					{"domain": "off.test", "isActive": false},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/accounts":
			var in struct {
				Address  string `json:"address"`
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !strings.Contains(in.Address, "@") {
				writeJSON(http.StatusUnprocessableEntity, map[string]any{"message": "invalid address"})
				return
			}
			s.address, s.password = in.Address, in.Password
			writeJSON(http.StatusCreated, map[string]any{"id": "mb-1", "address": in.Address})
		case r.Method == http.MethodPost && r.URL.Path == "/token":
			var in struct {
				Address  string `json:"address"`
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Address != s.address || in.Password == "" {
				writeJSON(http.StatusUnauthorized, map[string]any{"message": "bad credentials"})
				return
			}
			s.issued++
			s.token = "tok-" + strings.Repeat("x", s.issued)
			writeJSON(http.StatusOK, map[string]any{"token": s.token})
		case r.Method == http.MethodGet && r.URL.Path == "/messages":
			if !s.authed(r) {
				writeJSON(http.StatusUnauthorized, map[string]any{"message": "expired token"})
				return
			}
			writeJSON(http.StatusOK, map[string]any{"hydra:member": s.msgs})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/messages/"):
			if !s.authed(r) {
				writeJSON(http.StatusUnauthorized, map[string]any{"message": "expired token"})
				return
			}
			id := strings.TrimPrefix(r.URL.Path, "/messages/")
			for _, m := range s.msgs {
				if m["id"] == id {
					writeJSON(http.StatusOK, m)
					return
				}
			}
			writeJSON(http.StatusNotFound, map[string]any{"message": "no message"})
		case r.Method == http.MethodDelete && r.URL.Path == "/me":
			if !s.authed(r) {
				writeJSON(http.StatusUnauthorized, map[string]any{"message": "expired token"})
				return
			}
			s.deleted = true
			w.WriteHeader(http.StatusNoContent)
		default:
			writeJSON(http.StatusNotFound, map[string]any{"message": "no route " + r.URL.Path})
		}
	})
}

func (s *mailStub) authed(r *http.Request) bool {
	return s.token != "" && r.Header.Get("Authorization") == "Bearer "+s.token
}

// expireToken 让服务端只认旧 token（下一次授权请求 401，逼客户端重取）。
func (s *mailStub) expireToken() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token = "stale"
}

func newMailStub(t *testing.T) (*mailStub, *httptest.Server) {
	t.Helper()
	stub := &mailStub{}
	srv := httptest.NewServer(stub.handler())
	t.Cleanup(srv.Close)
	return stub, srv
}

// setupTempMail 把环境指向假服务并清空登记表（用例之间零串味）。
func setupTempMail(t *testing.T) *mailStub {
	t.Helper()
	stub, srv := newMailStub(t)
	t.Setenv("ARTEX_TEMPMAIL_BASE", srv.URL)
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "none.json"))
	resetTempMailboxesForTest()
	t.Cleanup(resetTempMailboxesForTest)
	return stub
}

func callTempMail(t *testing.T, body string) actool.Result {
	t.Helper()
	res, err := NewToolSet(nil, "").tempEmailTool().Call(context.Background(), json.RawMessage(body), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	return res
}

func decodeJSON(t *testing.T, res actool.Result) map[string]any {
	t.Helper()
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON (%v): %s", err, res.Flatten())
	}
	return out
}

// 建号 → 地址来自可用域名、mailbox_id 有值、登记表里留了口令但回执不泄露口令。
func TestTempMailCreate(t *testing.T) {
	setupTempMail(t)
	out := decodeJSON(t, callTempMail(t, `{"action":"create"}`))
	addr, _ := out["address"].(string)
	if !strings.HasSuffix(addr, "@stub.test") {
		t.Fatalf("address = %q, want @stub.test 后缀（off.test 是 isActive=false，不该选）", addr)
	}
	if local := strings.SplitN(addr, "@", 2)[0]; len(local) < 8 {
		t.Fatalf("local part = %q, 太短（要随机，不能固定）", local)
	}
	if out["mailbox_id"] != "mb-1" {
		t.Fatalf("mailbox_id = %v", out["mailbox_id"])
	}
	if _, leaked := out["password"]; leaked {
		t.Fatal("回执不该带口令（口令由服务端留存）")
	}
	boxes := sortedBoxes()
	if len(boxes) != 1 || boxes[0].Password == "" || boxes[0].Token == "" {
		t.Fatalf("登记表 = %+v, want 一条带口令与 token 的记录", boxes)
	}
}

// 收信列表带 id/发件人/主题/时间，且不拉正文。
func TestTempMailInbox(t *testing.T) {
	stub := setupTempMail(t)
	decodeJSON(t, callTempMail(t, `{"action":"create"}`))
	stub.mu.Lock()
	stub.msgs = []map[string]any{{
		"id": "m-1", "subject": "激活你的账号", "createdAt": "2026-01-01T00:00:00Z",
		"from": map[string]any{"address": "no-reply@stub.test", "name": "Stub"}, "text": "不该出现在列表里",
	}}
	stub.mu.Unlock()

	out := decodeJSON(t, callTempMail(t, `{"action":"inbox"}`))
	msgs, _ := out["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("messages = %v, want 1 条", out["messages"])
	}
	line, _ := msgs[0].(string)
	for _, want := range []string{"id=m-1", "no-reply@stub.test", "激活你的账号"} {
		if !strings.Contains(line, want) {
			t.Errorf("列表行 %q 缺 %q", line, want)
		}
	}
	if strings.Contains(line, "不该出现在列表里") {
		t.Error("列表不该带正文")
	}
}

// 读信回纯文本正文，超长按 rune 截断并注明。
func TestTempMailReadTruncates(t *testing.T) {
	stub := setupTempMail(t)
	decodeJSON(t, callTempMail(t, `{"action":"create"}`))
	long := strings.Repeat("中", tempMailBodyRunes+500)
	stub.mu.Lock()
	stub.msgs = []map[string]any{{"id": "m-2", "subject": "长信", "text": long, "from": map[string]any{"address": "a@stub.test"}}}
	stub.mu.Unlock()

	out := decodeJSON(t, callTempMail(t, `{"action":"read","id":"m-2"}`))
	body, _ := out["body"].(string)
	if n := len([]rune(body)); n != tempMailBodyRunes {
		t.Fatalf("body runes = %d, want %d", n, tempMailBodyRunes)
	}
	if out["truncated"] != true || !strings.Contains(out["note"].(string), "截断") {
		t.Fatalf("截断标记缺失: truncated=%v note=%v", out["truncated"], out["note"])
	}
}

// 纯 HTML 邮件也要能读出正文（去标签），不能回空。
func TestTempMailReadFallsBackToHTML(t *testing.T) {
	stub := setupTempMail(t)
	decodeJSON(t, callTempMail(t, `{"action":"create"}`))
	stub.mu.Lock()
	stub.msgs = []map[string]any{{"id": "m-3", "subject": "html", "html": []string{"<p>验证码 <b>8848</b></p>"}, "from": map[string]any{"address": "a@stub.test"}}}
	stub.mu.Unlock()

	out := decodeJSON(t, callTempMail(t, `{"action":"read","id":"m-3"}`))
	if body, _ := out["body"].(string); !strings.Contains(body, "8848") {
		t.Fatalf("body = %q, want 含 8848", body)
	}
}

// 销号后登记表清空，且真的发了 DELETE /me。
func TestTempMailDelete(t *testing.T) {
	stub := setupTempMail(t)
	decodeJSON(t, callTempMail(t, `{"action":"create"}`))
	out := decodeJSON(t, callTempMail(t, `{"action":"delete"}`))
	if out["deleted"] != true {
		t.Fatalf("deleted = %v", out["deleted"])
	}
	stub.mu.Lock()
	deleted := stub.deleted
	stub.mu.Unlock()
	if !deleted {
		t.Fatal("没有真的 DELETE /me")
	}
	if len(sortedBoxes()) != 0 {
		t.Fatal("销号后登记表未清空")
	}
	// 已销号再收信要点名 action=create 重来。
	res := callTempMail(t, `{"action":"inbox"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "create") {
		t.Fatalf("销号后 inbox = %q, want 提示先 create", res.Flatten())
	}
}

// token 失效（401）→ 自动用留存口令重取一次，收信仍然成功。
func TestTempMailRefreshesExpiredToken(t *testing.T) {
	stub := setupTempMail(t)
	decodeJSON(t, callTempMail(t, `{"action":"create"}`))
	stub.mu.Lock()
	before := stub.issued
	stub.mu.Unlock()

	stub.expireToken()
	out := decodeJSON(t, callTempMail(t, `{"action":"inbox"}`))
	if out["count"] != float64(0) {
		t.Fatalf("count = %v", out["count"])
	}
	stub.mu.Lock()
	after := stub.issued
	stub.mu.Unlock()
	if after <= before {
		t.Fatalf("token 重取次数没涨（before=%d after=%d）", before, after)
	}
}

// 限流（429）翻成可照做的文案，带 Retry-After。
func TestTempMailRateLimited(t *testing.T) {
	stub := setupTempMail(t)
	stub.mu.Lock()
	stub.rateLimit = true
	stub.mu.Unlock()
	res := callTempMail(t, `{"action":"create"}`)
	if !res.IsError {
		t.Fatal("want 错误结果")
	}
	msg := res.Flatten()
	if !strings.Contains(msg, "限流") || !strings.Contains(msg, "7 秒") {
		t.Fatalf("错误文案 = %q, want 含限流与 Retry-After 秒数", msg)
	}
}

// 服务不可达时文案要指出 base 与 ARTEX_TEMPMAIL_BASE。
func TestTempMailUnreachable(t *testing.T) {
	_, srv := newMailStub(t)
	base := srv.URL
	srv.Close()
	t.Setenv("ARTEX_TEMPMAIL_BASE", base)
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "none.json"))

	res := callTempMail(t, `{"action":"domains"}`)
	if !res.IsError {
		t.Fatal("want 错误结果")
	}
	msg := res.Flatten()
	if !strings.Contains(msg, "不可达") || !strings.Contains(msg, "ARTEX_TEMPMAIL_BASE") {
		t.Fatalf("错误文案 = %q, want 含不可达与配置项", msg)
	}
}

// 参数与状态错误：缺 action、未知 action、没建过信箱就收信、read 缺 id。
func TestTempMailArgumentErrors(t *testing.T) {
	setupTempMail(t)
	cases := map[string]string{
		`{}`:                 "缺少 action",
		`{"action":"nope"}`:  "未知 action",
		`{"action":"inbox"}`: "先 action=create",
		`{"action":"read"}`:  "先 action=create",
	}
	for body, want := range cases {
		res := callTempMail(t, body)
		if !res.IsError || !strings.Contains(res.Flatten(), want) {
			t.Errorf("%s → %q, want 含 %q", body, res.Flatten(), want)
		}
	}
	decodeJSON(t, callTempMail(t, `{"action":"create"}`))
	if res := callTempMail(t, `{"action":"read"}`); !res.IsError || !strings.Contains(res.Flatten(), "邮件 id") {
		t.Errorf("read 缺 id → %q", res.Flatten())
	}
}

// 建号后 action=domains 列可用域名（off.test 被 isActive=false 过滤掉）。
func TestTempMailDomains(t *testing.T) {
	setupTempMail(t)
	out := decodeJSON(t, callTempMail(t, `{"action":"domains"}`))
	domains, _ := out["domains"].([]any)
	if len(domains) != 1 || domains[0] != "stub.test" {
		t.Fatalf("domains = %v", out["domains"])
	}
}

// 入 seed 目录且默认绑 worker+mainagent（DB 播种据此建行，不用手绑）。
func TestTempMailSeeded(t *testing.T) {
	for _, s := range BuiltinToolSeeds() {
		if s.Key != "temp_email" {
			continue
		}
		has := map[string]bool{}
		for _, a := range s.Agents {
			has[a] = true
		}
		if !has["worker"] || !has["mainagent"] {
			t.Fatalf("temp_email agents = %v, want worker+mainagent", s.Agents)
		}
		if has["planner"] {
			t.Fatalf("temp_email 不该给 planner: %v", s.Agents)
		}
		if !strings.Contains(s.Desc, "mail.tm") {
			t.Errorf("seed 描述没写清服务: %q", s.Desc)
		}
		return
	}
	t.Fatal("temp_email 未入 seed 目录")
}

// 登记表上限：超过 cap 后最久未用的被淘汰。
func TestTempMailBoxesCapped(t *testing.T) {
	resetTempMailboxesForTest()
	t.Cleanup(resetTempMailboxesForTest)
	for i := 0; i < tempMailBoxesCap+4; i++ {
		rememberBox(&tempMailbox{ID: "id", Address: "a" + string(rune('a'+i)) + "@x.test"})
	}
	if got := len(tempMailBoxes); got != tempMailBoxesCap {
		t.Fatalf("registry = %d, want %d", got, tempMailBoxesCap)
	}
}
