package db

// CVE 纯函数与同步器回归: 解析、upsert SQL、DDL、匹配、httptest 上的 gzip 同步。
// 全程不碰库,也不真连网。

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const cveTestFeed = `{
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2024-0001",
        "published": "2024-01-02T03:04:05.000",
        "lastModified": "2024-02-03T04:05:06.000",
        "vulnStatus": "Analyzed",
        "descriptions": [
          {"lang": "es", "value": "descripcion"},
          {"lang": "en", "value": "Apache HTTP Server path traversal"}
        ],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [
          {"criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"},
          {"criteria": "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"}
        ]}]}],
        "references": [{"url": "https://example.test/advisory", "source": "cve@apache.org", "tags": ["Vendor Advisory"]}]
      }
    },
    {"cve": {"id": "GHSA-not-a-cve", "descriptions": [{"lang": "en", "value": "x"}]}},
    {"cve": {"id": "", "descriptions": []}}
  ]
}`

func TestCveParseFeed(t *testing.T) {
	recs, err := ParseCVEFeed(strings.NewReader(cveTestFeed))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("应只剩 1 条有效 CVE,得到 %d", len(recs))
	}
	r := recs[0]
	if r.ID != "CVE-2024-0001" {
		t.Fatalf("id = %q", r.ID)
	}
	if r.Description != "Apache HTTP Server path traversal" {
		t.Fatalf("应取英文描述,得到 %q", r.Description)
	}
	if r.CVSSScore == nil || *r.CVSSScore != 9.8 || r.CVSSSeverity != "CRITICAL" || r.CVSSVector == "" {
		t.Fatalf("CVSS 未取到: %+v", r)
	}
	if r.Published == nil || r.LastModified == nil {
		t.Fatalf("时间未解析: %+v", r)
	}
	if _, ok := r.productsSet()["apache http server"]; !ok {
		t.Fatalf("CPE 未拆出产品词: %v", r.Products)
	}
	if _, ok := r.productsSet()["http server"]; !ok {
		t.Fatalf("CPE 未拆出产品: %v", r.Products)
	}
	for _, p := range r.Products {
		if p == "" || p == "*" {
			t.Fatalf("产品词里混进空/通配: %v", r.Products)
		}
	}
	if len(r.References) != 1 || r.References[0].URL != "https://example.test/advisory" {
		t.Fatalf("references = %+v", r.References)
	}
}

// productsSet 是测试用的集合视图。
func (c CVE) productsSet() map[string]bool {
	m := map[string]bool{}
	for _, p := range c.Products {
		m[p] = true
	}
	return m
}

func TestCveParseFeedBrokenJSON(t *testing.T) {
	if _, err := ParseCVEFeed(strings.NewReader(`{"vulnerabilities":[`)); err == nil {
		t.Fatal("截断 JSON 应报错")
	}
}

func TestCveSchemaDDL(t *testing.T) {
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS cve_records",
		"CREATE TABLE IF NOT EXISTS cve_sync_state",
		"USING GIN(products)",
		"idx_cve_last_modified",
	} {
		if !strings.Contains(cveSchema, want) {
			t.Errorf("DDL 缺 %q", want)
		}
	}
	if strings.Contains(cveSchema, "DROP TABLE") {
		t.Error("DDL 不应含 DROP TABLE")
	}
}

func TestCveUpsertSQL(t *testing.T) {
	for _, want := range []string{
		"ON CONFLICT (id) DO UPDATE",
		"cvss_score    = EXCLUDED.cvss_score",
		"products      = EXCLUDED.products",
		"synced_at     = now()",
		"$9::text[]",
		"$10::jsonb",
	} {
		if !strings.Contains(cveUpsertSQL, want) {
			t.Errorf("upsert SQL 缺 %q", want)
		}
	}
	if strings.Contains(cveUpsertSQL, "DELETE") || strings.Contains(cveUpsertSQL, "TRUNCATE") {
		t.Error("upsert 不应清空既有数据")
	}
}

func TestCveListQuery(t *testing.T) {
	q, args := BuildCVEListQuery(CVEListFilter{Query: "nginx", Severity: "critical", Limit: 999, Offset: -5})
	if !strings.Contains(q, "WHERE ") || !strings.Contains(q, "ILIKE $1") {
		t.Fatalf("q 条件应进 WHERE: %s", q)
	}
	if !strings.Contains(q, "cvss_severity = $2") {
		t.Fatalf("severity 应是第二个参数: %s", q)
	}
	if !strings.HasSuffix(q, "LIMIT $3 OFFSET $4") {
		t.Fatalf("分页应在末尾: %s", q)
	}
	if len(args) != 4 || args[0] != "%nginx%" || args[1] != "CRITICAL" || args[2] != 200 || args[3] != 0 {
		t.Fatalf("args = %v", args)
	}

	// 无过滤条件时不出现 WHERE,默认分页 50。
	q2, args2 := BuildCVEListQuery(CVEListFilter{})
	if strings.Contains(q2, "WHERE") {
		t.Fatalf("无过滤不该有 WHERE: %s", q2)
	}
	if len(args2) != 2 || args2[0] != 50 {
		t.Fatalf("默认分页 args = %v", args2)
	}

	// count 查询共用条件,只换投影,且不带分页参数。
	cq, cargs := BuildCVECountQuery(CVEListFilter{Severity: "HIGH"})
	if !strings.HasPrefix(cq, "SELECT count(*) FROM cve_records") {
		t.Fatalf("count 投影不对: %s", cq)
	}
	if !strings.Contains(cq, "cvss_severity = $1") || strings.Contains(cq, "ORDER BY") {
		t.Fatalf("count SQL 不对: %s", cq)
	}
	if len(cargs) != 1 || cargs[0] != "HIGH" {
		t.Fatalf("count args = %v", cargs)
	}
}

func TestCveMatchProducts(t *testing.T) {
	cases := []struct {
		name     string
		products []string
		terms    []string
		want     bool
	}{
		{"精确", []string{"nginx"}, []string{"nginx"}, true},
		{"大小写不敏感", []string{"Apache HTTP Server"}, []string{"apache http server"}, true},
		{"下划线归一", []string{"http server"}, []string{"http_server"}, true},
		{"资产词含产品词", []string{"nginx"}, []string{"nginx 1.21.6"}, true},
		{"产品词含资产词", []string{"apache http server"}, []string{"http server"}, true},
		{"不命中", []string{"nginx"}, []string{"tomcat"}, false},
		{"单字符词忽略", []string{"nginx"}, []string{"x"}, false},
		{"空词", nil, nil, false},
	}
	for _, c := range cases {
		if got := MatchCVEProducts(c.products, c.terms); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestCveMatchTerms(t *testing.T) {
	got := CVEMatchTerms([]string{"Nginx", "nginx", "", "x", "Tomcat_9"}, "http", "")
	want := []string{"nginx", "tomcat 9", "http"}
	if len(got) != len(want) {
		t.Fatalf("terms = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("terms = %v, want %v", got, want)
		}
	}
}

// fakeCVEStore 是同步器的内存桩,记录每次落库/状态写入。
type fakeCVEStore struct {
	etag, lastModified string
	upserted           []CVE
	okCalled           bool
	okETag             string
	okRows             int
	failReason         string
}

func (f *fakeCVEStore) cveSyncCursor(context.Context, string) (string, string, error) {
	return f.etag, f.lastModified, nil
}

func (f *fakeCVEStore) cveUpsert(_ context.Context, recs []CVE) (int, error) {
	f.upserted = append(f.upserted, recs...)
	return len(recs), nil
}

func (f *fakeCVEStore) cveSyncOK(_ context.Context, _ string, etag, _ string, rows int) error {
	f.okCalled, f.okETag, f.okRows = true, etag, rows
	return nil
}

func (f *fakeCVEStore) cveSyncFail(_ context.Context, _ string, reason string) error {
	f.failReason = reason
	return nil
}

func gzipBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatalf("gzip: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestCveSyncHTTPGzip(t *testing.T) {
	payload := gzipBytes(t, cveTestFeed)
	var gotUA, gotETag, gotIMS string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotETag = r.Header.Get("If-None-Match")
		gotIMS = r.Header.Get("If-Modified-Since")
		if gotETag == "\"v1\"" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", "\"v1\"")
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2024 03:04:05 GMT")
		w.Write(payload) //nolint:errcheck
	}))
	defer srv.Close()

	store := &fakeCVEStore{}
	res, err := syncCVEFeed(context.Background(), store, CVEFeedModified, srv.URL)
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if res.Rows != 1 || res.Error != "" {
		t.Fatalf("res = %+v", res)
	}
	if gotUA == "" || !strings.Contains(gotUA, "artex") {
		t.Fatalf("缺 UA: %q", gotUA)
	}
	if gotETag != "" {
		t.Fatalf("首轮不该带 If-None-Match: %q", gotETag)
	}
	if len(store.upserted) != 1 || store.upserted[0].ID != "CVE-2024-0001" {
		t.Fatalf("upserted = %+v", store.upserted)
	}
	if !store.okCalled || store.okRows != 1 || store.okETag != "\"v1\"" {
		t.Fatalf("成功状态未写: %+v", store)
	}
	if store.failReason != "" {
		t.Fatalf("不该记失败: %q", store.failReason)
	}

	// 次轮带条件头 → 304 视为成功空轮,不落库。
	store2 := &fakeCVEStore{etag: "\"v1\"", lastModified: "Mon, 02 Jan 2024 03:04:05 GMT"}
	res2, err := syncCVEFeed(context.Background(), store2, CVEFeedModified, srv.URL)
	if err != nil {
		t.Fatalf("304: %v", err)
	}
	if !res2.NotModified || res2.Rows != 0 {
		t.Fatalf("res2 = %+v", res2)
	}
	if gotIMS == "" {
		t.Fatal("次轮应带 If-Modified-Since")
	}
	if !store2.okCalled || len(store2.upserted) != 0 {
		t.Fatalf("304 应记成功且不落库: %+v", store2)
	}
}

func TestCveSyncHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	store := &fakeCVEStore{}
	res, err := syncCVEFeed(context.Background(), store, CVEFeedRecent, srv.URL)
	if err == nil {
		t.Fatal("500 应报错")
	}
	if res.Error != "HTTP 500" || store.failReason != "HTTP 500" {
		t.Fatalf("失败状态未记: res=%+v store=%+v", res, store)
	}
	if len(store.upserted) != 0 || store.okCalled {
		t.Fatalf("失败不该落库/记成功: %+v", store)
	}
}

func TestCveSyncBadGzip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte{0x1f, 0x8b, 0x00, 0x00, 0x00}) //nolint:errcheck
	}))
	defer srv.Close()
	store := &fakeCVEStore{}
	res, err := syncCVEFeed(context.Background(), store, CVEFeedModified, srv.URL)
	if err == nil || !strings.Contains(res.Error, "解压失败") {
		t.Fatalf("坏 gzip: res=%+v err=%v", res, err)
	}
	if len(store.upserted) != 0 {
		t.Fatalf("坏 gzip 不该落库: %+v", store.upserted)
	}
}

func TestCveSyncPlainJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(cveTestFeed)) //nolint:errcheck
	}))
	defer srv.Close()
	store := &fakeCVEStore{}
	res, err := syncCVEFeed(context.Background(), store, CVEFeedModified, srv.URL)
	if err != nil || res.Rows != 1 {
		t.Fatalf("裸 JSON: res=%+v err=%v", res, err)
	}
}

func TestCveSyncBrokenJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("{not json")) //nolint:errcheck
	}))
	defer srv.Close()
	store := &fakeCVEStore{}
	res, err := syncCVEFeed(context.Background(), store, CVEFeedModified, srv.URL)
	if err == nil || res.Error == "" {
		t.Fatalf("坏 JSON 应失败: res=%+v err=%v", res, err)
	}
	if store.failReason == "" {
		t.Fatal("失败状态未记")
	}
}

// TestCveSyncResultJSON 保证结果能直接进响应体。
func TestCveSyncResultJSON(t *testing.T) {
	b, err := json.Marshal(CVESyncResult{Feed: CVEFeedModified, Rows: 2})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"feed":"modified"`) {
		t.Fatalf("json = %s", b)
	}
}

func TestCveSchedulerStartStopIdempotent(t *testing.T) {
	s := NewCVESyncScheduler(nil) // 无 DB 时 Start 直接返回,不应 panic
	s.Start()
	s.Start()
	s.Stop()
	s.Stop()
	if s.Running() {
		t.Fatal("Stop 后不应处于运行态")
	}
}
