package db

// CVE 知识库: NVD CVE 2.0 feed 的落库、同步状态与查询面。仓库首条真联网数据管道,
// 所以下载/解压/解析/入库全部带边界: 超时、大小上限、UA、单轮失败不 panic 也不清空
// 既有数据。DDL 自持(照 llmRecordsSchema 范式),不进 schema.sql。

import (
	"bufio"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

const cveSchema = `
CREATE TABLE IF NOT EXISTS cve_records (
    id            TEXT PRIMARY KEY,
    published     TIMESTAMPTZ,
    last_modified TIMESTAMPTZ,
    cvss_score    REAL,
    cvss_severity TEXT,
    cvss_vector   TEXT,
    status        TEXT,
    description   TEXT,
    products      TEXT[] NOT NULL DEFAULT '{}',
    "references"  JSONB NOT NULL DEFAULT '[]',
    synced_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cve_products ON cve_records USING GIN(products);
CREATE INDEX IF NOT EXISTS idx_cve_last_modified ON cve_records(last_modified DESC);
CREATE TABLE IF NOT EXISTS cve_sync_state (
    feed            TEXT PRIMARY KEY,
    last_ok_at      TIMESTAMPTZ,
    last_attempt_at TIMESTAMPTZ,
    etag            TEXT,
    last_modified   TEXT,
    rows            INTEGER,
    error           TEXT
);
`

// cveMigrate 给既有表补列(与 cveSchema 分开,便于后续演进不动首建)。
const cveMigrate = `
ALTER TABLE cve_records ADD COLUMN IF NOT EXISTS products TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE cve_records ADD COLUMN IF NOT EXISTS "references" JSONB NOT NULL DEFAULT '[]';
`

// cveUpsertSQL 按 id 幂等覆盖: 同一 CVE 在 modified feed 里再次出现即更新,
// 不会因重复抓取产生多行,也不删除本轮 feed 里没出现的行(增量/失败都安全)。
const cveUpsertSQL = `
INSERT INTO cve_records (id, published, last_modified, cvss_score, cvss_severity, cvss_vector, status, description, products, "references", synced_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::text[],$10::jsonb, now())
ON CONFLICT (id) DO UPDATE SET
    published     = EXCLUDED.published,
    last_modified = EXCLUDED.last_modified,
    cvss_score    = EXCLUDED.cvss_score,
    cvss_severity = EXCLUDED.cvss_severity,
    cvss_vector   = EXCLUDED.cvss_vector,
    status        = EXCLUDED.status,
    description   = EXCLUDED.description,
    products      = EXCLUDED.products,
    "references"  = EXCLUDED."references",
    synced_at     = now()
`

// feed 名同时是 cve_sync_state 的主键。
const (
	CVEFeedModified = "modified"
	CVEFeedRecent   = "recent"

	cveUserAgent = "artex-cve-sync/1.0 (+https://github.com/Autumn-27/artex)"
	// 单轮下载上限: recent feed 解压后数十 MB,96 MiB 留余量又能挡畸形流。
	cveFeedSizeLimit = 96 << 20
	cveHTTPTimeout   = 2 * time.Minute
	// 启动后延迟首轮,避开启动期建表/seed/首个请求的争用。
	cveStartupDelay = 45 * time.Second
	cveSyncRunLimit = 15 * time.Minute
)

// EnsureCVETables 建 CVE 库表与索引(幂等,启动时一次)。与 schema 迁移互斥,
// 避免和归档事务抢 DDL。
func (d *DB) EnsureCVETables() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(cveSchema); err != nil {
		return err
	}
	if _, err := tx.Exec(cveMigrate); err != nil {
		return err
	}
	return tx.Commit()
}

// CVEReference 是 NVD 的参考链接。
type CVEReference struct {
	URL    string   `json:"url"`
	Source string   `json:"source,omitempty"`
	Tags   []string `json:"tags,omitempty"`
}

// CVE 是一条 CVE 记录。products 是从 CPE 拆出的厂商/产品词,供资产关联匹配。
type CVE struct {
	ID           string         `json:"id"`
	Published    *time.Time     `json:"published,omitempty"`
	LastModified *time.Time     `json:"last_modified,omitempty"`
	CVSSScore    *float64       `json:"cvss_score,omitempty"`
	CVSSSeverity string         `json:"cvss_severity,omitempty"`
	CVSSVector   string         `json:"cvss_vector,omitempty"`
	Status       string         `json:"status,omitempty"`
	Description  string         `json:"description"`
	Products     []string       `json:"products"`
	References   []CVEReference `json:"references"`
	SyncedAt     *time.Time     `json:"synced_at,omitempty"`
}

// CVESyncState 是一个 feed 的同步状态(给界面看失败原因与上次成功时间)。
type CVESyncState struct {
	Feed          string     `json:"feed"`
	LastOKAt      *time.Time `json:"last_ok_at,omitempty"`
	LastAttemptAt *time.Time `json:"last_attempt_at,omitempty"`
	ETag          string     `json:"etag,omitempty"`
	LastModified  string     `json:"last_modified,omitempty"`
	Rows          int        `json:"rows"`
	Error         string     `json:"error,omitempty"`
}

// CVESyncResult 是一轮某个 feed 的结果。
type CVESyncResult struct {
	Feed        string `json:"feed"`
	Rows        int    `json:"rows"`
	NotModified bool   `json:"not_modified"`
	DurationMS  int64  `json:"duration_ms"`
	Error       string `json:"error,omitempty"`
}

// ---------- 解析(NVD CVE 2.0) ----------

type nvdCVSSData struct {
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
	VectorString string  `json:"vectorString"`
}

type nvdMetric struct {
	CVSSData nvdCVSSData `json:"cvssData"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []nvdMetric `json:"cvssMetricV40"`
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []struct {
				Criteria string `json:"criteria"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL    string   `json:"url"`
		Source string   `json:"source"`
		Tags   []string `json:"tags"`
	} `json:"references"`
}

type nvdFeed struct {
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

// ParseCVEFeed 解出 feed 里的 CVE 记录。无 id 或 id 不是 CVE- 形态的条目跳过,
// 不因单条畸形丢掉整轮;截断的尾部由 decoder 报错。
func ParseCVEFeed(r io.Reader) ([]CVE, error) {
	var feed nvdFeed
	if err := json.NewDecoder(r).Decode(&feed); err != nil {
		return nil, fmt.Errorf("解析 CVE feed: %w", err)
	}
	out := make([]CVE, 0, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		rec, ok := convertNVDCVE(&v.CVE)
		if !ok {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

func convertNVDCVE(v *nvdCVE) (CVE, bool) {
	id := strings.TrimSpace(v.ID)
	if !strings.HasPrefix(id, "CVE-") {
		return CVE{}, false
	}
	rec := CVE{ID: id, Status: v.VulnStatus, Products: []string{}, References: []CVEReference{}}
	rec.Published = parseNVDTime(v.Published)
	rec.LastModified = parseNVDTime(v.LastModified)
	for _, d := range v.Descriptions {
		if strings.EqualFold(d.Lang, "en") {
			rec.Description = d.Value
			break
		}
	}
	if rec.Description == "" && len(v.Descriptions) > 0 {
		rec.Description = v.Descriptions[0].Value
	}
	for _, group := range [][]nvdMetric{v.Metrics.V31, v.Metrics.V30, v.Metrics.V40, v.Metrics.V2} {
		if len(group) == 0 {
			continue
		}
		data := group[0].CVSSData
		if data.VectorString == "" && data.BaseScore == 0 && data.BaseSeverity == "" {
			continue
		}
		score := data.BaseScore
		rec.CVSSScore = &score
		rec.CVSSSeverity = strings.ToUpper(data.BaseSeverity)
		rec.CVSSVector = data.VectorString
		break
	}
	rec.Products = productsFromCPE(v)
	for _, ref := range v.References {
		if ref.URL == "" {
			continue
		}
		rec.References = append(rec.References, CVEReference{URL: ref.URL, Source: ref.Source, Tags: ref.Tags})
	}
	return rec, true
}

// nvdTimeLayouts 覆盖 NVD 的两种写法: 带偏移与不带偏移(都带毫秒)。
var nvdTimeLayouts = []string{time.RFC3339, "2006-01-02T15:04:05.999", "2006-01-02T15:04:05"}

func parseNVDTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	for _, layout := range nvdTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// productsFromCPE 从 configurations[].nodes[].cpeMatch[].criteria 拆厂商/产品。
// CPE 2.3 形态 cpe:2.3:a:vendor:product:ver:..., 产出 "vendor product"、vendor、
// product 三种词(去重、去通配、排序)。
func productsFromCPE(v *nvdCVE) []string {
	set := map[string]bool{}
	for _, conf := range v.Configurations {
		for _, node := range conf.Nodes {
			for _, m := range node.CPEMatch {
				parts := strings.Split(m.Criteria, ":")
				if len(parts) < 5 {
					continue
				}
				vendor := normalizeCVEToken(parts[3])
				product := normalizeCVEToken(parts[4])
				if vendor != "" && product != "" {
					set[vendor+" "+product] = true
				}
				if len(product) >= 2 {
					set[product] = true
				}
				if len(vendor) >= 3 {
					set[vendor] = true
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// normalizeCVEToken 统一大小写与分隔符,存库与匹配共用:
// "Apache_HTTP_Server" → "apache http server"。
func normalizeCVEToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.NewReplacer("_", " ", "-", " ", "/", " ").Replace(s)
	s = strings.Join(strings.Fields(s), " ")
	if s == "*" || s == "-" {
		return ""
	}
	return s
}

// CVEMatchTerms 把资产的 technologies/service_name/app_name 压成匹配词:
// 去空、去重、单字符丢弃、上限 32 个。
func CVEMatchTerms(techs []string, serviceName, appName string) []string {
	raw := append([]string{}, techs...)
	raw = append(raw, serviceName, appName)
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		n := normalizeCVEToken(t)
		if len(n) < 2 || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
		if len(out) >= 32 {
			break
		}
	}
	return out
}

// MatchCVEProducts 判断一条 CVE 的 products 是否命中资产词(大小写不敏感包含,
// 双向: 产品词含资产词,或资产词含产品词)。纯函数,不做打分。
func MatchCVEProducts(products, terms []string) bool {
	for _, p := range products {
		np := normalizeCVEToken(p)
		if np == "" {
			continue
		}
		for _, t := range terms {
			nt := normalizeCVEToken(t)
			if len(nt) < 2 {
				continue
			}
			if strings.Contains(np, nt) || strings.Contains(nt, np) {
				return true
			}
		}
	}
	return false
}

// ---------- 同步 ----------

// cveSyncStore 是同步器的存取下界: 真实实现是 *DB,测试用内存桩,HTTP 面照跑
// httptest 而不碰库。
type cveSyncStore interface {
	cveSyncCursor(ctx context.Context, feed string) (etag, lastModified string, err error)
	cveUpsert(ctx context.Context, records []CVE) (int, error)
	cveSyncOK(ctx context.Context, feed, etag, lastModified string, rows int) error
	cveSyncFail(ctx context.Context, feed, reason string) error
}

func (d *DB) cveSyncCursor(ctx context.Context, feed string) (string, string, error) {
	var etag, lm sql.NullString
	err := d.QueryRowContext(ctx,
		`SELECT etag, last_modified FROM cve_sync_state WHERE feed = $1`, feed).Scan(&etag, &lm)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	return etag.String, lm.String, nil
}

func (d *DB) cveUpsert(ctx context.Context, records []CVE) (int, error) {
	if len(records) == 0 {
		return 0, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	stmt, err := tx.PrepareContext(ctx, cveUpsertSQL)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	for _, rec := range records {
		refs, err := json.Marshal(rec.References)
		if err != nil {
			refs = []byte("[]")
		}
		products := rec.Products
		if products == nil {
			products = []string{}
		}
		if _, err := stmt.ExecContext(ctx, rec.ID, rec.Published, rec.LastModified, rec.CVSSScore,
			nullIfEmpty(rec.CVSSSeverity), nullIfEmpty(rec.CVSSVector), nullIfEmpty(rec.Status),
			nullIfEmpty(rec.Description), products, string(refs)); err != nil {
			return 0, fmt.Errorf("upsert %s: %w", rec.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(records), nil
}

func (d *DB) cveSyncOK(ctx context.Context, feed, etag, lastModified string, rows int) error {
	_, err := d.ExecContext(ctx, `
INSERT INTO cve_sync_state (feed, last_ok_at, last_attempt_at, etag, last_modified, rows, error)
VALUES ($1, now(), now(), $2, $3, $4, '')
ON CONFLICT (feed) DO UPDATE SET
    last_ok_at = now(), last_attempt_at = now(), rows = EXCLUDED.rows, error = '',
    etag = COALESCE(NULLIF(EXCLUDED.etag,''), cve_sync_state.etag),
    last_modified = COALESCE(NULLIF(EXCLUDED.last_modified,''), cve_sync_state.last_modified)
`, feed, etag, lastModified, rows)
	return err
}

func (d *DB) cveSyncFail(ctx context.Context, feed, reason string) error {
	_, err := d.ExecContext(ctx, `
INSERT INTO cve_sync_state (feed, last_attempt_at, error)
VALUES ($1, now(), $2)
ON CONFLICT (feed) DO UPDATE SET last_attempt_at = now(), error = EXCLUDED.error
`, feed, reason)
	return err
}

// cveHTTPClient 不设全局超时,超时由每轮 ctx 控制(手动同步可更长忍耐)。
var cveHTTPClient = &http.Client{}

// syncCVEFeed 下载 → 解 gzip → 解析 → upsert → 写状态。304 视为成功空轮;
// 任一步失败只记状态并返回错误,既有数据不动。
func syncCVEFeed(ctx context.Context, store cveSyncStore, feed, url string) (CVESyncResult, error) {
	started := time.Now()
	res := CVESyncResult{Feed: feed}
	ctx, cancel := context.WithTimeout(ctx, cveHTTPTimeout)
	defer cancel()

	etag, lastModified, err := store.cveSyncCursor(ctx, feed)
	if err != nil {
		res.Error = "读同步状态: " + err.Error()
		return res, recordCVEFailure(ctx, store, feed, res)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		res.Error = "构造请求: " + err.Error()
		return res, recordCVEFailure(ctx, store, feed, res)
	}
	req.Header.Set("User-Agent", cveUserAgent)
	req.Header.Set("Accept", "application/json, application/octet-stream")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}

	resp, err := cveHTTPClient.Do(req)
	if err != nil {
		res.Error = "下载失败: " + err.Error()
		return res, recordCVEFailure(ctx, store, feed, res)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		res.NotModified = true
		res.DurationMS = time.Since(started).Milliseconds()
		if err := store.cveSyncOK(ctx, feed, etag, lastModified, 0); err != nil {
			log.Printf("[cve] %s 304 写状态失败: %v", feed, err)
		}
		return res, nil
	}
	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res, recordCVEFailure(ctx, store, feed, res)
	}

	body, err := readCapped(resp.Body)
	if err != nil {
		res.Error = err.Error()
		return res, recordCVEFailure(ctx, store, feed, res)
	}
	plain, err := gunzipIfNeeded(body)
	if err != nil {
		res.Error = "解压失败: " + err.Error()
		return res, recordCVEFailure(ctx, store, feed, res)
	}
	records, err := ParseCVEFeed(strings.NewReader(string(plain)))
	if err != nil {
		res.Error = err.Error()
		return res, recordCVEFailure(ctx, store, feed, res)
	}
	rows, err := store.cveUpsert(ctx, records)
	if err != nil {
		res.Error = "入库失败: " + err.Error()
		return res, recordCVEFailure(ctx, store, feed, res)
	}
	if err := store.cveSyncOK(ctx, feed, resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), rows); err != nil {
		log.Printf("[cve] %s 写同步状态失败: %v", feed, err)
	}
	res.Rows = rows
	res.DurationMS = time.Since(started).Milliseconds()
	return res, nil
}

func recordCVEFailure(ctx context.Context, store cveSyncStore, feed string, res CVESyncResult) error {
	res.DurationMS = 0
	if err := store.cveSyncFail(ctx, feed, res.Error); err != nil {
		log.Printf("[cve] %s 记失败状态失败: %v", feed, err)
	}
	return errors.New(res.Error)
}

// readCapped 读到 cveFeedSizeLimit 为止,超限明确报错而不是悄悄截断解析。
func readCapped(r io.Reader) ([]byte, error) {
	buf, err := io.ReadAll(io.LimitReader(r, cveFeedSizeLimit+1))
	if err != nil {
		return nil, fmt.Errorf("读响应体: %w", err)
	}
	if len(buf) > cveFeedSizeLimit {
		return nil, fmt.Errorf("feed 超过 %d 字节上限", cveFeedSizeLimit)
	}
	return buf, nil
}

// gunzipIfNeeded 按魔数决定是否解压(源 URL 覆盖成裸 JSON 也能用)。
func gunzipIfNeeded(body []byte) ([]byte, error) {
	if len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b {
		return body, nil
	}
	zr, err := gzip.NewReader(bufio.NewReader(strings.NewReader(string(body))))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, cveFeedSizeLimit+1))
	if err != nil {
		return nil, err
	}
	if len(out) > cveFeedSizeLimit {
		return nil, fmt.Errorf("解压后超过 %d 字节上限", cveFeedSizeLimit)
	}
	return out, nil
}

// SyncCVE 跑一轮: modified(增量)优先,失败或从未成功拉过 recent 时用 recent 兜底。
// 永不 panic;返回每个 feed 的结果。
func (d *DB) SyncCVE(ctx context.Context) []CVESyncResult {
	results := make([]CVESyncResult, 0, 2)
	res, err := syncCVEFeed(ctx, d, CVEFeedModified, config.CVEModifiedFeedURL())
	results = append(results, res)

	needFull := err != nil
	if !needFull {
		var lastOK sql.NullTime
		if qerr := d.QueryRowContext(ctx,
			`SELECT last_ok_at FROM cve_sync_state WHERE feed = $1`, CVEFeedRecent).Scan(&lastOK); qerr == nil && !lastOK.Valid {
			needFull = true
		}
	}
	if needFull {
		res2, _ := syncCVEFeed(ctx, d, CVEFeedRecent, config.CVERecentFeedURL())
		results = append(results, res2)
	}
	return results
}

// CVESyncStates 读全部 feed 状态(界面展示用),按 feed 名排序。
func (d *DB) CVESyncStates(ctx context.Context) ([]CVESyncState, error) {
	rows, err := d.QueryContext(ctx, `
SELECT feed, last_ok_at, last_attempt_at, COALESCE(etag,''), COALESCE(last_modified,''), COALESCE(rows,0), COALESCE(error,'')
FROM cve_sync_state ORDER BY feed`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CVESyncState{}
	for rows.Next() {
		var st CVESyncState
		var ok, attempt sql.NullTime
		if err := rows.Scan(&st.Feed, &ok, &attempt, &st.ETag, &st.LastModified, &st.Rows, &st.Error); err != nil {
			return nil, err
		}
		if ok.Valid {
			st.LastOKAt = &ok.Time
		}
		if attempt.Valid {
			st.LastAttemptAt = &attempt.Time
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// ---------- 查询 ----------

const cveSelect = `
SELECT id, published, last_modified, cvss_score, COALESCE(cvss_severity,''), COALESCE(cvss_vector,''),
       COALESCE(status,''), COALESCE(description,''), COALESCE(array_to_json(products),'[]')::text,
       COALESCE("references",'[]'::jsonb)::text, synced_at
FROM cve_records`

func scanCVERows(rows *sql.Rows) ([]CVE, error) {
	defer rows.Close()
	out := []CVE{}
	for rows.Next() {
		var rec CVE
		var published, lastModified, synced sql.NullTime
		var score sql.NullFloat64
		var productsJSON, refsJSON string
		if err := rows.Scan(&rec.ID, &published, &lastModified, &score, &rec.CVSSSeverity, &rec.CVSSVector,
			&rec.Status, &rec.Description, &productsJSON, &refsJSON, &synced); err != nil {
			return nil, err
		}
		if published.Valid {
			rec.Published = &published.Time
		}
		if lastModified.Valid {
			rec.LastModified = &lastModified.Time
		}
		if synced.Valid {
			rec.SyncedAt = &synced.Time
		}
		if score.Valid {
			rec.CVSSScore = &score.Float64
		}
		rec.Products = []string{}
		_ = json.Unmarshal([]byte(productsJSON), &rec.Products)
		if rec.Products == nil {
			rec.Products = []string{}
		}
		rec.References = []CVEReference{}
		_ = json.Unmarshal([]byte(refsJSON), &rec.References)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// CVEListFilter 是列表查询条件。Query 匹配 id/描述/产品词。
type CVEListFilter struct {
	Query    string
	Severity string
	Limit    int
	Offset   int
}

// BuildCVEListQuery 产出列表 SQL 与参数(纯函数,便于测)。
func BuildCVEListQuery(f CVEListFilter) (string, []any) {
	var conds []string
	args := []any{}
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, "%"+q+"%")
		n := len(args)
		conds = append(conds, fmt.Sprintf(
			`(id ILIKE $%d OR COALESCE(description,'') ILIKE $%d OR EXISTS (SELECT 1 FROM unnest(COALESCE(products,'{}')) p WHERE p ILIKE $%d))`, n, n, n))
	}
	if s := strings.ToUpper(strings.TrimSpace(f.Severity)); s != "" {
		args = append(args, s)
		conds = append(conds, fmt.Sprintf("cvss_severity = $%d", len(args)))
	}
	sqlText := cveSelect
	if len(conds) > 0 {
		sqlText += "\nWHERE " + strings.Join(conds, " AND ")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	args = append(args, limit, offset)
	sqlText += fmt.Sprintf("\nORDER BY last_modified DESC NULLS LAST, id\nLIMIT $%d OFFSET $%d", len(args)-1, len(args))
	return sqlText, args
}

// BuildCVECountQuery 与 BuildCVEListQuery 共用条件,只换投影(纯函数)。
func BuildCVECountQuery(f CVEListFilter) (string, []any) {
	listSQL, args := BuildCVEListQuery(f)
	if len(args) >= 2 {
		args = args[:len(args)-2]
	}
	if i := strings.Index(listSQL, "\nORDER BY"); i >= 0 {
		listSQL = listSQL[:i]
	}
	listSQL = strings.Replace(listSQL, cveSelect, "SELECT count(*) FROM cve_records", 1)
	return listSQL, args
}

// ListCVEs 分页列出 CVE,返回本页与总数。
func (d *DB) ListCVEs(ctx context.Context, f CVEListFilter) ([]CVE, int, error) {
	q, args := BuildCVEListQuery(f)
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	list, err := scanCVERows(rows)
	if err != nil {
		return nil, 0, err
	}
	countSQL, countArgs := BuildCVECountQuery(f)
	var total int
	if err := d.QueryRowContext(ctx, countSQL, countArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

// GetCVE 取一条;不存在返回 (nil, nil)。
func (d *DB) GetCVE(ctx context.Context, id string) (*CVE, error) {
	rows, err := d.QueryContext(ctx, cveSelect+"\nWHERE id = $1", id)
	if err != nil {
		return nil, err
	}
	list, err := scanCVERows(rows)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// AssetCVETerms 按资产 id 取匹配词。
func (d *DB) AssetCVETerms(ctx context.Context, assetID int64) ([]string, error) {
	var techsJSON string
	var serviceName, appName sql.NullString
	err := d.QueryRowContext(ctx,
		`SELECT COALESCE(array_to_json(technologies),'[]')::text, service_name, app_name FROM assets WHERE id = $1`, assetID).
		Scan(&techsJSON, &serviceName, &appName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var techs []string
	_ = json.Unmarshal([]byte(techsJSON), &techs)
	return CVEMatchTerms(techs, serviceName.String, appName.String), nil
}

// AssetCVETermsByHost 按 host/url 片段取最��� 20 个资产的技术词,去重保序。
func (d *DB) AssetCVETermsByHost(ctx context.Context, host string) ([]string, error) {
	pat := "%" + strings.TrimSpace(host) + "%"
	rows, err := d.QueryContext(ctx, `
SELECT COALESCE(array_to_json(technologies),'[]')::text, COALESCE(service_name,''), COALESCE(app_name,'')
FROM assets
WHERE url ILIKE $1 OR COALESCE(domain,'') ILIKE $1 OR COALESCE(ip,'') ILIKE $1 OR COALESCE(app_name,'') ILIKE $1
ORDER BY id LIMIT 20`, pat)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	terms := []string{}
	seen := map[string]bool{}
	for rows.Next() {
		var techsJSON, serviceName, appName string
		if err := rows.Scan(&techsJSON, &serviceName, &appName); err != nil {
			return nil, err
		}
		var techs []string
		_ = json.Unmarshal([]byte(techsJSON), &techs)
		for _, t := range CVEMatchTerms(techs, serviceName, appName) {
			if seen[t] {
				continue
			}
			seen[t] = true
			terms = append(terms, t)
		}
	}
	return terms, rows.Err()
}

// MatchCVEs 用产品词预筛(大小写不敏感包含)候选,再在 Go 侧用
// MatchCVEProducts 复核,按 CVSS 降序返回,上限 200。
func (d *DB) MatchCVEs(ctx context.Context, terms []string, limit int) ([]CVE, error) {
	if len(terms) == 0 {
		return []CVE{}, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	patterns := make([]string, 0, len(terms))
	for _, t := range terms {
		patterns = append(patterns, "%"+t+"%")
	}
	rows, err := d.QueryContext(ctx, cveSelect+`
WHERE EXISTS (SELECT 1 FROM unnest(products) p WHERE p ILIKE ANY($1::text[]))
ORDER BY cvss_score DESC NULLS LAST, last_modified DESC NULLS LAST, id
LIMIT $2`, patterns, limit*2)
	if err != nil {
		return nil, err
	}
	candidates, err := scanCVERows(rows)
	if err != nil {
		return nil, err
	}
	out := make([]CVE, 0, len(candidates))
	for _, c := range candidates {
		if !MatchCVEProducts(c.Products, terms) {
			continue
		}
		out = append(out, c)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// ---------- 调度 ----------

// CVESyncScheduler 是进程内每日同步。Start/Stop 幂等;Stop 之后可再 Start。
type CVESyncScheduler struct {
	d      *DB
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// NewCVESyncScheduler 造一个调度器,未 Start 前什么都不跑。
func NewCVESyncScheduler(d *DB) *CVESyncScheduler { return &CVESyncScheduler{d: d} }

// Start 启动循环: 延迟 cveStartupDelay 后首轮,之后按配置间隔;已启动则空操作。
func (s *CVESyncScheduler) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil || s.d == nil {
		return
	}
	if !config.CVESyncEnabled() {
		return
	}
	interval := config.CVEInterval()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancel = cancel
	s.done = done
	go s.loop(ctx, interval, done)
}

// Stop 停循环并等 goroutine 退出;未启动时为空操作,重复调用安全。
func (s *CVESyncScheduler) Stop() {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.cancel, s.done = nil, nil
	s.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	if done != nil {
		<-done
	}
}

// Running 报告是否在跑。
func (s *CVESyncScheduler) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancel != nil
}

func (s *CVESyncScheduler) loop(ctx context.Context, interval time.Duration, done chan struct{}) {
	defer close(done)
	timer := time.NewTimer(cveStartupDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		runCtx, cancel := context.WithTimeout(ctx, cveSyncRunLimit)
		for _, res := range s.d.SyncCVE(runCtx) {
			if res.Error != "" {
				log.Printf("[cve] 定时同步 %s 失败: %s", res.Feed, res.Error)
				continue
			}
			log.Printf("[cve] 定时同步 %s 完成: rows=%d not_modified=%v", res.Feed, res.Rows, res.NotModified)
		}
		cancel()
		timer.Reset(interval)
	}
}
