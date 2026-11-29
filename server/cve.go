package server

// CVE 知识库 API: 列表/详情/状态/手动同步/资产关联。表与同步器在 db 层,这里只管
// 参数校验、DTO 与配置口径。照仓库 writeJSON/writeErr 风格。

import (
	"context"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

const (
	cveDefaultLimit  = 50
	cveMaxLimit      = 200
	cveMatchDefault  = 50
	cveManualTimeout = 10 * time.Minute
)

// 建表 + 调度只做一次(Handler 可能被多次调用);调度器句柄留给 StopCVESync。
var (
	cveInfraOnce sync.Once
	cveSchedMu   sync.Mutex
	cveSched     *db.CVESyncScheduler
)

// ensureCVEInfra 幂等: 建表并启动每日同步(配置关闭时不启动)。DB 未就绪直接跳过。
func (s *Server) ensureCVEInfra() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	cveInfraOnce.Do(func() {
		if err := pg.EnsureCVETables(); err != nil {
			log.Printf("[cve] 建表失败: %v", err)
			return
		}
		sched := db.NewCVESyncScheduler(pg)
		sched.Start() // 配置关闭时内部空操作
		cveSchedMu.Lock()
		cveSched = sched
		cveSchedMu.Unlock()
	})
}

// StopCVESync 停每日同步(幂等;进程退出或测试收尾用)。
func (s *Server) StopCVESync() {
	cveSchedMu.Lock()
	sched := cveSched
	cveSchedMu.Unlock()
	if sched != nil {
		sched.Stop()
	}
}

func cveIntParam(q url.Values, key string, def int) int {
	n, err := strconv.Atoi(q.Get(key))
	if err != nil {
		return def
	}
	return n
}

func cveClampLimit(n, def int) int {
	if n <= 0 {
		return def
	}
	if n > cveMaxLimit {
		return cveMaxLimit
	}
	return n
}

// listCVEs 分页查询: q(匹配 id/描述/产品词)、severity、limit/offset。
func (s *Server) listCVEs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	f := db.CVEListFilter{
		Query:    strings.TrimSpace(q.Get("q")),
		Severity: strings.TrimSpace(q.Get("severity")),
		Limit:    cveClampLimit(cveIntParam(q, "limit", cveDefaultLimit), cveDefaultLimit),
		Offset:   cveIntParam(q, "offset", 0),
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	list, total, err := pg.ListCVEs(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"records": list, "total": total, "limit": f.Limit, "offset": f.Offset,
	})
}

// getCVE 单条详情。
func (s *Server) getCVE(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "缺少 CVE id")
		return
	}
	rec, err := pg.GetCVE(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rec == nil {
		writeErr(w, http.StatusNotFound, "CVE 不存在: "+id)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// cveStatus 同步状态 + 当前配置口径(界面据此显示开关与失败原因)。
func (s *Server) cveStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	states, err := pg.CVESyncStates(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cveSchedMu.Lock()
	sched := cveSched
	cveSchedMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":          config.CVESyncEnabled(),
		"running":          sched != nil && sched.Running(),
		"interval_seconds": int(config.CVEInterval().Seconds()),
		"modified_url":     config.CVEModifiedFeedURL(),
		"recent_url":       config.CVERecentFeedURL(),
		"feeds":            states,
	})
}

// cveSyncNow 手动同步: 同步跑完才返回,逐 feed 报结果(失败也是 200,带 ok=false)。
func (s *Server) cveSyncNow(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cveManualTimeout)
	defer cancel()
	results := pg.SyncCVE(ctx)
	rows := 0
	failed := 0
	for _, res := range results {
		rows += res.Rows
		if res.Error != "" {
			failed++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": failed == 0, "rows": rows, "results": results,
	})
}

// normalizeCVEHost 去掉 scheme/path/端口,只留主机(查询词)。
func normalizeCVEHost(raw string) string {
	host := strings.TrimSpace(raw)
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil {
			host = u.Host
		}
	}
	host = strings.TrimSuffix(host, "/")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host
}

// cveMatch 资产关联: ?asset=<id> 或 ?host=<域名/URL 片段>。列表即返回,不打分。
func (s *Server) cveMatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	assetRaw := strings.TrimSpace(q.Get("asset"))
	host := normalizeCVEHost(q.Get("host"))
	if assetRaw == "" && host == "" {
		writeErr(w, http.StatusBadRequest, "需要 host 或 asset 参数")
		return
	}
	var terms []string
	var err error
	if assetRaw != "" {
		id, convErr := strconv.ParseInt(assetRaw, 10, 64)
		if convErr != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "asset 必须是正整数 id")
			return
		}
		terms, err = pg.AssetCVETerms(r.Context(), id)
	} else {
		terms, err = pg.AssetCVETermsByHost(r.Context(), host)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	limit := cveClampLimit(cveIntParam(q, "limit", cveMatchDefault), cveMatchDefault)
	records := []db.CVE{}
	if len(terms) > 0 {
		records, err = pg.MatchCVEs(r.Context(), terms, limit)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host": host, "asset": assetRaw, "terms": terms, "count": len(records), "records": records,
	})
}
