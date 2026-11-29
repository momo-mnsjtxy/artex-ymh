package db

import (
	"database/sql"
	"strconv"
	"time"
)

// ConvTokenSummary is one conversation's token total (sum of its kind='result'
// rows) with its profile + created_at, used to merge conversation usage into the
// dashboard's per-profile / daily token stats (which otherwise cover only tasks).
type ConvTokenSummary struct {
	LLMProfileID     *int64 `json:"llm_profile_id"`
	CreatedAt        string `json:"created_at"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// ConversationTokenSummaries returns one row per conversation with its summed
// result-row token usage (0 for conversations with no completed run yet).
func (d *DB) ConversationTokenSummaries() ([]ConvTokenSummary, error) {
	rows, err := d.Query(`
SELECT c.llm_profile_id, c.created_at::text,
       COALESCE(sum(ca.input_tokens),0), COALESCE(sum(ca.output_tokens),0),
       COALESCE(sum(ca.cache_read_tokens),0), COALESCE(sum(ca.cache_write_tokens),0)
FROM conversations c
LEFT JOIN conversation_activities ca ON ca.conversation_id = c.id AND ca.kind = 'result'
GROUP BY c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConvTokenSummary{}
	for rows.Next() {
		var s ConvTokenSummary
		var pid sql.NullInt64
		if err := rows.Scan(&pid, &s.CreatedAt, &s.InputTokens, &s.OutputTokens, &s.CacheReadTokens, &s.CacheWriteTokens); err != nil {
			return nil, err
		}
		if pid.Valid {
			v := pid.Int64
			s.LLMProfileID = &v
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Conversation is one ChatGPT-style chat thread bound to an agent key. It lives
// independent of the pentest exploration graph — see schema.sql §I.
type Conversation struct {
	ID           int64  `json:"id"`
	AgentKey     string `json:"agent_key"`
	Title        string `json:"title"`
	LLMProfileID *int64 `json:"llm_profile_id,omitempty"`
	Pinned       bool   `json:"pinned"`
	// DataBytes 是该对话大文本的 octet_length 合计(见 schema.sql §I 的三列记账),
	// 由 AppendConvActivityEnforced 每次写入后重算,读侧可直接展示占用。
	DataBytes         int64      `json:"data_bytes"`
	TrimmedActivities int64      `json:"trimmed_activities"` // 累计被硬限裁掉的活动数
	TrimOverflow      bool       `json:"trim_overflow"`      // 单条过大:删无可删仍超限,已保留最新一条
	PinnedAt          *time.Time `json:"pinned_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// ConversationPatch updates only the fields whose pointers are non-nil.
type ConversationPatch struct {
	Title  *string
	Pinned *bool
}

const convCols = `id, agent_key, title, llm_profile_id, pinned_at, created_at, updated_at, data_bytes, trimmed_activities, trim_overflow`

func scanConv(row interface{ Scan(...any) error }) (Conversation, error) {
	var c Conversation
	var pinnedAt sql.NullTime
	err := row.Scan(&c.ID, &c.AgentKey, &c.Title, &c.LLMProfileID, &pinnedAt, &c.CreatedAt, &c.UpdatedAt,
		&c.DataBytes, &c.TrimmedActivities, &c.TrimOverflow)
	if pinnedAt.Valid {
		c.Pinned = true
		c.PinnedAt = &pinnedAt.Time
	}
	return c, err
}

// CreateConversation opens a new chat thread for agentKey with an initial title.
// llmProfileID may be nil to use the globally active profile.
func (d *DB) CreateConversation(agentKey, title string, llmProfileID *int64) (*Conversation, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Insert the child without a profile first. The new row is exclusively owned
	// by this transaction before it takes a profile lock, matching DeleteProfile's
	// child-row -> profile-row protocol.
	c, err := scanConv(tx.QueryRow(`
INSERT INTO conversations(agent_key, title, llm_profile_id) VALUES ($1, $2, NULL)
RETURNING `+convCols, agentKey, title))
	if err != nil {
		return nil, err
	}
	if err := lockLLMProfileForReference(tx, llmProfileID); err != nil {
		return nil, err
	}
	if llmProfileID != nil {
		c, err = scanConv(tx.QueryRow(`UPDATE conversations SET llm_profile_id=$2
WHERE id=$1 RETURNING `+convCols, c.ID, llmProfileID))
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &c, nil
}

// UpdateConversationProfile sets (or clears) the LLM profile override for a conversation.
func (d *DB) UpdateConversationProfile(id int64, llmProfileID *int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, id).Scan(&lockedID); err != nil {
		if err == sql.ErrNoRows {
			// Preserve the previous UPDATE semantics: an unknown id is a no-op.
			return tx.Commit()
		}
		return err
	}
	if err := lockLLMProfileForReference(tx, llmProfileID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE conversations SET llm_profile_id=$2 WHERE id=$1`, id, llmProfileID); err != nil {
		return err
	}
	return tx.Commit()
}

// ListConversations returns all threads, most-recently-updated first.
func (d *DB) ListConversations() ([]*Conversation, error) {
	rows, err := d.Query(`SELECT ` + convCols + ` FROM conversations
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Conversation{}
	for rows.Next() {
		c, err := scanConv(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// GetConversation returns one thread (nil, nil if absent).
func (d *DB) GetConversation(id int64) (*Conversation, error) {
	c, err := scanConv(d.QueryRow(`SELECT `+convCols+` FROM conversations WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UpdateConversation applies a partial title/pin mutation and returns the updated
// row. Pinning an already-pinned conversation preserves its original pin order.
func (d *DB) UpdateConversation(id int64, patch ConversationPatch) (*Conversation, error) {
	c, err := scanConv(d.QueryRow(`UPDATE conversations SET
	title = CASE WHEN $2::boolean THEN $3 ELSE title END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END
WHERE id=$1
RETURNING `+convCols, id, patch.Title != nil, patch.Title, patch.Pinned))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// RenameConversation sets a thread's title. Kept for automatic first-message
// titles and compatibility with existing callers.
func (d *DB) RenameConversation(id int64, title string) error {
	_, err := d.UpdateConversation(id, ConversationPatch{Title: &title})
	return err
}

// TouchConversation bumps updated_at so the thread floats to the top of the list.
func (d *DB) TouchConversation(id int64) error {
	_, err := d.Exec(`UPDATE conversations SET updated_at=now() WHERE id=$1`, id)
	return err
}

// DeleteConversation removes a thread; its activities cascade via FK.
func (d *DB) DeleteConversation(id int64) error {
	_, err := d.Exec(`DELETE FROM conversations WHERE id=$1`, id)
	return err
}

// DeleteConversations removes existing threads in one statement and returns the
// ids that were actually present. Child activities and trigger runs cascade.
func (d *DB) DeleteConversations(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return []int64{}, nil
	}
	rows, err := d.Query(`DELETE FROM conversations WHERE id=ANY($1::bigint[]) RETURNING id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	deleted := make([]int64, 0, len(ids))
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		deleted = append(deleted, id)
	}
	return deleted, rows.Err()
}

// AppendConvActivity records one step of a conversation (human message or an agent
// execution step) and returns its id. Mirrors ExplorationStore.AppendActivity but
// keyed by conversation_id. Reuses the Activity struct (NodeID is ignored here).
func (d *DB) AppendConvActivity(convID int64, a Activity) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,NULLIF($7,''),NULLIF($8,''),$9,$10,$11,$12)
RETURNING id`, convID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError,
		utf8Clean(a.Summary), utf8Clean(a.Detail), a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens).Scan(&id)
	return id, err
}

// ConvActivityList returns a conversation's steps after sinceID (exclusive) with
// the summary-only column set (detail is lazy-loaded via ConvActivityDetail).
func (d *DB) ConvActivityList(convID, sinceID int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 500
	}
	const cols = `id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`
	rows, err := d.Query(`SELECT `+cols+`
FROM conversation_activities WHERE conversation_id=$1 AND id>$2 ORDER BY id LIMIT $3`, convID, sinceID, limit)
	if err != nil {
		return nil, sinceID, err
	}
	defer rows.Close()
	out := []Activity{}
	cursor := sinceID
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, sinceID, err
		}
		if a.ID > cursor {
			cursor = a.ID
		}
		out = append(out, a)
	}
	return out, cursor, rows.Err()
}

// ConvActivityPage returns one page for reverse (newest-first) pagination: up to
// `limit` steps ending before id `before` (exclusive; before<=0 = the latest
// page), returned in ASCENDING id order. hasMore reports whether still-older steps
// exist before the returned window, so the client can stop loading earlier history
// on scroll-up. Summary-only columns (detail is lazy-loaded via ConvActivityDetail).
func (d *DB) ConvActivityPage(convID, before int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	const cols = `id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`
	// fetch one extra row to detect whether older history remains before this window.
	rows, err := d.Query(`SELECT `+cols+`
FROM conversation_activities
WHERE conversation_id=$1 AND ($2 <= 0 OR id < $2)
ORDER BY id DESC LIMIT $3`, convID, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	desc := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, false, err
		}
		desc = append(desc, a)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(desc) > limit
	if hasMore {
		desc = desc[:limit]
	}
	// reverse the newest-first window into ascending id order for display.
	out := make([]Activity, len(desc))
	for i, a := range desc {
		out[len(desc)-1-i] = a
	}
	return out, hasMore, nil
}

// ConvActivityDetail lazily returns the full detail blob for one step.
func (d *DB) ConvActivityDetail(convID, id int64) (string, error) {
	var s sql.NullString
	err := d.QueryRow(`SELECT detail FROM conversation_activities WHERE id=$1 AND conversation_id=$2`, id, convID).Scan(&s)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return s.String, err
}

// ---------- 对话数据体积记账 + 5GB 硬限 ----------
//
// 为什么按对话记账:一个对话能无限涨的是大文本——活动 detail(整段工具输出)与它
// 关联的 llm_records 请求/响应报文。两者都以 conversation_id / session_id="conv-<id>"
// 归属到同一对话,所以体积就是这两处文本列的 octet_length 之和,不需要再爬别的表。
//
// 为什么入库后重算而不是增量累加:增量累加会在 UPDATE/失败重试/后台改写时漂移,而
// 重算一次是两条 SUM 子查询,写路径(每步一次)承担得起;漂移的后果是硬限失灵。

const (
	// ConvDataLimit 是单个对话的数据量硬上限(5 GiB)。依据:对话是长驻线程,上下文
	// 早已被 compaction 压到窗口内,落库的大文本对运行无益,只用于回看;给它 5 GiB
	// 既能装下几百步长跑,又不至于让一次备份/迁移被单个线程拖爆。
	ConvDataLimit int64 = 5 << 30
	// convTrimRowBatch 是每一轮、每一级最多取多少条候选(最旧优先)。上限保证超限时
	// 一轮 SQL 不会拉回整条线程的 id/报文列表。
	convTrimRowBatch = 2000
	// convTrimMaxPasses 是每一级最多跑几轮。级数(convTrimTiers)固定为 4,所以一次
	// 裁剪的总轮次上界是 4*convTrimMaxPasses;配合「活动与最新一条报文都排除在外」,
	// 即使单条巨大也一定收敛,不会死循环。
	convTrimMaxPasses = 3
)

// convActivityTextBytes 是一条活动所有自由文本列的字节数(SUM 用表达式)。
const convActivityTextBytes = `octet_length(COALESCE(detail,'')) + octet_length(COALESCE(summary,'')) + octet_length(COALESCE(tool,'')) + octet_length(COALESCE(tool_use_id,'')) + octet_length(COALESCE(worker,''))`

// convLLMTextBytes 是一条 llm_records 的报文体积(请求/响应体 + 原始帧 + 错误文本)。
const convLLMTextBytes = `octet_length(COALESCE(request_body,'')) + octet_length(COALESCE(response_body,'')) + octet_length(COALESCE(raw_request,'')) + octet_length(COALESCE(raw_response,'')) + octet_length(COALESCE(error,''))`

// ConvBytesSumSQL 算一个对话的总体积:活动文本 + 该对话 session 的 LLM 报文。
// 参数 $1=conversation_id,$2=llm_records.session_id。
const ConvBytesSumSQL = `SELECT
	(SELECT COALESCE(sum(` + convActivityTextBytes + `),0) FROM conversation_activities WHERE conversation_id=$1)
	+ (SELECT COALESCE(sum(` + convLLMTextBytes + `),0) FROM llm_records WHERE session_id=$2)`

// ConvTrimCandidatesSQL 取最旧的裁剪候选(排除 keepID=最新一条,它永远保留)。
const ConvTrimCandidatesSQL = `SELECT id, ` + convActivityTextBytes + ` AS b
FROM conversation_activities WHERE conversation_id=$1 AND id<>$2 ORDER BY id LIMIT $3`

// ConvSessionKey 返回一个对话在 llm_records.transcript 里的 session id 形态。
// 与 server 侧 convBusyKey 同构("conv-<id>"),两处必须一致,否则记账漏掉报文。
func ConvSessionKey(convID int64) string { return "conv-" + strconv.FormatInt(convID, 10) }

// ConvActivitySize 是一条活动 id + 它的文本字节数(裁剪决策的输入)。
type ConvActivitySize struct {
	ID    int64
	Bytes int64
}

// ConvTrimResult 汇总一次裁剪:删了多少条、多少字节、裁完剩余多少、是否单条过大。
// 报文层(见 conversation_quota.go)单独计数——它既不删活动也不该混进活动口径。
type ConvTrimResult struct {
	Trimmed        int   `json:"trimmed"`         // 裁掉的活动数
	TrimmedBytes   int64 `json:"trimmed_bytes"`   // 裁掉的活动字节
	TrimmedRecords int   `json:"trimmed_records"` // 整行删掉的报文记录数
	ClearedFields  int   `json:"cleared_fields"`  // 清空的报文字段数(列)
	RecordBytes    int64 `json:"record_bytes"`    // 报文层释放的字节(清字段 + 删行)
	Bytes          int64 `json:"bytes"`           // 裁剪后的总体积
	Overflow       bool  `json:"overflow"`        // 删无可删仍超限 → 保留最新一条并打标记
}

// convTrimTier 是硬限裁剪的一级。级序固定:先报文重字段、再报文体、再整行删报文,
// 最后才轮到活动行——报文常常才是体积来源,先删活动往往删光也不够。
type convTrimTier int

const (
	convTrimRecordRaw convTrimTier = iota
	convTrimRecordBody
	convTrimRecordDelete
	convTrimActivity
)

// convTrimTiers 就是级序本身(测试直接断言这张表)。
var convTrimTiers = []convTrimTier{convTrimRecordRaw, convTrimRecordBody, convTrimRecordDelete, convTrimActivity}

// convTierStep 是一级里「要动哪些行 + 释放多少字节」的决策结果。
type convTierStep struct {
	ids      []int64
	freed    int64
	fields   int
	overflow bool
}

// ConvAppendResult 是「入库 + 记账 + 必要时裁剪」的返回:新活动 id、当前体积、裁剪结果。
type ConvAppendResult struct {
	ID    int64
	Bytes int64
	Trim  ConvTrimResult
}

// RecomputeConversationBytes 重算并落库一个对话的 data_bytes,返回重算值。
func (d *DB) RecomputeConversationBytes(convID int64) (int64, error) {
	var total int64
	if err := d.QueryRow(ConvBytesSumSQL, convID, ConvSessionKey(convID)).Scan(&total); err != nil {
		return 0, err
	}
	if _, err := d.Exec(`UPDATE conversations SET data_bytes=$2 WHERE id=$1`, convID, total); err != nil {
		return 0, err
	}
	return total, nil
}

// ConversationBytes 读一个对话已记账的体积(缺失 id 返回 0)。
func (d *DB) ConversationBytes(convID int64) (int64, error) {
	var n int64
	err := d.QueryRow(`SELECT data_bytes FROM conversations WHERE id=$1`, convID).Scan(&n)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return n, err
}

// PlanConvTrim 决定要删哪些活动:按给定顺序(最旧优先)删到回落为止;
// 若候选全删光仍超限(单条过大),置 overflow 且不再继续(调用方保留最新一条)。
func PlanConvTrim(sizes []ConvActivitySize, total, limit int64) (del []int64, freed int64, overflow bool) {
	if total <= limit {
		return nil, 0, false
	}
	for _, s := range sizes {
		if total-freed <= limit {
			break
		}
		del = append(del, s.ID)
		freed += s.Bytes
	}
	overflow = total-freed > limit
	return del, freed, overflow
}

// planConvTier 取一级在该轮的单份候选并跑该级判据:最旧优先、回落即停。
// 一轮只查一次候选,不逐条 SUM——体积由调用方传入的 total 承担。
func (d *DB) planConvTier(convID int64, session string, tier convTrimTier, keepLLM, keepAct, total int64) (convTierStep, error) {
	var step convTierStep
	switch tier {
	case convTrimRecordRaw, convTrimRecordBody:
		sqlText, field := ConvLLMBodyCandidatesSQL, ConvLLMFieldBody
		if tier == convTrimRecordRaw {
			sqlText, field = ConvLLMRawCandidatesSQL, ConvLLMFieldRaw
		}
		rows, err := d.Query(sqlText, session, convTrimRowBatch)
		if err != nil {
			return step, err
		}
		var sizes []ConvLLMRecordSize
		for rows.Next() {
			var s ConvLLMRecordSize
			if err := rows.Scan(&s.ID, &s.RawReq, &s.RawResp, &s.ReqBody, &s.RespBody); err != nil {
				rows.Close()
				return step, err
			}
			sizes = append(sizes, s)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return step, err
		}
		rows.Close()
		step.ids, step.freed, step.overflow = PlanConvLLMTrim(sizes, field, total, ConvDataLimit)
		step.fields = convLLMClearedFields(sizes, step.ids, field)
	case convTrimRecordDelete:
		rows, err := d.Query(ConvLLMDeleteCandidatesSQL, session, keepLLM, convTrimRowBatch)
		if err != nil {
			return step, err
		}
		var sizes []ConvLLMRecordSize
		for rows.Next() {
			// 整行字节扫进 Err:freedBy(ConvLLMFieldDelete) 只再加其余四列(此时为 0),
			// 正好等于整行,不与清字段的预算混淆。
			var s ConvLLMRecordSize
			if err := rows.Scan(&s.ID, &s.Err); err != nil {
				rows.Close()
				return step, err
			}
			sizes = append(sizes, s)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return step, err
		}
		rows.Close()
		step.ids, step.freed, step.overflow = PlanConvLLMTrim(sizes, ConvLLMFieldDelete, total, ConvDataLimit)
	case convTrimActivity:
		rows, err := d.Query(ConvTrimCandidatesSQL, convID, keepAct, convTrimRowBatch)
		if err != nil {
			return step, err
		}
		var sizes []ConvActivitySize
		for rows.Next() {
			var s ConvActivitySize
			if err := rows.Scan(&s.ID, &s.Bytes); err != nil {
				rows.Close()
				return step, err
			}
			sizes = append(sizes, s)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return step, err
		}
		rows.Close()
		step.ids, step.freed, step.overflow = PlanConvTrim(sizes, total, ConvDataLimit)
	}
	return step, nil
}

// applyConvTier 落一级的写:清字段只 UPDATE 列、整行删才 DELETE。
func (d *DB) applyConvTier(tier convTrimTier, ids []int64) error {
	var sqlText string
	switch tier {
	case convTrimRecordRaw:
		sqlText = ConvLLMClearRawSQL
	case convTrimRecordBody:
		sqlText = ConvLLMClearBodySQL
	case convTrimRecordDelete:
		sqlText = ConvLLMDeleteSQL
	case convTrimActivity:
		sqlText = `DELETE FROM conversation_activities WHERE id=ANY($1::bigint[])`
	}
	_, err := d.Exec(sqlText, ids)
	return err
}

// trimConversation 按 convTrimTiers 的级序裁剪到硬限内:每级都最旧优先、回落即停,
// 级内最多 convTrimMaxPasses 轮、每轮最多 convTrimRowBatch 行。最新一条活动与最新一条
// 报文永不删,所以候选总有界 ⇒ 必收敛;报文层删无可删(只剩最新一条且它自己就超限)时
// 打 overflow 并跳过活动层,不再空转。
func (d *DB) trimConversation(convID, keepID, total int64) (ConvTrimResult, error) {
	res := ConvTrimResult{Bytes: total}
	session := ConvSessionKey(convID)
	var keepLLM int64
	if err := d.QueryRow(ConvLLMKeepSQL, session).Scan(&keepLLM); err != nil {
		return res, err
	}
	for _, tier := range convTrimTiers {
		if res.Bytes <= ConvDataLimit {
			break
		}
		if tier == convTrimActivity {
			if keepID == 0 {
				continue // 无活动可裁
			}
			hopeless, err := d.convLLMHopeless(keepLLM)
			if err != nil {
				return res, err
			}
			if hopeless {
				res.Overflow = true
				break
			}
		}
		for pass := 0; pass < convTrimMaxPasses && res.Bytes > ConvDataLimit; pass++ {
			step, err := d.planConvTier(convID, session, tier, keepLLM, keepID, res.Bytes)
			if err != nil {
				return res, err
			}
			if len(step.ids) == 0 {
				break
			}
			if err := d.applyConvTier(tier, step.ids); err != nil {
				return res, err
			}
			// 本条判据结论只用于提前收尾(候选未满一批即已不足 ⇒ 本级没有下一轮可做),
			// 是否「最终仍超限」一律以收尾时的 res.Bytes 为准,免得一批不够就误亮 overflow。
			exhausted := step.overflow && len(step.ids) < convTrimRowBatch
			if tier == convTrimActivity {
				res.Trimmed += len(step.ids)
				res.TrimmedBytes += step.freed
			} else {
				res.ClearedFields += step.fields
				if tier == convTrimRecordDelete {
					res.TrimmedRecords += len(step.ids)
				}
				res.RecordBytes += step.freed
			}
			// 写完才重算一次:清字段改的是同一批行,增量拼不出来,只能整体重算。
			if res.Bytes, err = d.RecomputeConversationBytes(convID); err != nil {
				return res, err
			}
			if exhausted {
				break
			}
		}
	}
	// overflow 是收尾结论:裁完全部级序仍超限才算(不是某一批不够就算)。
	res.Overflow = res.Bytes > ConvDataLimit
	logConvTrim(convID, res)
	// 标记是累计量:累计裁掉数加上本次、overflow 一旦出现就保持(直到人工重算)。
	if res.Trimmed > 0 || res.Overflow {
		if _, err := d.Exec(`UPDATE conversations SET trimmed_activities=trimmed_activities+$2,
trim_overflow=(trim_overflow OR $3) WHERE id=$1`, convID, res.Trimmed, res.Overflow); err != nil {
			return res, err
		}
	}
	return res, nil
}

// TrimConversation 对一个对话强制执行硬限:重算体积,超限则按级序裁剪(报文重字段 →
// 报文体 → 整行删报文 → 活动)。供写路径(见 AppendConvActivityEnforced)与人工/工具
// 触发的补裁调用。
func (d *DB) TrimConversation(convID int64) (ConvTrimResult, error) {
	total, err := d.RecomputeConversationBytes(convID)
	if err != nil {
		return ConvTrimResult{}, err
	}
	if total <= ConvDataLimit {
		return ConvTrimResult{Bytes: total}, nil
	}
	var keepID int64
	if err := d.QueryRow(`SELECT COALESCE(max(id),0) FROM conversation_activities WHERE conversation_id=$1`, convID).Scan(&keepID); err != nil {
		return ConvTrimResult{Bytes: total}, err
	}
	return d.trimConversation(convID, keepID, total)
}

// AppendConvActivityEnforced 是对话写入路径的唯一入口:入库 → 重算体积 → 超限即裁。
// 返回裁剪计数,调用方负责记录(日志/响应),不要静默丢弃。
func (d *DB) AppendConvActivityEnforced(convID int64, a Activity) (ConvAppendResult, error) {
	id, err := d.AppendConvActivity(convID, a)
	if err != nil {
		return ConvAppendResult{}, err
	}
	total, err := d.RecomputeConversationBytes(convID)
	if err != nil {
		return ConvAppendResult{ID: id}, err
	}
	out := ConvAppendResult{ID: id, Bytes: total}
	if total <= ConvDataLimit {
		return out, nil
	}
	out.Trim, err = d.trimConversation(convID, id, total)
	return out, err
}
