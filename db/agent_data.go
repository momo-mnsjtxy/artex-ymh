package db

// agent_data.go：失败/已终止 agent 的产物清理（plan agent 的 cleanup_agent_data 工具
// 与运维脚本共用同一套判定）。
//
// 清理单位是「一次死掉的 run」：
//   - worker run = 一条终态意图（stopped/exhausted/deleted），产物是它的工作目录
//     （含 cmd-output/ 大输出落盘）、transcript、activity 大文本、llm_records 报文；
//   - 整任务 = 已结束的任务（done/failed/timeout），产物是整个任务目录 + 该任务全部
//     activity/报文；
//   - 对话 = 最后一轮失败或被人手动停止、且已静默的会话。
//
// 判定分两层，缺一不可：状态必须终态（state/status），AND 最后活动必须已过静默窗
// ——只看状态会把「刚被标 stopped 但还在收尾落盘」的 run 当死物删掉。
//
// 目录布局与 agent 侧一致：<data>/tasks/<task>/i<intent>/、<data>/sessions/conv-<id>/、
// <data>/transcripts/<sessionID>.jsonl(+ 同名目录)。会话 id 形态见
// WorkerSessionID / ConvSessionKey——这里镜像一份，因为 agent 包反向依赖 db 不方便。

import (
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// AgentDataAliveWindow 是「还活着」的静默窗：最后活动在此窗内一律不动。
	// 依据：一轮 agent 的步间隔通常在秒级，跨过 15 分钟无任何落盘基本等于已死；
	// 宁可晚一轮清，也不删正在收尾的 run。
	AgentDataAliveWindow = 15 * time.Minute
	// maxAgentDataTargets 是一次调用最多处理的意图数：防止一个大任务把工具调用拉成
	// 长事务。超出部分不丢，下一次调用从头算（已清的 run 不再出现在终态待清集合里）。
	maxAgentDataTargets = 50
	// agentDataDirBatch 是单条 DELETE 的 id 上限（大 run 的 activity 可能上万条）。
	agentDataDirBatch = 5000

	// 目录/文件名（与 agent/worker.go、agent/chat.go 的落盘位置一致）。
	agentTaskDirName       = "tasks"
	agentConvDirName       = "sessions"
	agentTranscriptDirName = "transcripts"
	agentCmdOutName        = "cmd-output"
)

// AgentDataScope 是一次清理请求：任务 / 意图 / 对话三选一（可 task+intent 组合）。
type AgentDataScope struct {
	DataDir        string // 数据根（config data dir）；空 = 跳过文件清理
	TaskID         int64
	IntentID       int64
	ConversationID int64
	DryRun         bool
	Now            time.Time // 零值 = time.Now()，测试可注入
}

// AgentDataTarget 是一个被清理（或将被清理）的 run。
type AgentDataTarget struct {
	Label string   `json:"label"`
	Files int      `json:"files"`
	Bytes int64    `json:"bytes"`
	Rows  int64    `json:"rows"`
	Dirs  []string `json:"paths"`
	Note  string   `json:"note,omitempty"`
}

// AgentDataReport 是清理结果：逐 run 明细 + 合计 + 被保留（活着/状态不终态）的清单。
type AgentDataReport struct {
	DryRun     bool              `json:"dry_run"`
	Targets    []AgentDataTarget `json:"targets"`
	Skipped    []string          `json:"skipped"`
	TotalFiles int               `json:"total_files"`
	TotalBytes int64             `json:"total_bytes"`
	TotalRows  int64             `json:"total_rows"`
}

// IntentStateIsDead 报告一个意图状态是否属于「失败/已终止」。paused/blocked 可续跑，
// 其工作目录下一次 run 仍要用，故不算死。
func IntentStateIsDead(state string) bool {
	switch state {
	case "stopped", "exhausted", "deleted":
		return true
	}
	return false
}

// TaskStatusIsTerminal 报告任务状态是否已结束（不再有 run 落盘）。
func TaskStatusIsTerminal(status string) bool {
	switch status {
	case "done", "failed", "timeout":
		return true
	}
	return false
}

// ConvStepIsDead 判定对话最后一步是否代表失败/被终止：错误步骤，或手动停止标记。
func ConvStepIsDead(kind string, isError bool, summary string) bool {
	if isError {
		return true
	}
	return kind == "text" && strings.Contains(summary, "已手动停止")
}

// AgentDataAlive 报告最后活动时间是否仍在静默窗内。
func AgentDataAlive(last, now time.Time) bool {
	if last.IsZero() {
		return false
	}
	return now.Sub(last) < AgentDataAliveWindow
}

// AgentDataRunDir 是某次 worker run 的专属工作目录（cmd-output/ 在其下）。
func AgentDataRunDir(dataDir string, taskID, intentID int64) string {
	return filepath.Join(dataDir, agentTaskDirName, strconv.FormatInt(taskID, 10), "i"+strconv.FormatInt(intentID, 10))
}

// AgentDataTaskDir 是一个任务的产物根目录。
func AgentDataTaskDir(dataDir string, taskID int64) string {
	return filepath.Join(dataDir, agentTaskDirName, strconv.FormatInt(taskID, 10))
}

// AgentDataConvDir 是一个对话的工作目录。
func AgentDataConvDir(dataDir string, convID int64) string {
	return filepath.Join(dataDir, agentConvDirName, ConvSessionKey(convID))
}

// AgentDataTranscriptPaths 是一个 session 的 raw transcript（文件 + 目录两种形态）。
func AgentDataTranscriptPaths(dataDir, sessionID string) []string {
	base := filepath.Join(dataDir, agentTranscriptDirName, sessionID)
	return []string{base + ".jsonl", base}
}

// WorkerSessionKey 镜像 agent.WorkerSessionID（意图的 transcript session 名）。
func WorkerSessionKey(expID, intentID int64) string {
	return fmt.Sprintf("exp%d-worker-i%d", expID, intentID)
}

// WalkAgentData 统计一个目录（含子目录）里的文件数与总字节。目录不存在按 0 计。
func WalkAgentData(dir string) (files int, bytes int64) {
	if dir == "" {
		return 0, 0
	}
	_ = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		info, ierr := e.Info()
		if ierr != nil {
			return nil
		}
		files++
		bytes += info.Size()
		return nil
	})
	return files, bytes
}

// purgePaths 统计并在非 dry_run 时删除一批路径（目录递归删）。缺失路径静默跳过。
func purgePaths(paths []string, dryRun bool) (files int, bytes int64) {
	for _, p := range paths {
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if info.IsDir() {
			f, b := WalkAgentData(p)
			files += f
			bytes += b
			if !dryRun {
				_ = os.RemoveAll(p)
			}
			continue
		}
		files++
		bytes += info.Size()
		if !dryRun {
			_ = os.Remove(p)
		}
	}
	return files, bytes
}

// purgeRows 数（dryRun）或删 table 中满足 where 的行，返回行数。PG 的 DELETE 没有
// LIMIT，chunked 时用 id IN (SELECT … LIMIT n) 分块——一条大 run 的 activity 可能上万行。
func (s *ExplorationStore) purgeRows(table, where string, chunked, dryRun bool, args ...any) (int64, error) {
	if dryRun {
		var n int64
		err := s.db.QueryRow("SELECT count(*) FROM "+table+" WHERE "+where, args...).Scan(&n)
		return n, err
	}
	query := "DELETE FROM " + table + " WHERE id IN (SELECT id FROM " + table + " WHERE " + where
	if chunked {
		query += fmt.Sprintf(" LIMIT $%d", len(args)+1)
		args = append(args, agentDataDirBatch)
	}
	rows, err := s.db.Query(query + ") RETURNING id")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var n int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return n, err
		}
		n++
	}
	return n, rows.Err()
}

// PurgeDeadAgentData 清理失败/已终止 agent 的产物。dry_run 只报不删。
// 活着的（静默窗内）与状态未终态的一律跳过，并在 Skipped 里报明原因。
func (s *ExplorationStore) PurgeDeadAgentData(sc AgentDataScope) (*AgentDataReport, error) {
	now := sc.Now
	if now.IsZero() {
		now = time.Now()
	}
	rep := &AgentDataReport{DryRun: sc.DryRun, Targets: []AgentDataTarget{}, Skipped: []string{}}
	switch {
	case sc.ConversationID > 0:
		if err := s.purgeConversationData(sc, now, rep); err != nil {
			return nil, err
		}
	case sc.IntentID > 0:
		if err := s.purgeIntentData(sc, sc.IntentID, now, rep); err != nil {
			return nil, err
		}
	case sc.TaskID > 0:
		if err := s.purgeTaskData(sc, sc.TaskID, now, rep); err != nil {
			return nil, err
		}
	}
	for _, t := range rep.Targets {
		rep.TotalFiles += t.Files
		rep.TotalBytes += t.Bytes
		rep.TotalRows += t.Rows
	}
	return rep, nil
}

func (rep *AgentDataReport) skip(label, reason string) {
	rep.Skipped = append(rep.Skipped, label+"："+reason)
}

// purgeIntentData 清一条终态意图的全部产物。
func (s *ExplorationStore) purgeIntentData(sc AgentDataScope, intentID int64, now time.Time, rep *AgentDataReport) error {
	var state string
	var expID int64
	var updated time.Time
	err := s.db.QueryRow(`SELECT state, exploration_id, updated_at FROM exploration_nodes
WHERE id=$1 AND kind='intent' AND exploration_id=$2`, intentID, s.expID).Scan(&state, &expID, &updated)
	if err == sql.ErrNoRows {
		rep.skip(fmt.Sprintf("intent %d", intentID), "不属于本任务")
		return nil
	}
	if err != nil {
		return err
	}
	label := fmt.Sprintf("intent %d", intentID)
	if !IntentStateIsDead(state) {
		rep.skip(label, "状态 "+state+" 未终态")
		return nil
	}
	if AgentDataAlive(updated, now) {
		rep.skip(label, "静默窗内（可能仍在收尾）")
		return nil
	}
	taskID := sc.TaskID
	if taskID <= 0 {
		if err := s.db.QueryRow(`SELECT COALESCE((SELECT id FROM tasks WHERE exploration_id=$1 ORDER BY id LIMIT 1),0)`, expID).Scan(&taskID); err != nil {
			return err
		}
	}
	target := AgentDataTarget{Label: label, Note: "state=" + state, Dirs: []string{}}
	session := WorkerSessionKey(expID, intentID)
	if sc.DataDir != "" && taskID > 0 {
		paths := []string{AgentDataRunDir(sc.DataDir, taskID, intentID)}
		paths = append(paths, AgentDataTranscriptPaths(sc.DataDir, session)...)
		target.Dirs = paths
		target.Files, target.Bytes = purgePaths(paths, sc.DryRun)
	}
	rows, err := s.purgeRows("activity", "node_id=$1", true, sc.DryRun, intentID)
	if err != nil {
		return err
	}
	llm, err := s.purgeRows("llm_records", "session_id=$1", false, sc.DryRun, session)
	if err != nil {
		return err
	}
	target.Rows = rows + llm
	rep.Targets = append(rep.Targets, target)
	return nil
}

// purgeConversationData 清一个失败/被停止且已静默的对话产物。
func (s *ExplorationStore) purgeConversationData(sc AgentDataScope, now time.Time, rep *AgentDataReport) error {
	convID := sc.ConversationID
	var exists int64
	if err := s.db.QueryRow(`SELECT id FROM conversations WHERE id=$1`, convID).Scan(&exists); err == sql.ErrNoRows {
		rep.skip(fmt.Sprintf("conversation %d", convID), "对话不存在")
		return nil
	} else if err != nil {
		return err
	}
	var kind, summary sql.NullString
	var isError bool
	var last time.Time
	err := s.db.QueryRow(`SELECT COALESCE(kind,''), is_error, COALESCE(summary,''), created_at
FROM conversation_activities WHERE conversation_id=$1 ORDER BY id DESC LIMIT 1`, convID).
		Scan(&kind, &isError, &summary, &last)
	if err == sql.ErrNoRows {
		rep.skip(fmt.Sprintf("conversation %d", convID), "尚无任何活动")
		return nil
	}
	if err != nil {
		return err
	}
	label := fmt.Sprintf("conversation %d", convID)
	if !ConvStepIsDead(kind.String, isError, summary.String) {
		rep.skip(label, "最后一轮未失败（正常结束）")
		return nil
	}
	if AgentDataAlive(last, now) {
		rep.skip(label, "静默窗内（可能仍在跑）")
		return nil
	}
	session := ConvSessionKey(convID)
	target := AgentDataTarget{Label: label, Note: "last step failed/stopped", Dirs: []string{}}
	if sc.DataDir != "" {
		paths := []string{AgentDataConvDir(sc.DataDir, convID)}
		paths = append(paths, AgentDataTranscriptPaths(sc.DataDir, session)...)
		target.Dirs = paths
		target.Files, target.Bytes = purgePaths(paths, sc.DryRun)
	}
	rows, err := s.purgeRows("conversation_activities", "conversation_id=$1", false, sc.DryRun, convID)
	if err != nil {
		return err
	}
	llm, err := s.purgeRows("llm_records", "session_id=$1", false, sc.DryRun, session)
	if err != nil {
		return err
	}
	target.Rows = rows + llm
	if !sc.DryRun {
		if _, err := s.db.RecomputeConversationBytes(convID); err != nil {
			return err
		}
	}
	rep.Targets = append(rep.Targets, target)
	return nil
}

// purgeTaskData 清一个已结束任务的产物：先逐条清它的终态意图，任务本身终态时再清
// 整任务目录与剩余 activity/报文。
func (s *ExplorationStore) purgeTaskData(sc AgentDataScope, taskID int64, now time.Time, rep *AgentDataReport) error {
	var status string
	var expID int64
	var updated time.Time
	err := s.db.QueryRow(`SELECT status, exploration_id, updated_at FROM tasks WHERE id=$1`, taskID).
		Scan(&status, &expID, &updated)
	if err == sql.ErrNoRows {
		rep.skip(fmt.Sprintf("task %d", taskID), "任务不存在")
		return nil
	}
	if err != nil {
		return err
	}
	if expID != s.expID {
		rep.skip(fmt.Sprintf("task %d", taskID), "不属于本任务")
		return nil
	}

	rows, err := s.db.Query(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'
ORDER BY id LIMIT $2`, expID, maxAgentDataTargets)
	if err != nil {
		return err
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	sub := sc
	sub.TaskID = taskID
	for _, id := range ids {
		if err := s.purgeIntentData(sub, id, now, rep); err != nil {
			return err
		}
	}

	label := fmt.Sprintf("task %d", taskID)
	if !TaskStatusIsTerminal(status) {
		rep.skip(label, "任务状态 "+status+" 未结束")
		return nil
	}
	if AgentDataAlive(updated, now) {
		rep.skip(label, "静默窗内（可能仍在收尾）")
		return nil
	}
	target := AgentDataTarget{Label: label, Note: "status=" + status + "（任务级剩余产物）", Dirs: []string{}}
	if sc.DataDir != "" {
		paths := []string{AgentDataTaskDir(sc.DataDir, taskID)}
		paths = append(paths, AgentDataTranscriptPaths(sc.DataDir, fmt.Sprintf("exp%d-main", expID))...)
		paths = append(paths, AgentDataTranscriptPaths(sc.DataDir, fmt.Sprintf("exp%d-planner", expID))...)
		target.Dirs = paths
		target.Files, target.Bytes = purgePaths(paths, sc.DryRun)
	}
	act, err := s.purgeRows("activity", "exploration_id=$1", true, sc.DryRun, expID)
	if err != nil {
		return err
	}
	llm, err := s.purgeRows("llm_records", "COALESCE(task_id,'')=$1", false, sc.DryRun, strconv.FormatInt(taskID, 10))
	if err != nil {
		return err
	}
	target.Rows = act + llm
	rep.Targets = append(rep.Targets, target)
	return nil
}
