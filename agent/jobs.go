package agent

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// 本文件落地【进程回收】的口径：一次 run 一个 runState，run 结束按分类收尾。
//
//   - 前台派生的（含跑超时被 SDK 自动转后台的）：随 run 一起 KillAll——它们本来就
//     是"模型在等的命令"，run 结束还挂着只会让下一个 run 看不见也管不到。超时自动
//     转后台一并归入此类，理由是它和前台派生的唯一区别只是"等超时了"，一旦允许它
//     活过 run，模型拿到的 task id 在下一个 run 里就查不到了（每个 run 一个
//     task.Manager），留在磁盘上等于孤儿。
//   - 显式 run_in_background:true 的：活过本 run，登记到所属任务/会话名下，由下一个
//     run 的归属清点、TaskStop 手动 kill、或 TTL 看门狗回收。这才对得上"后台任务活到
//     会话/任务结束或手动 kill"。
//
// SDK 的 session.Close() 会 KillAll，所以留下存活后台任务时本轮【不】Close 会话：
// 会话对象本身没有别的资源，manager 由 registry 继续持有，收尾时连带 Cleanup（temp
// dir 一并删除）。

// bgClass 是进程的归属分类。
type bgClass int

const (
	bgForeground bgClass = iota // 随 run 死（含超时自动转后台）
	bgDetached                  // 活过 run
)

// runState 是一次 run 的进程账本。mgr 由第一次工具调用时的 ToolContext 反向捕获
// （SDK 不给 session 暴露 manager）。
type runState struct {
	owner string

	mu      sync.Mutex
	mgr     *actool.Manager
	spawned map[string]bgClass
	ended   bool
	started time.Time
	ttl     time.Duration
	seqNo   int
}

// bgRecord 是登记在 owner 名下的一条存活后台任务。
type bgRecord struct {
	owner     string
	mgr       *actool.Manager
	id        string
	command   string
	outPath   string
	startedAt time.Time
	ttl       time.Duration
}

var bgRegistry = struct {
	mu      sync.Mutex
	byOwner map[string][]*bgRecord
	wdOnce  sync.Once
}{byOwner: map[string][]*bgRecord{}}

// beginRun 开一本新账本：先清掉该 owner 名下已终结的记录（顺带 Cleanup 掉无人再用的
// manager），并确保 TTL 看门狗在跑。
func beginRun(owner string) *runState {
	bgRegistry.wdOnce.Do(func() { go bgWatchdog() })
	pruneOwner(owner, true)
	return &runState{owner: owner, spawned: map[string]bgClass{}, started: time.Now()}
}

// attach 记下本 run 的 task manager（同一 run 重复调用幂等）。
func (r *runState) attach(m *actool.Manager) {
	if r == nil || m == nil {
		return
	}
	r.mu.Lock()
	r.mgr = m
	r.mu.Unlock()
}

// manager 返回已捕获的 manager（可能为 nil：本轮还没调用过 Bash）。
func (r *runState) manager() *actool.Manager {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mgr
}

// noteSpawn 登记一条本轮新派生的进程。
func (r *runState) noteSpawn(id string, class bgClass) {
	if r == nil || id == "" {
		return
	}
	r.mu.Lock()
	r.spawned[id] = class
	r.mu.Unlock()
}

// detachedAlive 统计该 owner 下【仍在跑】的显式后台任务（历史登记 + 本轮），用于上限判定。
func (r *runState) detachedAlive() int {
	n := 0
	bgRegistry.mu.Lock()
	for _, rec := range bgRegistry.byOwner[r.owner] {
		if info, ok := rec.mgr.Get(rec.id); ok && info.Status == actool.TaskRunning {
			n++
		}
	}
	bgRegistry.mu.Unlock()
	r.mu.Lock()
	mgr := r.mgr
	spawned := make(map[string]bgClass, len(r.spawned))
	for id, c := range r.spawned {
		spawned[id] = c
	}
	r.mu.Unlock()
	if mgr != nil {
		for id, c := range spawned {
			if c != bgDetached {
				continue
			}
			if info, ok := mgr.Get(id); ok && info.Status == actool.TaskRunning {
				n++
			}
		}
	}
	return n
}

// end 收尾本轮：前台派生的（含超时自动转后台）Kill 掉，显式后台的登记保留。
// 返回值 = 是否留下了存活任务（true 时调用方不要 Close 会话）。
func (r *runState) end() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	if r.ended {
		r.mu.Unlock()
		return false
	}
	r.ended = true
	mgr := r.mgr
	spawned := r.spawned
	r.mu.Unlock()
	if mgr == nil {
		return false
	}
	kept := false
	for id, class := range spawned {
		info, ok := mgr.Get(id)
		if !ok || info.Status != actool.TaskRunning {
			continue
		}
		if class == bgDetached {
			ttl := r.ttl
			if ttl <= 0 {
				ttl = defaultBackgroundTTL
			}
			registerBg(bgRecord{owner: r.owner, mgr: mgr, id: id, command: info.Command,
				outPath: info.OutputPath, startedAt: info.StartTime, ttl: ttl})
			kept = true
			continue
		}
		mgr.Kill(id)
	}
	return kept
}

// defaultBackgroundTTL 是没拿到策略时的后台任务存活上限。
const defaultBackgroundTTL = 30 * time.Minute

// setTTL 登记本 run 的后台任务存活上限。
func (r *runState) setTTL(d time.Duration) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.ttl = d
	r.mu.Unlock()
}

// seq 返回本 run 的全局序号（拼 /tmp 临时目录名用）。
func (r *runState) seq() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seqNo = int(bgRunSeq.Add(1))
	return r.seqNo
}

var bgRunSeq atomic.Int64

// registerBg 把一条存活后台任务登记到 owner 名下（重复 id 覆盖）。
func registerBg(rec bgRecord) {
	bgRegistry.mu.Lock()
	defer bgRegistry.mu.Unlock()
	for i, old := range bgRegistry.byOwner[rec.owner] {
		if old.id == rec.id && old.mgr == rec.mgr {
			bgRegistry.byOwner[rec.owner][i] = &rec
			return
		}
	}
	bgRegistry.byOwner[rec.owner] = append(bgRegistry.byOwner[rec.owner], &rec)
}

// backgroundPreamble 给本轮 user 输入追加一段"上个 run 还活着的后台任务"，让模型
// 知道它们存在、能用 Read 读输出、能用 TaskStop（按 id）尝试停掉。
func backgroundPreamble(owner string) string {
	pruneOwner(owner, false)
	bgRegistry.mu.Lock()
	recs := append([]*bgRecord(nil), bgRegistry.byOwner[owner]...)
	bgRegistry.mu.Unlock()
	if len(recs) == 0 {
		return ""
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].startedAt.Before(recs[j].startedAt) })
	var b strings.Builder
	b.WriteString("\n\n【仍在运行的后台任务（上一轮 run 遗留，用 Read 读输出文件；不再需要就停掉）】：")
	for _, rec := range recs {
		info, ok := rec.mgr.Get(rec.id)
		if !ok || info.Status != actool.TaskRunning {
			continue
		}
		fmt.Fprintf(&b, "\n- %s [%s] %s 输出：%s", rec.id, info.Status, shortCmd(rec.command), rec.outPath)
	}
	return b.String()
}

// pruneOwner 清掉 owner 名下已终结的记录；reapLeftovers 为 true 时把 manager 上还挂着
// 的（本轮之外的）残留任务一并 Kill 掉。最后一个记录被清掉时 Cleanup 其 manager。
func pruneOwner(owner string, reapLeftovers bool) {
	bgRegistry.mu.Lock()
	recs := bgRegistry.byOwner[owner]
	keep := recs[:0]
	var done []*bgRecord
	for _, rec := range recs {
		info, ok := rec.mgr.Get(rec.id)
		if !ok || info.Status.Terminal() {
			done = append(done, rec)
			continue
		}
		keep = append(keep, rec)
	}
	bgRegistry.byOwner[owner] = keep
	bgRegistry.mu.Unlock()

	cleanupOrphanManagers(done, reapLeftovers)
}

// cleanupOrphanManagers 收尾 manager：先 Kill 残留任务，再无记录引用它时 Cleanup
// （Cleanup 连带删除 temp dir）。
func cleanupOrphanManagers(done []*bgRecord, reapLeftovers bool) {
	if len(done) == 0 {
		return
	}
	seen := map[*actool.Manager]bool{}
	bgRegistry.mu.Lock()
	holders := map[*actool.Manager]int{}
	for _, recs := range bgRegistry.byOwner {
		for _, rec := range recs {
			holders[rec.mgr]++
		}
	}
	bgRegistry.mu.Unlock()
	for _, rec := range done {
		if seen[rec.mgr] || holders[rec.mgr] > 0 {
			continue
		}
		seen[rec.mgr] = true
		if reapLeftovers {
			rec.mgr.KillAll()
		}
		rec.mgr.Cleanup()
	}
}

// ReapOwner 回收某任务/会话名下的全部后台任务（含仍在跑的）。任务结束/会话结束处调用。
func ReapOwner(owner string) int {
	bgRegistry.mu.Lock()
	recs := bgRegistry.byOwner[owner]
	delete(bgRegistry.byOwner, owner)
	bgRegistry.mu.Unlock()
	n := 0
	seen := map[*actool.Manager]bool{}
	for _, rec := range recs {
		if info, ok := rec.mgr.Get(rec.id); ok && info.Status == actool.TaskRunning {
			rec.mgr.Kill(rec.id)
			n++
		}
		seen[rec.mgr] = true
	}
	for mgr := range seen {
		mgr.Cleanup()
	}
	return n
}

// ReapAll 回收所有归属的后台任务（进程退出前兜底）。
func ReapAll() int {
	bgRegistry.mu.Lock()
	owners := make([]string, 0, len(bgRegistry.byOwner))
	for o := range bgRegistry.byOwner {
		owners = append(owners, o)
	}
	bgRegistry.mu.Unlock()
	n := 0
	for _, o := range owners {
		n += ReapOwner(o)
	}
	return n
}

// ReapTask 回收某任务（worker/planner/mainagent）名下的后台任务。
func ReapTask(taskID int64) int { return ReapOwner(TaskOwner(taskID)) }

// ReapTaskID 同上，但接受 server 侧以字符串表示的任务 id。
func ReapTaskID(taskID string) int { return ReapOwner("task:" + taskID) }

// TaskOwner / ChatOwner 是归属键。
func TaskOwner(taskID int64) string { return fmt.Sprintf("task:%d", taskID) }

func ChatOwner(sessionID string) string { return "chat:" + sessionID }

// bgWatchdog 按 TTL 回收超龄的后台任务（每 30s 一扫）。
func bgWatchdog() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		reapExpired()
	}
}

// reapExpired 杀掉超过自身 TTL 的登记任务并清理其 manager。
func reapExpired() {
	now := time.Now()
	bgRegistry.mu.Lock()
	var expired []*bgRecord
	for owner, recs := range bgRegistry.byOwner {
		keep := recs[:0]
		for _, rec := range recs {
			if now.Sub(rec.startedAt) > rec.ttl {
				expired = append(expired, rec)
				continue
			}
			keep = append(keep, rec)
		}
		if len(keep) == 0 {
			delete(bgRegistry.byOwner, owner)
			continue
		}
		bgRegistry.byOwner[owner] = keep
	}
	bgRegistry.mu.Unlock()
	if len(expired) == 0 {
		return
	}
	seen := map[*actool.Manager]bool{}
	for _, rec := range expired {
		rec.mgr.Kill(rec.id)
		seen[rec.mgr] = true
	}
	for mgr := range seen {
		mgr.Cleanup()
	}
}

// shortCmd 取命令首行前 60 字符做标签。
func shortCmd(cmd string) string {
	cmd = strings.TrimSpace(strings.ReplaceAll(cmd, "\n", " "))
	if len(cmd) > 60 {
		return cmd[:57] + "..."
	}
	return cmd
}
