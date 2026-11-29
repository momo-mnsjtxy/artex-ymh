package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func testPolicy() config.SandboxPolicy {
	return config.SandboxPolicy{
		Enabled:        true,
		BashTimeoutCap: 5 * time.Second,
		MaxBackground:  3,
		MaxOutputBytes: 40000,
		BackgroundTTL:  time.Minute,
	}
}

// newTestSandbox 建一份带真 manager 的沙箱与 Bash 工具（进程真起真杀）。
func newTestSandbox(t *testing.T, pol config.SandboxPolicy, extraEnv ...string) (*Sandbox, *actool.CoreTool, *actool.ToolContext, string) {
	t.Helper()
	dir := t.TempDir()
	sid := "sandbox-test-" + strings.ReplaceAll(t.Name(), "/", "-")
	m, err := actool.NewManager(sid)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(m.Cleanup)
	sb := newSandbox("worker", sid, dir, filepath.Join(dir, "cmd-output"), pol, extraEnv)
	t.Cleanup(func() { ReapOwner(sb.run.owner) })
	tools := sb.Wrap([]actool.CoreTool{actool.NewBash()})
	tc := &actool.ToolContext{WorkingDir: dir, Tasks: m, MaxOutputChars: 4000}
	return sb, &tools[0], tc, dir
}

func bashCall(t *testing.T, tool *actool.CoreTool, tc *actool.ToolContext, command string, timeoutMS int, background bool) actool.Result {
	t.Helper()
	in, _ := json.Marshal(map[string]any{"command": command, "timeout_ms": timeoutMS, "run_in_background": background})
	res, err := (*tool).Call(context.Background(), in, tc)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	return res
}

func waitGone(t *testing.T, pid int, d time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if _, err := os.Stat("/proc/" + itoa(pid)); err != nil {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func readPid(t *testing.T, dir string) int {
	t.Helper()
	p := filepath.Join(dir, "pid.txt")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(p); err == nil {
			s := strings.TrimSpace(string(b))
			if s != "" {
				return atoiSafe(s)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("pid.txt 一直没出现")
	return 0
}

func atoiSafe(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// 越界写被拒（/etc 在 root 下不可写），run 目录内的写放行。
func TestSandboxRejectsEscapeWrite(t *testing.T) {
	sb, tool, tc, dir := newTestSandbox(t, testPolicy())

	res := bashCall(t, tool, tc, "echo hi > /etc/artex-sandbox-should-not-exist.txt", 5000, false)
	if !res.IsError {
		t.Fatalf("越界写应被拒，实际放行: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "沙箱拒绝写入") {
		t.Fatalf("错误说明缺少拒绝原因: %s", res.Flatten())
	}

	ok := bashCall(t, tool, tc, "echo hi > ok.txt", 5000, false)
	if ok.IsError {
		t.Fatalf("run 目录内的写应放行: %s", ok.Flatten())
	}
	if _, err := os.Stat(filepath.Join(dir, "ok.txt")); err != nil {
		t.Fatalf("ok.txt 未落地: %v", err)
	}
	if sb.EndRun() {
		t.Fatal("没有后台任务时 EndRun 应返回 false")
	}
}

// 写入目标解析：覆盖重定向/cp 目标/rm 多目标/chmod 跳过模式/curl -o。
func TestWriteTargetsParsing(t *testing.T) {
	cases := []struct {
		cmd  string
		want []string
	}{
		{"echo a > /tmp/a.txt", []string{"/tmp/a.txt"}},
		{"ls 2>/dev/null && echo b >> out.txt", []string{"/dev/null", "out.txt"}},
		{"cp -r src /opt/dst", []string{"/opt/dst"}},
		{"rm -rf a b /var/x", []string{"a", "b", "/var/x"}},
		{"chmod 755 /etc/foo", []string{"/etc/foo"}},
		{"curl -o out.bin http://x/y", []string{"out.bin"}},
		{"dd if=/dev/zero of=/root/z bs=1 count=1", []string{"/root/z"}},
		{"python3 x.py > log.txt 2>&1", []string{"log.txt"}},
		{"cmd >&2", []string{}},
	}
	for _, c := range cases {
		var got []string
		for _, argv := range splitCommand(c.cmd) {
			got = append(got, writeTargets(argv)...)
		}
		sort.Strings(got)
		want := append([]string(nil), c.want...)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q: targets = %v, want %v", c.cmd, got, want)
		}
	}
}

// env 清污：只放行白名单（含 BashEnv 注入项），密钥类一律不透传。
func TestSandboxEnvAllowlist(t *testing.T) {
	t.Setenv("SECRET_XYZ_TOKEN", "s3cr3t")
	t.Setenv("ARTEX_PG_DSN", "postgres://u:p@127.0.0.1/db")
	t.Setenv("ARTEX_UA", "outer-ua")
	t.Setenv("MY_ALLOWED_VAR", "yes")

	pol := testPolicy()
	pol.EnvAllow = []string{"MY_ALLOWED_VAR"}
	sb, tool, tc, _ := newTestSandbox(t, pol, "HTTP_PROXY=http://127.0.0.1:1", "ARTEX_UA=injected-ua")

	res := bashCall(t, tool, tc, "env", 5000, false)
	if res.IsError {
		t.Fatalf("env 执行失败: %s", res.Flatten())
	}
	out := res.Flatten()
	if strings.Contains(out, "SECRET_XYZ_TOKEN") || strings.Contains(out, "s3cr3t") {
		t.Errorf("密钥变量漏进子进程:\n%s", out)
	}
	if strings.Contains(out, "ARTEX_PG_DSN") || strings.Contains(out, "postgres://u:p@") {
		t.Errorf("DSN 漏进子进程:\n%s", out)
	}
	for _, want := range []string{"PATH=", "MY_ALLOWED_VAR=yes", "HTTP_PROXY=http://127.0.0.1:1", "ARTEX_UA=injected-ua"} {
		if !strings.Contains(out, want) {
			t.Errorf("应透传 %q，实际没有:\n%s", want, out)
		}
	}
	if strings.Contains(out, "outer-ua") {
		t.Errorf("BashEnv 注入项应覆盖父环境同名变量:\n%s", out)
	}
	if sb.EndRun() {
		t.Fatal("env 命令是前台调用，EndRun 不应留下任务")
	}
}

// 前台派生的进程（含超时被自动转后台的）在 run 收尾时被杀掉，进程真的消失。
func TestSandboxKillsForegroundOnRunEnd(t *testing.T) {
	sb, tool, tc, dir := newTestSandbox(t, testPolicy())

	res := bashCall(t, tool, tc, "echo $$ > pid.txt && exec sleep 300", 100, false)
	if !strings.Contains(res.Flatten(), "moved to background") {
		t.Fatalf("应走超时自动转后台，实际: %s", res.Flatten())
	}
	pid := readPid(t, dir)
	if pid == 0 {
		t.Fatal("拿不到子进程 pid")
	}
	infos := tc.Tasks.List()
	if len(infos) != 1 {
		t.Fatalf("应有 1 个任务，实际 %d", len(infos))
	}
	if kept := sb.EndRun(); kept {
		t.Fatal("自动转后台的前台任务不应存活过 run")
	}
	if info, _ := tc.Tasks.Get(infos[0].ID); info.Status != actool.TaskKilled {
		t.Fatalf("任务应被标记 killed，实际 %s", info.Status)
	}
	if !waitGone(t, pid, 3*time.Second) {
		t.Fatalf("进程 %d 未在 run 收尾后被回收", pid)
	}
}

// 显式 run_in_background 的任务活过 run，登记归属并可从外部回收。
func TestSandboxKeepsBackgroundTask(t *testing.T) {
	sb, tool, tc, dir := newTestSandbox(t, testPolicy())

	res := bashCall(t, tool, tc, "echo $$ > pid.txt && exec sleep 300", 5000, true)
	if res.IsError {
		t.Fatalf("后台启动失败: %s", res.Flatten())
	}
	pid := readPid(t, dir)
	infos := tc.Tasks.List()
	if len(infos) != 1 {
		t.Fatalf("应有 1 个任务，实际 %d", len(infos))
	}
	if kept := sb.EndRun(); !kept {
		t.Fatal("显式后台任务应存活过 run")
	}
	if info, _ := tc.Tasks.Get(infos[0].ID); info.Status != actool.TaskRunning {
		t.Fatalf("后台任务不应被误杀，实际 %s", info.Status)
	}
	if p := sb.Preamble(); !strings.Contains(p, infos[0].ID) {
		t.Errorf("归属提示里应带上遗留任务 id，实际 %q", p)
	}
	if n := ReapOwner(sb.run.owner); n != 1 {
		t.Fatalf("归属回收应停掉 1 个任务，实际 %d", n)
	}
	if !waitGone(t, pid, 3*time.Second) {
		t.Fatalf("回收后进程 %d 仍在", pid)
	}
}

// 同一归属的后台任务数超限被拒。
func TestSandboxRejectsTooManyBackground(t *testing.T) {
	pol := testPolicy()
	pol.MaxBackground = 1
	sb, tool, tc, _ := newTestSandbox(t, pol)

	if res := bashCall(t, tool, tc, "exec sleep 300", 5000, true); res.IsError {
		t.Fatalf("第一个后台任务应放行: %s", res.Flatten())
	}
	res := bashCall(t, tool, tc, "exec sleep 300", 5000, true)
	if !res.IsError || !strings.Contains(res.Flatten(), "上限") {
		t.Fatalf("超限应被拒，实际: %v %s", res.IsError, res.Flatten())
	}
	if len(tc.Tasks.List()) != 1 {
		t.Fatalf("超限那次不应起进程，实际任务数 %d", len(tc.Tasks.List()))
	}
	sb.EndRun()
}

// 后台任务三件套（TaskOutput/TaskStop/TaskList）必须真的注册进工具清单、可被模型调
// 到——它们由 SDK 在后台任务开启时注入，这里靠真调一次 TaskList 证明确实可达。
func TestBackgroundTaskToolsRegistered(t *testing.T) {
	pol := testPolicy()
	sb, _, _, _ := newTestSandbox(t, pol)
	tools := sb.Wrap([]actool.CoreTool{actool.NewBash()})

	turn := 0
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		evs := []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: "TaskList"},
			{Type: llm.SEToolInputJSON, Text: "{}"},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop},
		}
		if turn > 1 {
			evs = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				{Type: llm.SEMessageStop},
			}
		}
		for _, ev := range evs {
			if !yield(ev, nil) {
				return
			}
		}
	}}

	s := agentcore.NewSession(agentcore.Options{
		Provider:       provider,
		Tools:          tools,
		SystemPrompt:   []string{"test"},
		PermissionMode: permission.ModeBypass,
		MaxTurns:       4,
	})
	defer func() {
		if !sb.EndRun() {
			_ = s.Close()
		}
	}()
	for range s.Prompt(context.Background(), "list tasks") {
	}
	var result string
	for _, m := range s.Messages() {
		for _, b := range m.Content {
			if b.Type != llm.BlockToolResult {
				continue
			}
			for _, c := range b.Content {
				result += c.Text + " "
			}
		}
	}
	if strings.Contains(result, "unknown tool") {
		t.Fatalf("TaskList 没被注册进工具清单: %q", result)
	}
	if !strings.Contains(result, "No background tasks") {
		t.Fatalf("TaskList 未返回预期结果: %q", result)
	}
}

// 沙箱关掉时不拦写、不加 env 前缀，但前台回收照旧。
func TestSandboxDisabledStillReaps(t *testing.T) {
	pol := testPolicy()
	pol.Enabled = false
	sb, tool, tc, dir := newTestSandbox(t, pol)

	outside := filepath.Join(os.TempDir(), "artex-sandbox-disabled-"+itoa(os.Getpid())+".txt")
	if res := bashCall(t, tool, tc, "echo hi > "+outside, 5000, false); res.IsError {
		t.Fatalf("沙箱关掉时越界写不应被拦: %s", res.Flatten())
	}
	t.Cleanup(func() { os.Remove(outside) })
	res := bashCall(t, tool, tc, "echo $$ > pid.txt && exec sleep 300", 100, false)
	if !strings.Contains(res.Flatten(), "moved to background") {
		t.Fatalf("应走超时自动转后台: %s", res.Flatten())
	}
	pid := readPid(t, dir)
	if sb.EndRun() {
		t.Fatal("关闭检查不影响回收：前台任务不该存活")
	}
	if !waitGone(t, pid, 3*time.Second) {
		t.Fatalf("进程 %d 未被回收", pid)
	}
}
