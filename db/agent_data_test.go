package db

// agent_data_test.go：清理判定的纯函数回归（本机无库）——什么算死、什么算活着、
// dry_run 绝不删、目录统计口径、路径构造。

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIntentStateIsDead(t *testing.T) {
	dead := []string{"stopped", "exhausted", "deleted"}
	alive := []string{"open", "running", "paused", "blocked", "done", ""}
	for _, s := range dead {
		if !IntentStateIsDead(s) {
			t.Errorf("%q 应判死", s)
		}
	}
	for _, s := range alive {
		if IntentStateIsDead(s) {
			t.Errorf("%q 不该判死（可续跑/在跑）", s)
		}
	}
}

func TestTaskStatusIsTerminal(t *testing.T) {
	for _, s := range []string{"done", "failed", "timeout"} {
		if !TaskStatusIsTerminal(s) {
			t.Errorf("%q 应判终态", s)
		}
	}
	for _, s := range []string{"created", "running", "paused", ""} {
		if TaskStatusIsTerminal(s) {
			t.Errorf("%q 不该判终态", s)
		}
	}
}

func TestConvStepIsDead(t *testing.T) {
	if !ConvStepIsDead("text", true, "（出错：boom）") {
		t.Error("错误步骤应判死")
	}
	if !ConvStepIsDead("text", false, "（已手动停止）") {
		t.Error("手动停止步骤应判死")
	}
	if ConvStepIsDead("text", false, "正常总结") {
		t.Error("正常结束不该判死")
	}
	if ConvStepIsDead("tool_result", false, "已手动停止") {
		t.Error("非 text 步骤里的同文案不该当停止标记")
	}
}

func TestAgentDataAliveWindow(t *testing.T) {
	now := time.Now()
	if AgentDataAlive(now.Add(-time.Minute), now) != true {
		t.Error("1 分钟前应有活动视为活着")
	}
	if AgentDataAlive(now.Add(-AgentDataAliveWindow-time.Minute), now) != false {
		t.Error("超出静默窗应视为已死")
	}
	if AgentDataAlive(time.Time{}, now) {
		t.Error("零值时间应视为已死")
	}
}

// TestWalkAgentData 统计含子目录（cmd-output 就在 run 目录下），缺失目录按 0。
func TestWalkAgentData(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, agentCmdOutName)
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("12345"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "b.txt"), []byte("123"), 0o644); err != nil {
		t.Fatal(err)
	}
	files, bytes := WalkAgentData(dir)
	if files != 2 || bytes != 8 {
		t.Fatalf("files=%d bytes=%d, want 2/8", files, bytes)
	}
	if f, b := WalkAgentData(filepath.Join(dir, "missing")); f != 0 || b != 0 {
		t.Fatalf("缺失目录应计 0, got %d/%d", f, b)
	}
}

// TestPurgePathsDryRunKeepsFiles dry_run 只统计不删；非 dry_run 才真删（含目录递归）。
func TestPurgePathsDryRunKeepsFiles(t *testing.T) {
	dir := t.TempDir()
	runDir := filepath.Join(dir, "i7")
	if err := os.MkdirAll(filepath.Join(runDir, agentCmdOutName), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, agentCmdOutName, "big.log"), []byte("1234567890"), 0o644); err != nil {
		t.Fatal(err)
	}
	transcript := filepath.Join(dir, "exp1-worker-i7.jsonl")
	if err := os.WriteFile(transcript, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	paths := []string{runDir, transcript}

	files, bytes := purgePaths(paths, true)
	if files != 2 || bytes != 13 {
		t.Fatalf("dry_run files=%d bytes=%d, want 2/13", files, bytes)
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("dry_run 删掉了 %s: %v", p, err)
		}
	}

	if files, _ = purgePaths(paths, false); files != 2 {
		t.Fatalf("真删 files=%d, want 2", files)
	}
	for _, p := range paths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s 仍在: %v", p, err)
		}
	}
}

func TestAgentDataPaths(t *testing.T) {
	root := "/data"
	if got := AgentDataRunDir(root, 12, 34); got != filepath.Join("/data", "tasks", "12", "i34") {
		t.Errorf("run dir = %s", got)
	}
	if got := AgentDataTaskDir(root, 12); got != filepath.Join("/data", "tasks", "12") {
		t.Errorf("task dir = %s", got)
	}
	if got := AgentDataConvDir(root, 9); got != filepath.Join("/data", "sessions", "conv-9") {
		t.Errorf("conv dir = %s", got)
	}
	paths := AgentDataTranscriptPaths(root, WorkerSessionKey(12, 34))
	if len(paths) != 2 || paths[0] != filepath.Join("/data", "transcripts", "exp12-worker-i34.jsonl") {
		t.Errorf("transcript paths = %v", paths)
	}
}
