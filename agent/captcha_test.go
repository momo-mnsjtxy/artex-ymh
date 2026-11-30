package agent

// captcha_test.go：captcha_solve 用假二进制（sh 脚本）覆盖成功/非零退出/超时被杀/
// 缺二进制/profile，以及参数校验与超时夹取。脚本类用例只跑在 unix（发行版含 windows，
// 但开发与 CI 都在 unix）。

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// setupCaptcha 隔离配置并准备一个存在的 profile，返回其路径。
func setupCaptcha(t *testing.T) string {
	t.Helper()
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "none.json"))
	prof := filepath.Join(t.TempDir(), "safari-26-ios.json")
	if err := os.WriteFile(prof, []byte(`{"ua":"stub"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CFSOLVE_PROFILE", prof)
	return prof
}

// fakeCFSolve 落一个可执行假二进制（body 接在 shebang 之后）。
func fakeCFSolve(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cfsolve")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func callCaptcha(t *testing.T, body string) actool.Result {
	t.Helper()
	res, err := NewToolSet(nil, "").captchaSolveTool().Call(context.Background(), json.RawMessage(body), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	return res
}

// 成功：参数/环境/临时目录都到位，回 token + 耗时 + 用法，跑完临时目录被删。
func TestCaptchaSolveSuccess(t *testing.T) {
	setupCaptcha(t)
	argvOut := filepath.Join(t.TempDir(), "argv.txt")
	envOut := filepath.Join(t.TempDir(), "compact.txt")
	t.Setenv("ARGV_OUT", argvOut)
	t.Setenv("ENV_OUT", envOut)
	t.Setenv("ARTEX_CFSOLVE_PATH", fakeCFSolve(t, `printf '%s
' "$@" > "$ARGV_OUT"
printf '%s' "$CFSOLVE_COMPACT" > "$ENV_OUT"
echo resolve-progress >&2
echo TOKEN-ABC`))

	res := callCaptcha(t, `{"url":"https://t.test/login","sitekey":"SK1","action":"login","kind":"widget"}`)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.Flatten())
	}
	out := res.Flatten()
	for _, want := range []string{"token=TOKEN-ABC", "耗时", "用法", "kind=widget"} {
		if !strings.Contains(out, want) {
			t.Errorf("回执 %q 缺 %q", out, want)
		}
	}

	raw, err := os.ReadFile(argvOut)
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for _, want := range []string{"challenge", "--page", "https://t.test/login", "--solve", "--fingerprint", "--sitekey", "SK1", "--action", "login"} {
		if !containsStr(argv, want) {
			t.Errorf("argv %v 缺 %q", argv, want)
		}
	}
	if len(argv) < 4 {
		t.Fatalf("argv 太短: %v", argv)
	}
	if _, err := os.Stat(argv[3]); !os.IsNotExist(err) {
		t.Errorf("临时目录 %q 没被删掉", argv[3])
	}
	if b, _ := os.ReadFile(envOut); string(b) != "1" {
		t.Errorf("CFSOLVE_COMPACT = %q, want 1", string(b))
	}
}

// challenge 页：回 cf_clearance=... 并提示塞 Cookie。
func TestCaptchaSolveChallengeKind(t *testing.T) {
	setupCaptcha(t)
	t.Setenv("ARTEX_CFSOLVE_PATH", fakeCFSolve(t, "echo 'cf_clearance=abc.def'"))
	res := callCaptcha(t, `{"url":"https://t.test/","kind":"challenge"}`)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.Flatten())
	}
	out := res.Flatten()
	if !strings.HasPrefix(out, "cf_clearance=abc.def") || !strings.Contains(out, "Cookie") {
		t.Fatalf("回执 = %q, want 以 cf_clearance 开头并提示 Cookie", out)
	}
}

// 非零退出：带 stderr 尾部、退出码与常见原因。
func TestCaptchaSolveNonZeroExit(t *testing.T) {
	setupCaptcha(t)
	t.Setenv("ARTEX_CFSOLVE_PATH", fakeCFSolve(t, "echo 'boom: net error' >&2; exit 3"))
	res := callCaptcha(t, `{"url":"https://t.test/","sitekey":"SK"}`)
	if !res.IsError {
		t.Fatal("want 错误结果")
	}
	msg := res.Flatten()
	for _, want := range []string{"cfsolve 失败", "boom: net error", "exit status 3", "常见原因"} {
		if !strings.Contains(msg, want) {
			t.Errorf("错误文案 %q 缺 %q", msg, want)
		}
	}
}

// 正常退出但没 token：也要报错而不是回空 token。
func TestCaptchaSolveEmptyToken(t *testing.T) {
	setupCaptcha(t)
	t.Setenv("ARTEX_CFSOLVE_PATH", fakeCFSolve(t, "true"))
	res := callCaptcha(t, `{"url":"https://t.test/","sitekey":"SK"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "没有拿到 token") {
		t.Fatalf("结果 = %q", res.Flatten())
	}
}

// 超时：整个进程组被杀（子进程 sleep 也不留），临时目录照样删。
func TestCaptchaSolveTimeoutKillsGroup(t *testing.T) {
	setupCaptcha(t)
	pidOut := filepath.Join(t.TempDir(), "child.pid")
	argvOut := filepath.Join(t.TempDir(), "argv.txt")
	t.Setenv("PID_OUT", pidOut)
	t.Setenv("ARGV_OUT", argvOut)
	t.Setenv("ARTEX_CFSOLVE_PATH", fakeCFSolve(t, `printf '%s
' "$@" > "$ARGV_OUT"
sleep 30 &
echo $! > "$PID_OUT"
wait`))

	start := time.Now()
	res := callCaptcha(t, `{"url":"https://t.test/","sitekey":"SK","timeout_seconds":1}`)
	elapsed := time.Since(start)
	if !res.IsError || !strings.Contains(res.Flatten(), "超时") {
		t.Fatalf("结果 = %q", res.Flatten())
	}
	if elapsed > 20*time.Second {
		t.Fatalf("超时后 %s 才返回（没杀进程组/没释放管道）", elapsed)
	}

	raw, err := os.ReadFile(pidOut)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for alive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("子进程 %d 仍活着：进程组没杀干净", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if argv, err := os.ReadFile(argvOut); err == nil {
		if dir := strings.Split(strings.TrimSpace(string(argv)), "\n")[3]; dir != "" {
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("超时后临时目录 %q 没被删掉", dir)
			}
		}
	}
}

// 已经吐出 token 但进程不收尾：超时把它杀掉，token 仍按成功交付（别丢有效令牌）。
func TestCaptchaSolveKeepsTokenOnLateTimeout(t *testing.T) {
	setupCaptcha(t)
	t.Setenv("ARTEX_CFSOLVE_PATH", fakeCFSolve(t, "echo TOKEN-EARLY\nsleep 30 & wait"))
	res := callCaptcha(t, `{"url":"https://t.test/","sitekey":"SK","timeout_seconds":1}`)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "token=TOKEN-EARLY") {
		t.Fatalf("结果 = %q", res.Flatten())
	}
}

// 缺二进制：文案要说清放哪、能怎么改。
func TestCaptchaSolveMissingBinary(t *testing.T) {
	setupCaptcha(t)
	missing := filepath.Join(t.TempDir(), "nope", "cfsolve")
	t.Setenv("ARTEX_CFSOLVE_PATH", missing)
	res := callCaptcha(t, `{"url":"https://t.test/","sitekey":"SK"}`)
	if !res.IsError {
		t.Fatal("want 错误结果")
	}
	msg := res.Flatten()
	for _, want := range []string{"二进制缺失", missing, "ARTEX_CFSOLVE_PATH", "captcha.binary_path", "chmod"} {
		if !strings.Contains(msg, want) {
			t.Errorf("错误文案 %q 缺 %q", msg, want)
		}
	}
}

// 缺 profile：文案要给出解析到的路径与 profile 名，且不外泄成"未知错误"。
func TestCaptchaSolveMissingProfile(t *testing.T) {
	setupCaptcha(t)
	t.Setenv("ARTEX_CFSOLVE_PATH", fakeCFSolve(t, "echo TOK"))
	t.Setenv("ARTEX_CFSOLVE_PROFILE", "missing-one")
	res := callCaptcha(t, `{"url":"https://t.test/","sitekey":"SK"}`)
	if !res.IsError {
		t.Fatal("want 错误结果")
	}
	msg := res.Flatten()
	for _, want := range []string{"profile 缺失", "cfsolve-profiles", "missing-one.json", "ARTEX_CFSOLVE_PROFILE"} {
		if !strings.Contains(msg, want) {
			t.Errorf("错误文案 %q 缺 %q", msg, want)
		}
	}
}

// 参数校验（都不该去碰二进制）。
func TestCaptchaSolveArgumentErrors(t *testing.T) {
	setupCaptcha(t)
	t.Setenv("ARTEX_CFSOLVE_PATH", filepath.Join(t.TempDir(), "nope"))
	cases := map[string]string{
		`{}`:                        "缺少 url",
		`{"url":"ftp://t.test/"}`:   "http:// 或 https://",
		`{"url":"https://t.test/"}`: "需要 sitekey",
		`{"url":"https://t.test/","sitekey":"K","kind":"nope"}`: "只能",
	}
	for body, want := range cases {
		res := callCaptcha(t, body)
		if !res.IsError || !strings.Contains(res.Flatten(), want) {
			t.Errorf("%s → %q, want 含 %q", body, res.Flatten(), want)
		}
	}
}

// 超时夹取：0/负数落缺省，过小抬到下限，过大压到上限。
func TestCaptchaTimeoutClamp(t *testing.T) {
	cases := map[int]time.Duration{
		0:                 captchaDefaultTimeout * time.Second,
		-5:                captchaDefaultTimeout * time.Second,
		1:                 time.Second,
		30:                30 * time.Second,
		captchaMaxTimeout: captchaMaxTimeout * time.Second,
		99999:             captchaMaxTimeout * time.Second,
	}
	for in, want := range cases {
		if got := captchaTimeout(in); got != want {
			t.Errorf("captchaTimeout(%d) = %s, want %s", in, got, want)
		}
	}
}

// 会话 ctx 被取消时同样杀进程组并回"被取消"。
func TestCaptchaSolveCtxCancel(t *testing.T) {
	setupCaptcha(t)
	t.Setenv("ARTEX_CFSOLVE_PATH", fakeCFSolve(t, "sleep 30 & wait"))
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(300 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	res, err := NewToolSet(nil, "").captchaSolveTool().Call(ctx, json.RawMessage(`{"url":"https://t.test/","sitekey":"K"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "取消") {
		t.Fatalf("结果 = %q", res.Flatten())
	}
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("取消后 %s 才返回", d)
	}
}

// 入 seed 目录且默认绑 worker+mainagent。
func TestCaptchaSolveSeeded(t *testing.T) {
	for _, s := range BuiltinToolSeeds() {
		if s.Key != "captcha_solve" {
			continue
		}
		has := map[string]bool{}
		for _, a := range s.Agents {
			has[a] = true
		}
		if !has["worker"] || !has["mainagent"] {
			t.Fatalf("captcha_solve agents = %v, want worker+mainagent", s.Agents)
		}
		return
	}
	t.Fatal("captcha_solve 未入 seed 目录")
}

func containsStr(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// alive 判断 pid 是否还活着（unix：信号 0）。
func alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}
