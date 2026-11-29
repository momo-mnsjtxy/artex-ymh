package agent

// 目标侧指纹策略的验收单测:默认无 artex 字样、可配覆盖、关闭回旧行为。
// 全部用 t.Setenv 显式钉住(不依赖运行环境里恰好有没有这些变量)。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/config"
)

func hasArtex(s string) bool { return strings.Contains(strings.ToLower(s), "artex") }

// 默认全开:UA 来自池、一个 artex 特征都没有、同种子稳定、不同种子会散开。
func TestTargetUADefaultIsPlainBrowserAndStable(t *testing.T) {
	t.Setenv("ARTEX_FINGERPRINT", "")
	t.Setenv("ARTEX_FP_UA", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))

	got := TargetUA(nil, 42)
	if hasArtex(got) {
		t.Fatalf("default target UA leaks artex: %q", got)
	}
	if !strings.Contains(got, "Mozilla/5.0 (Windows NT 10.0") || !strings.Contains(got, "Chrome/") {
		t.Fatalf("default target UA should be a plain browser UA, got %q", got)
	}
	if again := TargetUA(nil, 42); again != got {
		t.Fatalf("same seed must keep the same UA: %q != %q", again, got)
	}
	if other := TargetUA(nil, 43); other == got {
		t.Logf("seed 43 collided with 42 on the 2-entry pool (%q) — allowed", got)
	}

	// 任务版与种子版同源:同 taskID 稳定。
	if a, b := TargetUAForTask(nil, 7), TargetUAForTask(nil, 7); a != b || hasArtex(a) {
		t.Fatalf("TargetUAForTask unstable or leaky: %q / %q", a, b)
	}
	if ua := TargetUAForSeed("http://t/x.php"); hasArtex(ua) || ua == "" {
		t.Fatalf("TargetUAForSeed leaky or empty: %q", ua)
	}
}

// 显式静态指纹优先于池,且不随种子变。
func TestTargetUAStaticOverride(t *testing.T) {
	t.Setenv("ARTEX_FINGERPRINT", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	t.Setenv("ARTEX_FP_UA", "Mozilla/5.0 (X11; Linux x86_64) Custom/1.0")

	if got := TargetUA(nil, 1); got != "Mozilla/5.0 (X11; Linux x86_64) Custom/1.0" {
		t.Fatalf("static UA override not honoured: %q", got)
	}
	if got := TargetUA(nil, 999); got != "Mozilla/5.0 (X11; Linux x86_64) Custom/1.0" {
		t.Fatalf("static UA override must not vary by seed: %q", got)
	}
}

// 默认头:非空、无 artex 字样、不放 Accept-Encoding(交给 Transport)。
func TestTargetHeadersDefaultNoArtex(t *testing.T) {
	t.Setenv("ARTEX_FINGERPRINT", "")
	t.Setenv("ARTEX_FP_HEADERS", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))

	h := TargetHeaders()
	if len(h) == 0 {
		t.Fatal("default headers must not be empty while the policy is on")
	}
	for k, v := range h {
		if hasArtex(k) || hasArtex(v) {
			t.Fatalf("default header leaks artex: %s: %s", k, v)
		}
		if strings.EqualFold(k, "Accept-Encoding") {
			t.Fatal("Accept-Encoding must stay with the Transport")
		}
	}
	if TargetStaticHeaders() != nil {
		t.Fatal("TargetStaticHeaders should be nil without configured headers")
	}
}

// 头可整体覆盖(config 或 env),覆盖后默认头不再出现。
func TestTargetHeadersOverride(t *testing.T) {
	t.Setenv("ARTEX_FINGERPRINT", "")
	t.Setenv("ARTEX_FP_HEADERS", `{"Accept":"text/html","X-Requested-With":"XMLHttpRequest"}`)
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))

	h := TargetHeaders()
	if h["X-Requested-With"] != "XMLHttpRequest" || h["Accept"] != "text/html" {
		t.Fatalf("header override ignored: %v", h)
	}
	if _, ok := h["Accept-Language"]; ok {
		t.Fatalf("override should replace the default set, got %v", h)
	}
	if TargetStaticHeaders()["X-Requested-With"] != "XMLHttpRequest" {
		t.Fatalf("TargetStaticHeaders should carry the configured headers: %v", TargetStaticHeaders())
	}
}

// 口令参数名默认 cmd、可配覆盖。
func TestWebshellPassParam(t *testing.T) {
	t.Setenv("ARTEX_FINGERPRINT", "")
	t.Setenv("ARTEX_FP_PASS_PARAM", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	if got := WebshellPassParam(); got != "cmd" {
		t.Fatalf("default pass param should be cmd, got %q", got)
	}
	t.Setenv("ARTEX_FP_PASS_PARAM", "p")
	if got := WebshellPassParam(); got != "p" {
		t.Fatalf("pass param override ignored: %q", got)
	}
}

// 关闭开关:回旧行为——旧 UA、无附加头、口令参数 cmd。
func TestFingerprintDisabledRestoresLegacy(t *testing.T) {
	for _, v := range []string{"off", "0", "false", "FALSE"} {
		t.Setenv("ARTEX_FINGERPRINT", v)
		t.Setenv("ARTEX_FP_UA", "Mozilla/5.0 (X11; Linux x86_64) Custom/1.0")
		t.Setenv("ARTEX_FP_HEADERS", `{"Accept":"text/html"}`)
		t.Setenv("ARTEX_FP_PASS_PARAM", "p")
		t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))

		if FingerprintEnabled() {
			t.Fatalf("ARTEX_FINGERPRINT=%s should disable the policy", v)
		}
		if got := TargetUA(nil, 42); got != "Mozilla/5.0 (ARTEX)" {
			t.Fatalf("disabled policy must restore the legacy UA, got %q", got)
		}
		// 旧行为下静态 UA 覆盖也让位(整段回旧,不做半伪装)。
		if TargetHeaders() != nil || TargetStaticHeaders() != nil {
			t.Fatal("disabled policy must send no extra headers")
		}
		if got := WebshellPassParam(); got != "cmd" {
			t.Fatalf("disabled policy must use the legacy pass param, got %q", got)
		}
	}
}

// 配置文件路径:enabled=false 与 ua_pool / webshell_pass_param 同样生效。
func TestFingerprintFromConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	body := `{"fingerprint":{"enabled":false,"webshell_pass_param":"pp","ua_pool":["UA-A"]}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", path)
	t.Setenv("ARTEX_FINGERPRINT", "")
	t.Setenv("ARTEX_FP_UA", "")

	if FingerprintEnabled() {
		t.Fatal("fingerprint.enabled=false in the config file must disable the policy")
	}
	if got := TargetUA(nil, 3); got != "Mozilla/5.0 (ARTEX)" {
		t.Fatalf("config-disabled policy must restore the legacy UA, got %q", got)
	}
	// 关闭态下端到端回旧：驱动取到的仍是 cmd（配置值只在开启时生效）。
	if got := WebshellPassParam(); got != "cmd" {
		t.Fatalf("disabled policy must use the legacy pass param, got %q", got)
	}
	if got := config.WebshellPassParam(); got != "pp" {
		t.Fatalf("config accessor should still resolve fingerprint.webshell_pass_param, got %q", got)
	}
	if pool := config.FingerprintUAPool(); len(pool) != 1 || pool[0] != "UA-A" {
		t.Fatalf("config ua_pool not parsed: %v", pool)
	}
}
