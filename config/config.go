// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// Sandbox 是 agent 侧进程沙箱的配置：写白名单、env 清污、资源上限，外加后台任务的
// 存活上限与回收周期控制。默认收紧；relaxed 按 agent 模式（worker/planner/mainagent/
// chat）单独放宽——模式即"这个 agent 有多需要跑久、跑多"。
type Sandbox struct {
	// Enabled 为 nil 时按开启处理，显式 false 只关掉【检查】（写白名单/env 清污/上限），
	// 进程回收（前台派生随 run 回收、后台任务登记）照常走。
	Enabled *bool `json:"enabled"`
	// BashTimeoutCap 是单条 Bash 命令的 timeout 上限（秒）。模型给的 timeout_ms 夹逼到这里，
	// 省略 timeout_ms 时也用这个值当缺省。
	BashTimeoutCap int `json:"bash_timeout_cap_seconds"`
	// MaxBackground 是同一归属（一个任务/一个会话）同时存活的后台任务上限。
	MaxBackground int `json:"max_background_tasks"`
	// MaxOutputBytes 是单次工具回显给模型的字节上限（SDK MaxToolOutputChars）。
	MaxOutputBytes int `json:"max_output_bytes"`
	// BackgroundTTL 是后台任务的最长存活时间（秒），到点由看门狗回收。
	BackgroundTTL int `json:"background_task_ttl_seconds"`
	// EnvAllow 是在默认白名单之外额外放行的环境变量名。默认白名单只含系统必需项与
	// 非密钥的 ARTEX_* 运行期变量；DSN/token 一类默认一律不透传。
	EnvAllow []string `json:"env_allow"`
	// WriteAllow 是写白名单之外的额外可写根（绝对路径，支持 ~）。默认只许写本 run 目录、
	// 输出目录与 /tmp 下本 run 的临时目录。
	WriteAllow []string `json:"write_allow"`
	// Relaxed 按 agent 模式放宽（缺省字段沿用默认）。
	Relaxed map[string]SandboxOverride `json:"relaxed"`
}

// SandboxOverride 是某一模式对 Sandbox 的覆盖（字段为 nil 表示该字段不覆盖）。
type SandboxOverride struct {
	BashTimeoutCap *int     `json:"bash_timeout_cap_seconds"`
	MaxBackground  *int     `json:"max_background_tasks"`
	MaxOutputBytes *int     `json:"max_output_bytes"`
	BackgroundTTL  *int     `json:"background_task_ttl_seconds"`
	EnvAllow       []string `json:"env_allow"`
	WriteAllow     []string `json:"write_allow"`
}

// SandboxPolicy 是解析完成的最终策略（config + 默认 + 模式放宽 + env 覆盖）。
type SandboxPolicy struct {
	Enabled        bool
	BashTimeoutCap time.Duration
	MaxBackground  int
	MaxOutputBytes int
	BackgroundTTL  time.Duration
	EnvAllow       []string
	WriteAllow     []string
}

// 沙箱默认值（收紧态）。模式放宽表紧跟其后：planner/mainagent/chat 是长时间对话式
// agent，允许更久单命令、更多后台任务；worker 是短平快的执行体，最紧。
const (
	DefaultBashTimeoutCap = 300
	DefaultMaxBackground  = 3
	DefaultMaxOutputBytes = 30000
	DefaultBackgroundTTL  = 1800
	// MaxBashTimeoutCap 是 SDK 自己的单命令天花板，cap 到这里为止。
	MaxBashTimeoutCap = 600
)

// relaxedByMode 是内置的模式放宽表（config 的 sandbox.relaxed 在其上覆盖）。
var relaxedByMode = map[string]SandboxOverride{
	"planner":   {BashTimeoutCap: intp(600), MaxBackground: intp(6)},
	"mainagent": {BashTimeoutCap: intp(600), MaxBackground: intp(6)},
	"chat":      {BashTimeoutCap: intp(600), MaxBackground: intp(6)},
}

func intp(v int) *int { return &v }

// defaultEnvAllow 是 env 白名单的系统必需项：够子进程正常跑（PATH/HOME/临时目录/
// 语言/locale/证书/代理），不含任何平台内部密钥。
var defaultEnvAllow = []string{
	"PATH", "HOME", "USER", "LOGNAME", "SHELL", "PWD", "TERM", "TZ", "TMPDIR",
	"LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES",
	"GOROOT", "GOPATH", "GOMODCACHE", "GOCACHE", "GOTMPDIR", "GOFLAGS", "CC", "CXX", "CGO_ENABLED",
	"SSL_CERT_FILE", "SSL_CERT_DIR",
	"http_proxy", "https_proxy", "all_proxy", "no_proxy",
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
}

// secretEnvParts 是即便以 ARTEX_ 开头也不透传的名字片段（命中即否决，见 IsSecretEnv）。
var secretEnvParts = []string{"DSN", "TOKEN", "KEY", "SECRET", "PASS", "PASSWORD", "CRED"}

// IsSecretEnv 判定环境变量名是否属于平台内部密钥（DSN/token/key/口令一类），
// 这些默认不进子进程。
func IsSecretEnv(name string) bool {
	up := strings.ToUpper(strings.TrimSpace(name))
	for _, p := range secretEnvParts {
		if strings.Contains(up, p) {
			return true
		}
	}
	return false
}

// EnvPassthrough 判定变量名是否允许透传给子进程：显式白名单、默认白名单，或非密钥的
// ARTEX_* 运行期变量（UA/callback 之类）。密钥一律否决。
func (p SandboxPolicy) EnvPassthrough(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || IsSecretEnv(name) {
		return false
	}
	for _, a := range p.EnvAllow {
		if strings.EqualFold(a, name) {
			return true
		}
	}
	for _, a := range defaultEnvAllow {
		if strings.EqualFold(a, name) {
			return true
		}
	}
	return strings.HasPrefix(strings.ToUpper(name), "ARTEX_")
}

// SandboxFor 解析某 agent 模式的沙箱策略，优先级：
//
//	env ARTEX_SANDBOX=off（全局关检查）>
//	env ARTEX_SANDBOX_TIMEOUT_CAP / ARTEX_SANDBOX_MAX_BG / ARTEX_SANDBOX_MAX_OUTPUT /
//	ARTEX_SANDBOX_BG_TTL 单项覆盖 >
//	config sandbox.relaxed[模式] > 内置放宽表 > config sandbox 顶层 > 默认值
//
// 未知模式拿到的就是默认值。
func SandboxFor(mode string) SandboxPolicy {
	cfg := Load().Sandbox
	p := SandboxPolicy{
		Enabled:        true,
		BashTimeoutCap: seconds(DefaultBashTimeoutCap),
		MaxBackground:  DefaultMaxBackground,
		MaxOutputBytes: DefaultMaxOutputBytes,
		BackgroundTTL:  seconds(DefaultBackgroundTTL),
	}
	if cfg.Enabled != nil {
		p.Enabled = *cfg.Enabled
	}
	if cfg.BashTimeoutCap > 0 {
		p.BashTimeoutCap = seconds(cfg.BashTimeoutCap)
	}
	if cfg.MaxBackground > 0 {
		p.MaxBackground = cfg.MaxBackground
	}
	if cfg.MaxOutputBytes > 0 {
		p.MaxOutputBytes = cfg.MaxOutputBytes
	}
	if cfg.BackgroundTTL > 0 {
		p.BackgroundTTL = seconds(cfg.BackgroundTTL)
	}
	p.EnvAllow = append(p.EnvAllow, cfg.EnvAllow...)
	p.WriteAllow = append(p.WriteAllow, expandPaths(cfg.WriteAllow)...)

	// 模式放宽：内置表 → config 同名字段（后者覆盖）。
	for _, ov := range []SandboxOverride{relaxedByMode[mode], cfg.Relaxed[mode]} {
		if ov.BashTimeoutCap != nil && *ov.BashTimeoutCap > 0 {
			p.BashTimeoutCap = seconds(*ov.BashTimeoutCap)
		}
		if ov.MaxBackground != nil && *ov.MaxBackground > 0 {
			p.MaxBackground = *ov.MaxBackground
		}
		if ov.MaxOutputBytes != nil && *ov.MaxOutputBytes > 0 {
			p.MaxOutputBytes = *ov.MaxOutputBytes
		}
		if ov.BackgroundTTL != nil && *ov.BackgroundTTL > 0 {
			p.BackgroundTTL = seconds(*ov.BackgroundTTL)
		}
		p.EnvAllow = append(p.EnvAllow, ov.EnvAllow...)
		p.WriteAllow = append(p.WriteAllow, expandPaths(ov.WriteAllow)...)
	}

	// env 覆盖最后生效。
	if v := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX")); v != "" {
		p.Enabled = !(strings.EqualFold(v, "off") || v == "0" || strings.EqualFold(v, "false"))
	}
	if n, ok := envInt("ARTEX_SANDBOX_TIMEOUT_CAP"); ok && n > 0 {
		p.BashTimeoutCap = seconds(n)
	}
	if n, ok := envInt("ARTEX_SANDBOX_MAX_BG"); ok && n > 0 {
		p.MaxBackground = n
	}
	if n, ok := envInt("ARTEX_SANDBOX_MAX_OUTPUT"); ok && n > 0 {
		p.MaxOutputBytes = n
	}
	if n, ok := envInt("ARTEX_SANDBOX_BG_TTL"); ok && n > 0 {
		p.BackgroundTTL = seconds(n)
	}

	// 硬夹逼：单命令上限不超过 SDK 天花板，后台任务数至少 1。
	if p.BashTimeoutCap > seconds(MaxBashTimeoutCap) {
		p.BashTimeoutCap = seconds(MaxBashTimeoutCap)
	}
	if p.MaxBackground < 1 {
		p.MaxBackground = 1
	}
	return p
}

func seconds(n int) time.Duration { return time.Duration(n) * time.Second }

func envInt(name string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name)))
	if err != nil {
		return 0, false
	}
	return n, true
}

// ExpandPaths 展开 ~ 前缀并绝对化；空项丢弃。
func ExpandPaths(in []string) []string { return expandPaths(in) }

func expandPaths(in []string) []string {
	out := make([]string, 0, len(in))
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == "~" || strings.HasPrefix(p, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				p = filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/"))
			}
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		out = append(out, p)
	}
	return out
}

// CVESync 是 CVE 知识库每日同步的配置。enabled 为 nil 时按开启处理(默认开),
// 显式 false 才关;interval_seconds 为两轮之间的间隔,缺省 24h;两个 URL 缺省指向
// NVD CVE 2.0 feed,填了即覆盖(feed 结构须一致)。
type CVESync struct {
	Enabled         *bool  `json:"enabled"`
	IntervalSeconds int    `json:"interval_seconds"`
	ModifiedURL     string `json:"modified_url"`
	RecentURL       string `json:"recent_url"`
}

// Fingerprint 是目标侧出站指纹策略(身份隐藏)的配置。默认全开:UA 从池按任务
// 稳定选、只带浏览器常见头、webshell 口令参数默认 cmd——目标从流量里看不出这是
// artex agent。enabled 为 nil 时按开启处理,显式 false 一键回旧行为(裸
// Mozilla/5.0 (ARTEX) UA、无附加头);ua 给定时整段固定用这一条(自定义静态指纹);
// headers / webshell_pass_param / ua_pool 分别覆盖默认头、口令参数名与 UA 池。
type Fingerprint struct {
	Enabled           *bool             `json:"enabled"`
	UA                string            `json:"ua"`
	UAPool            []string          `json:"ua_pool"`
	Headers           map[string]string `json:"headers"`
	WebshellPassParam string            `json:"webshell_pass_param"`
}

// TempMail 是临时邮箱能力（mail.tm 兼容 API）的配置：只放 API 根地址。
type TempMail struct {
	BaseURL string `json:"base_url"`
}

// Captcha 是人机验证求解器（cfsolve）的配置：二进制路径与浏览器指纹 profile。
// profile 可给 profile 名（解析到 <toolsDir>/cfsolve-profiles/<name>.json）或直接给 .json 路径。
type Captcha struct {
	BinaryPath string `json:"binary_path"`
	Profile    string `json:"profile"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database        Database `json:"database"`
	SkillDir        string   `json:"skill_dir"`
	CallbackAddr    string   `json:"callback_addr"`
	TunnelPortRange string   `json:"tunnel_port_range"` // 隧道端口池 "min-max"(期 3a)
	// TaskProxyPortRange 是按任务 MITM 实例(期 3b)的端口池 "min-max",
	// 默认 21100-21199,与隧道池(20000-21000)错开。
	TaskProxyPortRange string  `json:"task_proxy_port_range"`
	CVESync            CVESync `json:"cve_sync"`
	// Sandbox 是 agent 侧进程沙箱(写白名单/env 清污/资源上限)的配置。零值 = 默认收紧。
	Sandbox Sandbox `json:"sandbox"`
	// Fingerprint 是目标侧出站指纹策略(见 Fingerprint)。零值 = 默认全开。
	Fingerprint Fingerprint `json:"fingerprint"`
	// TempMail 是临时邮箱 API 的地址(temp_email 工具)。零值 = 公共 mail.tm。
	TempMail TempMail `json:"tempmail"`
	// Captcha 是 cfsolve 的取址/指纹配置(captcha_solve 工具)。零值 = data/tools 下的默认位置。
	Captcha Captcha `json:"captcha"`
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary → use CWD
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env ARTEX_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir — robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// Load reads and parses the config file. A missing/unreadable file yields a zero
// Config (so callers fall back to defaults) rather than an error.
func Load() Config {
	var c Config
	b, err := os.ReadFile(Path())
	if err != nil {
		return c
	}
	_ = json.Unmarshal(b, &c)
	return c
}

// SkillDir returns the skill root directory with precedence:
//
//	env ARTEX_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() string {
	var d string
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		d = v
	} else if v := strings.TrimSpace(Load().SkillDir); v != "" {
		d = v
	} else {
		d = filepath.Join(BaseDir(), "skills")
	}
	_ = os.MkdirAll(d, 0o755)
	return d
}

// PostgresDSN resolves the connection string with precedence:
//
//	env ARTEX_PG_DSN  >  config file (database.dsn, or assembled from fields)
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")); v != "" {
		return v, "环境变量 ARTEX_PG_DSN", nil
	}
	db := Load().Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "配置文件 " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		return db.buildDSN(), "配置文件 " + Path() + " (database 字段)", nil
	}
	return "", "", fmt.Errorf("未找到数据库配置：环境变量 ARTEX_PG_DSN 未设置，且配置文件 %s 未提供 database（dsn 或 host/user/dbname）。请创建该配置文件或设置环境变量后重试", Path())
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// CallbackAddr resolves the platform callback address with precedence:
//
//	env ARTEX_CALLBACK_ADDR  >  config file (callback_addr)
//
// 反弹 shell / 隧道(内网渗透期 3/5)回连平台时用;期 1a(立足点)仅落配置,
// 未设置时启动给提示,不阻断。
func CallbackAddr() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CALLBACK_ADDR")); v != "" {
		return v
	}
	return strings.TrimSpace(Load().CallbackAddr)
}

// TunnelPortRange resolves the tunnel port pool ("min-max") with precedence:
//
//	env ARTEX_TUNNEL_PORT_RANGE  >  config file (tunnel_port_range)  >  "20000-21000"
//
// 多层代理隧道（内网渗透期 3a）平台侧监听端口都从该池分配；合法性由
// tunnel.ParsePortRange 校验。
func TunnelPortRange() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_TUNNEL_PORT_RANGE")); v != "" {
		return v
	}
	if v := strings.TrimSpace(Load().TunnelPortRange); v != "" {
		return v
	}
	return "20000-21000"
}

// TaskProxyEnabled reports whether per-task MITM instances (期 3b) are on.
// Default on; env ARTEX_TASK_PROXY=off/0/false disables (worker traffic then
// keeps using the single global recording proxy).
func TaskProxyEnabled() bool {
	v := strings.TrimSpace(os.Getenv("ARTEX_TASK_PROXY"))
	return !(strings.EqualFold(v, "off") || v == "0" || strings.EqualFold(v, "false"))
}

// TaskProxyPortRange resolves the per-task MITM port pool ("min-max") with
// precedence:
//
//	env ARTEX_TASK_PROXY_PORT_RANGE  >  config file (task_proxy_port_range)  >  "21100-21199"
//
// 按任务懒建的 MITM 实例(期 3b)监听端口从该池分配;与隧道池错开,合法性由
// tunnel.ParsePortRange 校验。
func TaskProxyPortRange() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_TASK_PROXY_PORT_RANGE")); v != "" {
		return v
	}
	if v := strings.TrimSpace(Load().TaskProxyPortRange); v != "" {
		return v
	}
	return "21100-21199"
}

// 默认 CVE 源: NVD CVE 2.0 feed(gzip JSON)。API 有速率限制,批量走 feed。
const (
	DefaultCVEModifiedURL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz"
	DefaultCVERecentURL   = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz"
	// DefaultCVEInterval 是每日同步的默认周期;MinCVEInterval 是显式配置的下限。
	DefaultCVEInterval = 24 * time.Hour
	MinCVEInterval     = 5 * time.Minute
)

// CVESyncEnabled reports whether the in-process daily feed sync runs. Default
// on; env ARTEX_CVE_SYNC=off/0/false or config cve_sync.enabled=false disables.
func CVESyncEnabled() bool {
	v := strings.TrimSpace(os.Getenv("ARTEX_CVE_SYNC"))
	if strings.EqualFold(v, "off") || v == "0" || strings.EqualFold(v, "false") {
		return false
	}
	if v != "" {
		return true
	}
	if enabled := Load().CVESync.Enabled; enabled != nil {
		return *enabled
	}
	return true
}

// CVEInterval resolves the sync interval with precedence:
//
//	env ARTEX_CVE_SYNC_INTERVAL  >  config file (cve_sync.interval_seconds)  >  24h
//
// Values below MinCVEInterval clamp up so a typo cannot turn it into a hammer.
func CVEInterval() time.Duration {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CVE_SYNC_INTERVAL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return clampCVEInterval(d)
		}
	}
	if secs := Load().CVESync.IntervalSeconds; secs > 0 {
		return clampCVEInterval(time.Duration(secs) * time.Second)
	}
	return DefaultCVEInterval
}

func clampCVEInterval(d time.Duration) time.Duration {
	if d < MinCVEInterval {
		return MinCVEInterval
	}
	return d
}

// CVEModifiedFeedURL resolves the incremental feed URL (env ARTEX_CVE_MODIFIED_URL >
// config cve_sync.modified_url > NVD default).
func CVEModifiedFeedURL() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CVE_MODIFIED_URL")); v != "" {
		return v
	}
	if v := strings.TrimSpace(Load().CVESync.ModifiedURL); v != "" {
		return v
	}
	return DefaultCVEModifiedURL
}

// CVERecentFeedURL resolves the recent (full, last 8 days) feed URL
// (env ARTEX_CVE_RECENT_URL > config cve_sync.recent_url > NVD default).
func CVERecentFeedURL() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CVE_RECENT_URL")); v != "" {
		return v
	}
	if v := strings.TrimSpace(Load().CVESync.RecentURL); v != "" {
		return v
	}
	return DefaultCVERecentURL
}

// FingerprintEnabled reports whether the target-side outbound fingerprint policy
// is in force. Default on; env ARTEX_FINGERPRINT=off/0/false or config
// fingerprint.enabled=false switches every target-facing caller back to the
// legacy artex-identifying behaviour (bare "Mozilla/5.0 (ARTEX)" UA, no extra
// headers, webshell pass param "cmd").
func FingerprintEnabled() bool {
	if v := strings.TrimSpace(os.Getenv("ARTEX_FINGERPRINT")); v != "" {
		return !(strings.EqualFold(v, "off") || v == "0" || strings.EqualFold(v, "false"))
	}
	if f := Load().Fingerprint.Enabled; f != nil {
		return *f
	}
	return true
}

// FingerprintUA resolves an explicit static target UA (custom fingerprint),
// with precedence:
//
//	env ARTEX_FP_UA  >  config file (fingerprint.ua)  >  "" (pick from the pool)
func FingerprintUA() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_FP_UA")); v != "" {
		return v
	}
	return strings.TrimSpace(Load().Fingerprint.UA)
}

// FingerprintUAPool resolves an optional UA pool override for target-facing
// clients, with precedence:
//
//	env ARTEX_FP_UA_POOL (JSON string array)  >  config file (fingerprint.ua_pool)
//
// An empty result means "use the built-in default pool". The per-task settings
// key web_ua_pool still wins on the worker path (it has DB access); this pool is
// what the shell driver / asset enrichment can reach without a DB handle.
func FingerprintUAPool() []string {
	parse := func(raw string) []string {
		var pool []string
		if err := json.Unmarshal([]byte(raw), &pool); err != nil {
			return nil
		}
		out := pool[:0]
		for _, ua := range pool {
			if ua = strings.TrimSpace(ua); ua != "" {
				out = append(out, ua)
			}
		}
		return out
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_FP_UA_POOL")); v != "" {
		if pool := parse(v); len(pool) > 0 {
			return pool
		}
	}
	return parse(mustJSON(Load().Fingerprint.UAPool))
}

// FingerprintHeaders resolves the extra headers target-facing requests carry,
// with precedence:
//
//	env ARTEX_FP_HEADERS (JSON object)  >  config file (fingerprint.headers)
//
// An empty result means "the built-in browser-common set" — never anything
// carrying an artex marker.
func FingerprintHeaders() map[string]string {
	parse := func(raw string) map[string]string {
		var h map[string]string
		if err := json.Unmarshal([]byte(raw), &h); err != nil {
			return nil
		}
		out := make(map[string]string, len(h))
		for k, v := range h {
			if k = strings.TrimSpace(k); k != "" {
				out[k] = v
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_FP_HEADERS")); v != "" {
		if h := parse(v); len(h) > 0 {
			return h
		}
	}
	return parse(mustJSON(Load().Fingerprint.Headers))
}

// WebshellPassParam resolves the default webshell pass-param (the POST field
// name that carries the payload), with precedence:
//
//	env ARTEX_FP_PASS_PARAM  >  config file (fingerprint.webshell_pass_param)  >  "cmd"
func WebshellPassParam() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_FP_PASS_PARAM")); v != "" {
		return v
	}
	if v := strings.TrimSpace(Load().Fingerprint.WebshellPassParam); v != "" {
		return v
	}
	return "cmd"
}

// DefaultTempMailBase 是公共临时邮箱 API 的根地址。
const DefaultTempMailBase = "https://api.mail.tm"

// DefaultCFSolveProfile 是缺省的浏览器指纹 profile（写死而非随机，便于复现问题）。
const DefaultCFSolveProfile = "safari-26-ios"

// TempMailBaseURL resolves the temp-mail API base URL, with precedence:
//
//	env ARTEX_TEMPMAIL_BASE  >  config file (tempmail.base_url)  >  DefaultTempMailBase
//
// The trailing slash is trimmed so callers can concatenate paths directly.
func TempMailBaseURL() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_TEMPMAIL_BASE")); v != "" {
		return strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(Load().TempMail.BaseURL); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultTempMailBase
}

// CFSolvePath resolves the cfsolve binary path, with precedence:
//
//	env ARTEX_CFSOLVE_PATH  >  config file (captcha.binary_path)  >  <toolsDir>/cfsolve
//
// Callers stat the result themselves: this stays a pure address resolution so the
// "binary missing" message can name the exact path it looked at.
func CFSolvePath(toolsDir string) string {
	if v := expandHome(strings.TrimSpace(os.Getenv("ARTEX_CFSOLVE_PATH"))); v != "" {
		return v
	}
	if v := expandHome(strings.TrimSpace(Load().Captcha.BinaryPath)); v != "" {
		return v
	}
	return filepath.Join(toolsDir, "cfsolve")
}

// CFSolveProfile resolves the fingerprint profile (a bare name or a .json path),
// with precedence:
//
//	env ARTEX_CFSOLVE_PROFILE  >  config file (captcha.profile)  >  DefaultCFSolveProfile
func CFSolveProfile() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CFSOLVE_PROFILE")); v != "" {
		return v
	}
	if v := strings.TrimSpace(Load().Captcha.Profile); v != "" {
		return v
	}
	return DefaultCFSolveProfile
}

// CFSolveProfilePath turns a profile into the .json file handed to cfsolve's
// --fingerprint: a value that already looks like a path (separator or .json
// suffix) is used as-is, otherwise it is a bare profile name resolved under
// <toolsDir>/cfsolve-profiles/<name>.json.
func CFSolveProfilePath(toolsDir string) string {
	p := CFSolveProfile()
	if strings.HasSuffix(strings.ToLower(p), ".json") || strings.ContainsAny(p, "/\\") {
		return expandHome(p)
	}
	return filepath.Join(toolsDir, "cfsolve-profiles", p+".json")
}

// expandHome 展开前导 ~（仅 "~" 与 "~/...")，其余原样返回。
func expandHome(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	if p == "~" {
		return home
	}
	return filepath.Join(home, p[2:])
}

// mustJSON marshals v for re-parsing; an error yields "" (→ empty result).
func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// String is a redacted view of the resolved DSN (password masked) for logging.
func Redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "****")
		}
	}
	return fmt.Sprintf("%s", u.String())
}
