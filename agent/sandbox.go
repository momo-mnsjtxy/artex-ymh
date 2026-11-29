package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/Autumn-27/artex/config"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件是 agent 侧的进程沙箱：每个 agent 各一份策略，三件事——
//
//	1. 写白名单：只许写本 run 工作目录、本 run 的输出目录、/tmp 下本 run 的临时目录
//	   与 config 额外放行的根；越界由 Bash 的前置校验拦下并回一条说明（不执行）。
//	2. env 清污：子进程走 env -i，只透传白名单里的系统必需项与非密钥 ARTEX_* 运行期
//	   变量；DSN/token/key/口令一类平台内部变量一律不进子进程；BashEnv 额外注入项
//	   （代理、UA）照常保留。
//	3. 资源上限：单命令 timeout 上限、同一归属的后台任务数上限、工具回显字节上限。
//
// 校验是【前置拦截 + 后置执行】的启发式：命令先解析出写入目标，任一越界即整条拒绝，
// 不执行一半。解析覆盖重定向、tee、cp/mv/rm/mkdir/touch/chmod/sed -i/dd of=、curl -o、
// wget -O、unzip -d；含 $VAR 之类无法静态展开的目标放行（宁放过不漏拦），相对路径按本
// run 工作目录解析。cd 到别处后的相对写路径仍按工作目录算，是已知的粗略点。

// Sandbox 是一个 agent 的进程沙箱实例（每次 run 一个）。
type Sandbox struct {
	Agent string

	policy   config.SandboxPolicy
	workDir  string
	roots    []string
	extraEnv []string
	run      *runState
}

// sandboxFor 组装本 run 的沙箱：解析模式策略、建 run 账本与 /tmp 临时目录。
func sandboxFor(agentKey, owner, workDir, outDir string, extraEnv []string) *Sandbox {
	return newSandbox(agentKey, owner, workDir, outDir, config.SandboxFor(agentKey), extraEnv)
}

// newSandbox 用给定策略组装沙箱（策略解析之外的入口，测试直接调它）。
func newSandbox(agentKey, owner, workDir, outDir string, pol config.SandboxPolicy, extraEnv []string) *Sandbox {
	if owner == "" {
		owner = agentKey
	}
	s := &Sandbox{
		Agent:    agentKey,
		policy:   pol,
		workDir:  absOr(workDir, "."),
		extraEnv: append([]string(nil), extraEnv...),
		run:      beginRun(owner),
	}
	s.run.setTTL(pol.BackgroundTTL)

	s.roots = []string{s.workDir}
	if outDir != "" {
		s.roots = append(s.roots, absOr(outDir, outDir))
	}
	// /tmp 下本 run 专属临时目录（TMPDIR 也指过去，mktemp 一类自然落在白名单内）。
	tmpRun := filepath.Join(os.TempDir(), "artex-run", slug(agentKey), fmt.Sprintf("%d-%d", os.Getpid(), s.run.seq()))
	if os.MkdirAll(tmpRun, 0o755) == nil {
		s.roots = append(s.roots, tmpRun)
		if runtime.GOOS != "windows" {
			s.extraEnv = append(s.extraEnv, "TMPDIR="+tmpRun)
		}
	}
	for _, r := range pol.WriteAllow {
		s.roots = append(s.roots, absOr(r, r))
	}
	return s
}

// Policy 返回本沙箱的生效策略。
func (s *Sandbox) Policy() config.SandboxPolicy { return s.policy }

// MaxOutputChars 是工具回显上限（喂给 SDK 的 MaxToolOutputChars）。
func (s *Sandbox) MaxOutputChars() int { return s.policy.MaxOutputBytes }

// Wrap 把工具清单里的 Bash 换成沙箱版；清单里没有 Bash 时补一个。
func (s *Sandbox) Wrap(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools)+1)
	found := false
	for _, t := range tools {
		if t.Name() == "Bash" {
			out = append(out, &sandboxBash{CoreTool: t, sb: s})
			found = true
			continue
		}
		out = append(out, t)
	}
	if !found {
		out = append(out, &sandboxBash{CoreTool: actool.NewBash(), sb: s})
	}
	return out
}

// EndRun 收尾本 run 并返回是否留下了存活的后台任务（true 时调用方不要 Close 会话，
// 否则会连同后台任务一起 KillAll 掉）。
func (s *Sandbox) EndRun() bool { return s.run.end() }

// Preamble 是"上个 run 遗留的后台任务"提示块，追加到本轮 user 输入。
func (s *Sandbox) Preamble() string { return backgroundPreamble(s.run.owner) }

// --- 写白名单 ---

// kernelPseudo 是天然的只写设备/伪文件系统，一律放行。
var kernelPseudo = []string{"/dev/", "/proc/", "/sys/", "/run/"}

var (
	redirectPrefix = regexp.MustCompile("^([0-9]*)(&>>|&>|>>|>\\||>)")
	ddOfRe         = regexp.MustCompile("^of=(.+)$")
)

const (
	pickAll       = iota // 所有非 flag 参数都是写入目标（rm/mkdir/touch/tee/mv）
	pickLast             // 只有最后一个非 flag 参数是目标（cp/ln/install）
	pickAfterMode        // 跳过首个非 flag 参数（chmod 模式/chown 属主），其后才是目标
)

// writeCommands 是"写入型"命令及取目标的方式。
var writeCommands = map[string]int{
	"mkdir": pickAll, "rmdir": pickAll, "touch": pickAll, "rm": pickAll,
	"truncate": pickAll, "tee": pickAll, "mv": pickAll, "ln": pickLast,
	"cp": pickLast, "install": pickLast, "chmod": pickAfterMode, "chown": pickAfterMode,
	"chgrp": pickAfterMode,
}

// checkCommand 返回命令里越界的写入目标（空 = 通过）。
func (s *Sandbox) checkCommand(cmd string) []string {
	var bad []string
	for _, argv := range splitCommand(cmd) {
		for _, p := range writeTargets(argv) {
			if !s.allows(p) {
				bad = append(bad, p)
			}
		}
	}
	return bad
}

// writeTargets 从一个简单命令里抽出写入目标。
func writeTargets(argv []string) []string {
	var out []string
	add := func(p string) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	for i, tok := range argv {
		// 重定向：>path、2>path、2>/dev/null、&>>path
		if m := redirectPrefix.FindStringSubmatch(tok); m != nil {
			if rest := strings.TrimPrefix(tok, m[0]); rest != "" {
				if !strings.HasPrefix(rest, "&") { // 2>&1 / >&2 是 fd 复制，不是路径
					add(rest)
				}
			} else if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "&") {
				add(argv[i+1])
			}
			continue
		}
		if m := ddOfRe.FindStringSubmatch(tok); m != nil {
			add(m[1])
		}
	}
	if len(argv) == 0 {
		return out
	}
	name := filepath.Base(argv[0])
	args := argv[1:]
	switch {
	case name == "dd":
		// of= 已在上面处理
	case name == "sed":
		if hasInPlace(args) {
			out = append(out, firstNonFlag(skipFirstNonFlag(args))...)
		}
	case name == "curl":
		out = append(out, flagValues(args, "-o", "--output")...)
	case name == "wget":
		out = append(out, flagValues(args, "-O", "--output-document")...)
	case name == "unzip":
		out = append(out, flagValues(args, "-d")...)
	default:
		if mode, ok := writeCommands[name]; ok {
			switch mode {
			case pickLast:
				if p := lastNonFlag(args); p != "" {
					out = append(out, p)
				}
			case pickAfterMode:
				out = append(out, firstNonFlag(skipFirstNonFlag(args))...)
			default:
				out = append(out, firstNonFlag(args)...)
			}
		}
	}
	return out
}

func hasInPlace(args []string) bool {
	for _, a := range args {
		if a == "--in-place" || strings.HasPrefix(a, "--in-place=") {
			return true
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "i") {
			return true
		}
	}
	return false
}

func skipFirstNonFlag(args []string) []string {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			return args[i+1:]
		}
	}
	return nil
}

func firstNonFlag(args []string) []string {
	var out []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

func lastNonFlag(args []string) string {
	last := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			last = a
		}
	}
	return last
}

func flagValues(args []string, names ...string) []string {
	var out []string
	for i, a := range args {
		for _, n := range names {
			if a == n && i+1 < len(args) {
				out = append(out, args[i+1])
			} else if strings.HasPrefix(a, n+"=") {
				out = append(out, strings.TrimPrefix(a, n+"="))
			}
		}
	}
	return out
}

// splitCommand 把命令行按 ; && || | 与换行切成简单命令（引号内不切），每段再按空白
// 切词（引号内的空白保留）。
func splitCommand(cmd string) [][]string {
	var (
		out     [][]string
		cur     []string
		tok     strings.Builder
		quote   rune
		escaped bool
	)
	flushTok := func() {
		if tok.Len() > 0 {
			cur = append(cur, tok.String())
			tok.Reset()
		}
	}
	flushCmd := func() {
		flushTok()
		if len(cur) > 0 {
			out = append(out, cur)
			cur = nil
		}
	}
	runes := []rune(cmd)
	for i, r := range runes {
		if escaped {
			tok.WriteRune(r)
			escaped = false
			continue
		}
		switch {
		case r == '\\':
			if quote == 0 || quote == '"' {
				escaped = true
				continue
			}
			tok.WriteRune(r)
		case quote != 0:
			if r == quote {
				quote = 0
				continue
			}
			tok.WriteRune(r)
		case r == 0x27 || r == '"':
			quote = r
		case r == ' ' || r == '\t':
			flushTok()
		case r == '\n' || r == ';':
			flushCmd()
		case r == '&':
			// 2>&1 / >&file 里的 & 属于重定向，不切命令。
			if n := peek(runes, i); n == '>' || (n >= '0' && n <= '9' && strings.HasSuffix(tok.String(), ">")) {
				tok.WriteRune(r)
				continue
			}
			flushCmd()
		case r == '|' || r == '(' || r == ')':
			flushCmd()
		default:
			tok.WriteRune(r)
		}
	}
	flushCmd()
	return out
}

// peek 取下一个 rune（越界返回 0）。
func peek(rs []rune, i int) rune {
	if i+1 < len(rs) {
		return rs[i+1]
	}
	return 0
}

// allows 判定一个写入目标是否在白名单内。
func (s *Sandbox) allows(raw string) bool {
	p := strings.TrimSpace(raw)
	if p == "" || strings.HasPrefix(p, "-") {
		return true
	}
	if strings.ContainsAny(p, "$`") {
		return true // 静态展不开，宁放过
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/"))
		}
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(s.workDir, p)
	}
	p = filepath.Clean(p)
	for _, d := range kernelPseudo {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	for _, root := range s.roots {
		if root == "" {
			continue
		}
		if p == root || strings.HasPrefix(p, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// --- env 清污 ---

// envPrefix 生成 env -i 的前缀：白名单继承 + BashEnv 注入项（含 TMPDIR）。Windows 上
// 没有 env(1)，返回空（退回继承父环境）。
func (s *Sandbox) envPrefix() string {
	if runtime.GOOS == "windows" {
		return ""
	}
	parts := make([]string, 0, 16)
	hasPath := false
	for _, kv := range os.Environ() {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || !s.policy.EnvPassthrough(name) {
			continue
		}
		if strings.EqualFold(name, "PATH") {
			hasPath = true
		}
		parts = append(parts, shellQuote(kv))
	}
	for _, kv := range s.extraEnv {
		if kv == "" {
			continue
		}
		if strings.HasPrefix(kv, "PATH=") {
			hasPath = true
		}
		parts = append(parts, shellQuote(kv))
	}
	if !hasPath {
		parts = append(parts, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	}
	return "env -i " + strings.Join(parts, " ")
}

// shellQuote 单引号包裹一个 env 赋值（内部单引号转义）。
func shellQuote(kv string) string {
	return "'" + strings.ReplaceAll(kv, "'", "'\\''") + "'"
}

// --- Bash 包装 ---

// sandboxBash 是 Bash 的沙箱包装：前置校验 + 上限夹逼 + env 前缀 + 进程归属记账。
// Name/Description/Schema/权限/调度标记全部委托给原工具（settlement 按名字隐藏 "Bash"
// 的做法照旧生效）。
type sandboxBash struct {
	actool.CoreTool
	sb *Sandbox
}

func (b *sandboxBash) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var req struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if err := json.Unmarshal(in, &req); err != nil {
		return b.CoreTool.Call(ctx, in, tc)
	}
	managed := tc != nil && tc.Tasks != nil
	if managed {
		b.sb.run.attach(tc.Tasks)
	}
	next := in
	if b.sb.policy.Enabled {
		// 上限只在沙箱开着时生效（关掉 = 连上限一起放掉，回收照旧）。
		if req.RunInBackground && managed {
			if n := b.sb.run.detachedAlive(); n >= b.sb.policy.MaxBackground {
				return actool.Errorf(fmt.Sprintf(
					"沙箱拒绝：后台任务已达上限（%d 个存活，上限 %d）。先用 TaskOutput 读掉输出、TaskStop 停掉不再需要的，或等它们跑完再起新的。",
					n, b.sb.policy.MaxBackground)), nil
			}
		}
		if bad := b.sb.checkCommand(req.Command); len(bad) > 0 {
			return actool.Errorf(fmt.Sprintf(
				"沙箱拒绝写入：%s 不在本 run 的可写白名单内。可写根：%s。把产物写进本 run 目录或 /tmp 下（TMPDIR 已指向本 run 临时目录）；确实要写外部路径时在 config 的 sandbox.write_allow 里加根。",
				strings.Join(bad, "、"), strings.Join(b.sb.roots, "、"))), nil
		}
		timeout := b.sb.clampTimeout(req.TimeoutMS)
		rewritten := b.sb.rewrite(req.Command)
		if rewritten != req.Command || timeout != req.TimeoutMS {
			next = marshalBashInput(rewritten, timeout, req.RunInBackground)
		}
	}

	before := map[string]bool{}
	if managed {
		for _, info := range tc.Tasks.List() {
			before[info.ID] = true
		}
	}
	res, err := b.CoreTool.Call(ctx, next, tc)
	if managed {
		class := bgForeground
		if req.RunInBackground {
			class = bgDetached
		}
		for _, info := range tc.Tasks.List() {
			if !before[info.ID] {
				b.sb.run.noteSpawn(info.ID, class)
			}
		}
	}
	return res, err
}

// clampTimeout 把模型给的 timeout 夹到策略上限（0 = 用上限本身）。
func (s *Sandbox) clampTimeout(ms int) int {
	capMS := int(s.policy.BashTimeoutCap / 1e6)
	if capMS <= 0 {
		return ms
	}
	if ms <= 0 || ms > capMS {
		return capMS
	}
	return ms
}

// rewrite 给命令加 env -i 前缀（沙箱关掉时原样返回）。
func (s *Sandbox) rewrite(cmd string) string {
	if !s.policy.Enabled {
		return cmd
	}
	if prefix := s.envPrefix(); prefix != "" {
		return prefix + " bash -c " + shellQuote(cmd)
	}
	return cmd
}

func marshalBashInput(cmd string, timeoutMS int, background bool) json.RawMessage {
	m := map[string]any{"command": cmd}
	if timeoutMS > 0 {
		m["timeout_ms"] = timeoutMS
	}
	if background {
		m["run_in_background"] = true
	}
	b, err := json.Marshal(m)
	if err != nil {
		return json.RawMessage("{}")
	}
	return b
}

func absOr(p, fallback string) string {
	if p == "" {
		p = fallback
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// slug 把 agent 名压成安全的目录名。
func slug(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "agent"
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, s)
}
