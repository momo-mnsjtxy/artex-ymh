package agent

// captcha_solve：用 cfsolve（github.com/heyfung/cfsolve）一次性求解人机验证——
// kind=widget 交回 Cloudflare Turnstile 的 widget token，kind=challenge 交回
// "cf_clearance=..." 供调用方塞进 Cookie。
//
// 每次调用建一个独立空目录（cfsolve 要求目录不存在或为空），跑完无论成败都删掉；
// ctx 取消/超时一律杀【整个进程组】，不留孤儿持有管道把调用挂死。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/config"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	captchaDefaultTimeout = 60 // 秒：缺省超时
	captchaMaxTimeout     = 300
	captchaMinTimeout     = 1
	captchaStderrTail     = 2000 // 出错时回给模型的 stderr 尾部字节数
	captchaWaitDelay      = 5 * time.Second
)

// agentToolsDir 是外部二进制/profile 的落地目录（与 server 的 ARTEX_CHISEL_PATH →
// data/tools/chisel 同一范式）：优先用已接线的数据目录，未接线时回退 <BaseDir>/data。
func agentToolsDir() string {
	if d := AgentDataDir(); d != "" {
		return filepath.Join(d, "tools")
	}
	return filepath.Join(config.BaseDir(), "data", "tools")
}

// tailBuffer 只保留最后 max 字节（stderr 可能很长，模型只需要尾部原因）。
type tailBuffer struct {
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return strings.TrimSpace(string(t.buf)) }

// setProcGroup 让子进程自成进程组，取消/超时才能连子进程一起杀掉。syscall.SysProcAttr
// 的字段是分平台的（Setpgid 只有 unix、CreationFlags 只有 windows），这里用反射设置，
// 好让本文件保持零 build-tag：windows 发行版照旧编译，unix 上拿到真实进程组。
func setProcGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	sv := reflect.ValueOf(cmd.SysProcAttr).Elem()
	if f := sv.FieldByName("Setpgid"); f.IsValid() && f.CanSet() && f.Kind() == reflect.Bool {
		f.SetBool(true)
	}
	if f := sv.FieldByName("CreationFlags"); f.IsValid() && f.CanSet() && f.Kind() == reflect.Uint32 {
		f.SetUint(0x00000200) // CREATE_NEW_PROCESS_GROUP
	}
}

// killProcGroup SIGKILL 整个进程组：负 pid 只有 syscall.Kill 能打，而它在 windows 上
// 不存在——所以走 kill(1)（unix 一律自带），拿不到再退回单进程 Kill。
func killProcGroup(p *os.Process) {
	if p == nil {
		return
	}
	if runtime.GOOS != "windows" {
		if bin, err := exec.LookPath("kill"); err == nil {
			if exec.Command(bin, "-9", "-"+strconv.Itoa(p.Pid)).Run() == nil {
				return
			}
		}
	}
	_ = p.Kill()
}

// captchaTimeout 把 timeout_seconds 夹到 [min,max]；未给用缺省。
func captchaTimeout(secs int) time.Duration {
	if secs <= 0 {
		secs = captchaDefaultTimeout
	}
	if secs < captchaMinTimeout {
		secs = captchaMinTimeout
	}
	if secs > captchaMaxTimeout {
		secs = captchaMaxTimeout
	}
	return time.Duration(secs) * time.Second
}

// captchaSolveTool 是 captcha_solve 工具。
func (t *ToolSet) captchaSolveTool() actool.CoreTool {
	return writeTool("captcha_solve",
		"用 cfsolve 求解人机验证，一次性拿到可用凭据（串行、较重，别并发堆）。\n"+
			"kind=widget（缺省）：求解 Cloudflare Turnstile，返回 widget token（回填到表单的 cf-turnstile-response / 登录接口字段）。必须给 sitekey。\n"+
			"kind=challenge：无感挑战页，返回 \"cf_clearance=...\"，把整段塞进后续请求的 Cookie 头即可。\n"+
			"给 proxy 走指定出口（http://user:pass@host:port），给 timeout_seconds 限定最长等待（缺省 "+strconv.Itoa(captchaDefaultTimeout)+
			" 秒，上限 "+strconv.Itoa(captchaMaxTimeout)+" 秒）。返回 token 与耗时；失败回可照做的原因（缺二进制/缺 profile/超时/站点参数不符）。",
		obj(map[string]any{
			"url":             str("需要验证的页面 URL（http/https）"),
			"sitekey":         str("Turnstile sitekey（kind=widget 必填）"),
			"action":          str("Turnstile action（可选，页面脚本里那个 action 值）"),
			"cdata":           str("Turnstile cdata（可选）"),
			"kind":            map[string]any{"type": "string", "enum": []string{"widget", "challenge"}, "description": "widget=取 token / challenge=取 cf_clearance", "default": "widget"},
			"proxy":           str("出口代理 URL（可选，如 http://127.0.0.1:7890 或 http://user:pass@host:port）"),
			"timeout_seconds": intp("最长等待秒数（缺省 " + strconv.Itoa(captchaDefaultTimeout) + "，上限 " + strconv.Itoa(captchaMaxTimeout) + "）"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL            string `json:"url"`
				Sitekey        string `json:"sitekey"`
				Action         string `json:"action"`
				Cdata          string `json:"cdata"`
				Kind           string `json:"kind"`
				Proxy          string `json:"proxy"`
				TimeoutSeconds int    `json:"timeout_seconds"`
			}
			_ = json.Unmarshal(in, &a)
			return t.captchaSolve(ctx, a.URL, a.Sitekey, a.Action, a.Cdata, a.Kind, a.Proxy, a.TimeoutSeconds)
		})
}

func (t *ToolSet) captchaSolve(ctx context.Context, url, sitekey, action, cdata, kind, proxy string, timeoutSecs int) (actool.Result, error) {
	url = strings.TrimSpace(url)
	if url == "" {
		return actool.Errorf("缺少 url：给需要过验证的页面地址（http/https）"), nil
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return actool.Errorf("url 必须是 http:// 或 https:// 开头，收到：" + truncateRunes(url, 120)), nil
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		kind = "widget"
	}
	if kind != "widget" && kind != "challenge" {
		return actool.Errorf("kind 只能是 widget 或 challenge，收到：" + kind), nil
	}
	sitekey = strings.TrimSpace(sitekey)
	if kind == "widget" && sitekey == "" {
		return actool.Errorf("kind=widget 需要 sitekey：从页面里 cf-turnstile 的 data-sitekey（或 render 调用的 sitekey 参数）取"), nil
	}

	toolsDir := agentToolsDir()
	binPath := config.CFSolvePath(toolsDir)
	if _, err := os.Stat(binPath); err != nil {
		return actool.Errorf("cfsolve 二进制缺失：" + binPath + "（" + err.Error() + "）。\n" +
			"放法：把 cfsolve 可执行文件放到该路径并 chmod +x（unix），或用环境变量 ARTEX_CFSOLVE_PATH / 配置项 captcha.binary_path 指到一个已存在的位置。\n" +
			"来源：github.com/heyfung/cfsolve 的 release 构建。"), nil
	}
	profilePath := config.CFSolveProfilePath(toolsDir)
	if _, err := os.Stat(profilePath); err != nil {
		return actool.Errorf("cfsolve 指纹 profile 缺失：" + profilePath + "（" + err.Error() + "）。\n" +
			"放法：把该 profile 的 .json 放到 " + filepath.Dir(profilePath) + "/，或用环境变量 ARTEX_CFSOLVE_PROFILE / 配置项 captcha.profile 指定别的 profile（也可直接给绝对 .json 路径）。\n" +
			"当前 profile 名：" + config.CFSolveProfile()), nil
	}

	workDir, err := os.MkdirTemp("", "artex-cfsolve-")
	if err != nil {
		return actool.Errorf("建 cfsolve 临时目录失败：" + err.Error()), nil
	}
	defer os.RemoveAll(workDir) // cfsolve 目录每次独立，跑完必删（失败/超时也删）

	args := []string{"challenge", "--page", url, workDir, "--solve", "--fingerprint", profilePath}
	if sitekey != "" {
		args = append(args, "--sitekey", sitekey)
	}
	if v := strings.TrimSpace(action); v != "" {
		args = append(args, "--action", v)
	}
	if v := strings.TrimSpace(cdata); v != "" {
		args = append(args, "--cdata", v)
	}
	// 显式给了就用显式的，否则跟随本 run 的出口代理（与 Bash/WebFetch 同源），
	// 让验证请求也进记录、与后续会话保持同一出口身份。
	if v := strings.TrimSpace(proxy); v == "" {
		proxy = t.proxyAddr
	} else {
		proxy = v
	}
	if proxy != "" {
		args = append(args, "--proxy", proxy)
	}

	timeout := captchaTimeout(timeoutSecs)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(binPath, args...)
	var stdout bytes.Buffer
	stderr := &tailBuffer{max: captchaStderrTail}
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	cmd.Env = append(os.Environ(), "CFSOLVE_COMPACT=1")
	cmd.WaitDelay = captchaWaitDelay
	setProcGroup(cmd)

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return actool.Errorf("启动 cfsolve 失败（" + binPath + "）：" + err.Error() + "；确认它有可执行权限、架构与平台匹配"), nil
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()

	var waitErr error
	select {
	case waitErr = <-waited:
	case <-runCtx.Done():
		killProcGroup(cmd.Process)
		<-waited // 进程组已死，管道随之关闭，Wait 必然返回
		waitErr = runCtx.Err()
	}
	elapsed := time.Since(start).Round(10 * time.Millisecond)

	// 已经拿到的 token 优先：deadline 与正常退出同时发生时 select 可能挑中 Done 分支，
	// 不能把一个有效 token 当超时丢掉。
	token := pickToken(stdout.String())
	// 先认自己的 deadline，再认调用方取消：父 ctx 取消时 runCtx.Err() 是 Canceled，
	// 不能用"runCtx 有错"一律当超时。
	if token == "" && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return actool.Errorf(fmt.Sprintf("cfsolve 超时（%s，进程组已杀）：%s。\n可加大 timeout_seconds（上限 %d 秒），或检查出口代理是否通。",
			timeout, captchaStderrHint(stderr.String()), captchaMaxTimeout)), nil
	}
	if token == "" && (errors.Is(waitErr, context.Canceled) || ctx.Err() != nil) {
		return actool.Errorf("cfsolve 被取消（调用方 ctx 结束，进程组已杀）：" + captchaStderrHint(stderr.String())), nil
	}
	if token == "" && waitErr != nil {
		return actool.Errorf("cfsolve 失败：" + waitErr.Error() + "，耗时 " + elapsed.String() + "。" + captchaStderrHint(stderr.String()) +
			"\n常见原因：proxy 不通 / url 上并没有该验证 / sitekey 与页面不匹配 / profile 与该站点不兼容（可换 ARTEX_CFSOLVE_PROFILE）。"), nil
	}

	if token == "" {
		return actool.Errorf("cfsolve 正常退出但没有拿到 token（耗时 " + elapsed.String() + "）。" + captchaStderrHint(stderr.String())), nil
	}
	return actool.Text(captchaResultText(token, kind, elapsed, sitekey)), nil
}

// pickToken 取 stdout 里第一条非空行（CFSOLVE_COMPACT=1 只打 token，进度走 stderr）。
func pickToken(stdout string) string {
	for _, line := range strings.Split(stdout, "\n") {
		if v := strings.TrimSpace(line); v != "" {
			return v
		}
	}
	return ""
}

// captchaStderrHint 把 stderr 尾部接成一句可读提示（空则说明没输出）。
func captchaStderrHint(tail string) string {
	if tail == "" {
		return "cfsolve 没有输出 stderr"
	}
	return "cfsolve stderr 尾部：" + tail
}

// captchaResultText 是成功回执：token 原样在前（便于直接复制），后面附用法与耗时。
func captchaResultText(token, kind string, elapsed time.Duration, sitekey string) string {
	var sb strings.Builder
	if kind == "challenge" {
		if !strings.HasPrefix(token, "cf_clearance=") {
			token = "cf_clearance=" + token
		}
		sb.WriteString(token + "\n")
		sb.WriteString("用法：把上面整段（cf_clearance=<值>）放进后续请求的 Cookie 头，正常带 UA/Referer，别换 IP。\n")
	} else {
		sb.WriteString("token=" + token + "\n")
		sb.WriteString("用法：把这个值作为 cf-turnstile-response（或站点登录接口对应的 turnstile 字段）连同站点 cookie 提交；token 一次性、约 5 分钟内有效，别复用。\n")
		if sitekey != "" {
			sb.WriteString("sitekey=" + sitekey + "\n")
		}
	}
	sb.WriteString("kind=" + kind + " 耗时 " + elapsed.String())
	return sb.String()
}
