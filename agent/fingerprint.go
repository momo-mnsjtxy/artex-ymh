package agent

// 出站指纹策略(身份隐藏):目标是让暴露在公开面的目标「看不出这是 artex agent」。
// 任何打到目标身上的字面量(UA、附加头、webshell 口令参数名)都只从这里取,不散落
// 到调用点——调用点写死字面量正是这次要收掉的漏点(http_shell 曾直写
// "Mozilla/5.0 (ARTEX)")。
//
// 原则:
//   - 默认全开(config fingerprint 全零即开):UA 从池里按种子稳定选(同一任务/同一
//     会话恒定,任务内不换),附加头只放浏览器常见项,口令参数名 cmd 之外的弱特征都
//     可配掉。
//   - 一键回旧:ARTEX_FINGERPRINT=off 或 config fingerprint.enabled=false → 旧 UA、
//     无附加头、口令参数名 cmd,行为与改造前逐字一致,便于对照排障。
//   - 平台自用流量(cve 同步 / selfupdate / 平台 Web UI)不在此策略内:那几条是自家
//     主机与 CDN,留 artex 字样合理(db/cve.go、selfupdate/*)。

import (
	"hash/fnv"

	"github.com/Autumn-27/artex/config"
)

// legacyTargetUA 是关闭指纹策略时的旧 UA——目标侧唯一保留的 artex 字样,也是
// 「回旧行为」的锚点。
const legacyTargetUA = "Mozilla/5.0 (ARTEX)"

// FingerprintEnabled 报告目标侧指纹策略是否生效(默认生效)。
func FingerprintEnabled() bool { return config.FingerprintEnabled() }

// TargetUA 返回一个按种子稳定分配的普通浏览器 UA:同一种子永远同一 UA,任务内不换
// (任务内更换本身就是可识别信号)。开关、静态指纹覆盖、池选择都在 PickUA 里
// (worker 的 ARTEX_UA 走同一条),这里只做目标侧的命名入口。
func TargetUA(pool []string, seed int64) string {
	return PickUA(pool, seed)
}

// TargetUAForTask 是 TargetUA 的任务版:http_shell / enrich 与 worker 的
// ARTEX_UA 共用同一 UA 源,同任务同一 UA。
func TargetUAForTask(pool []string, taskID int64) string {
	return TargetUA(pool, taskID)
}

// TargetUAForSeed 是 TargetUA 的字符串种子版(webshell 按 URL、资产按 host 稳定)。
func TargetUAForSeed(seed string) string {
	return TargetUA(config.FingerprintUAPool(), HashSeed(seed))
}

// HashSeed 把任意标识(webshell URL / host)折成稳定的 int64 种子。
func HashSeed(seed string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(seed))
	return int64(h.Sum64())
}

// defaultBrowserHeaders 是策略默认附加头:只放浏览器一定会发的常见项,一个
// artex 特征都没有。Accept-Encoding 刻意不设——交给 Transport 自动加,避免自管
// gzip 解压。
func defaultBrowserHeaders() map[string]string {
	return map[string]string{
		"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
	}
}

// TargetHeaders 返回目标侧请求该带的附加头(浏览器常见头,可被 config
// fingerprint.headers / ARTEX_FP_HEADERS 整体覆盖)。策略关闭返回 nil = 旧行为
// (只有调用点显式设的 Content-Type)。
func TargetHeaders() map[string]string {
	if !FingerprintEnabled() {
		return nil
	}
	if h := config.FingerprintHeaders(); len(h) > 0 {
		return h
	}
	return defaultBrowserHeaders()
}

// TargetStaticHeaders 只返回配置出来的静态指纹头(不含默认浏览器头)。用于调用点
// 已经把默认头展开进结构体的场景,避免重复取配置。
func TargetStaticHeaders() map[string]string {
	if !FingerprintEnabled() {
		return nil
	}
	return config.FingerprintHeaders()
}

// WebshellPassParam 返回 webshell 默认口令参数名(POST 字段名)。默认 "cmd"(通用
// 词,无 artex 特征);要更强的反指纹就配 config fingerprint.webshell_pass_param
// 或 ARTEX_FP_PASS_PARAM。关闭策略恒回 "cmd"。
func WebshellPassParam() string {
	if !FingerprintEnabled() {
		return "cmd"
	}
	return config.WebshellPassParam()
}
