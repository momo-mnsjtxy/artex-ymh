package agent

// 批 5 B4(设计文档 HONEYPOT-DETECTION-DESIGN.md 二-B「自身防护」第 4 条):客户端 UA 池。
// 野样本里蜜罐的触发器正是「UA/TLS 指纹失配」——裸 Chrome UA + curl TLS 的半吊子
// 伪装不如不装。平台统一按任务稳定分配一个主流 UA,经 BashEnv 注入 ARTEX_UA,
// worker 的 HTTP 客户端(curl/httpx 等)整任务使用同一个,不乱换、不半伪装。

import (
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"strings"

	"github.com/Autumn-27/artex/config"
)

// DefaultUAPool 是 settings 键 web_ua_pool 未配置时的默认池:两个主流 Chrome
// (Windows x64,近期版本)。
func DefaultUAPool() []string {
	return []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
	}
}

// UAPoolFromSetting 解析 settings 键 web_ua_pool(JSON 字符串数组);空/非法/
// 解析后无有效条目时回落默认池。
func UAPoolFromSetting(raw string) []string {
	var pool []string
	if err := json.Unmarshal([]byte(raw), &pool); err == nil {
		out := make([]string, 0, len(pool))
		for _, ua := range pool {
			if ua = strings.TrimSpace(ua); ua != "" {
				out = append(out, ua)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return DefaultUAPool()
}

// PickUA 按任务稳定分配:hash(taskID) % len(pool)。同一任务永远拿到同一个 UA
// (任务内不更换是纪律的一部分);pool 为空回落默认池。
//
// 目标侧指纹策略(fingerprint.go)叠在这里,让所有取 UA 的路径(worker 的
// ARTEX_UA、webshell 驱动、资产补全)共用同一个开关:策略关闭回旧
// "Mozilla/5.0 (ARTEX)";配了显式静态指纹则恒定那一条。
func PickUA(pool []string, taskID int64) string {
	if !FingerprintEnabled() {
		return legacyTargetUA
	}
	if ua := config.FingerprintUA(); ua != "" {
		return ua
	}
	if len(pool) == 0 {
		pool = DefaultUAPool()
	}
	h := fnv.New64a()
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(taskID))
	_, _ = h.Write(buf[:])
	return pool[h.Sum64()%uint64(len(pool))]
}
