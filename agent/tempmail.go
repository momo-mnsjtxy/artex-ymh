package agent

// temp_email：一次性临时邮箱（mail.tm 兼容 API）。worker/主 agent 注册账号时用它收
// 验证邮件——建号、收信、读正文、用完即销，全程不碰真实邮箱。
//
// 账号口令由本文件在进程内留存（agent 只拿到地址与 mailbox id），token 失效自动重取
// 一次；信箱登记表有上限，最久未用的先淘汰（不淘汰会随任务无限涨）。

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	tempMailInboxLimit  = 20               // inbox 一次最多列几封
	tempMailDomainLimit = 50               // domains 一次最多列几个
	tempMailBodyRunes   = 4000             // read 正文截断长度（rune）
	tempMailBoxesCap    = 32               // 进程内信箱登记表上限
	tempMailHTTPTimeout = 20 * time.Second // 单次 HTTP 超时（ctx 取消优先）
)

// tempMailbox 是一个已建信箱：口令只留在这里，token 惰性刷新。
type tempMailbox struct {
	ID       string
	Address  string
	Password string
	Token    string
	Created  time.Time
	LastUse  time.Time
}

var (
	tempMailMu     sync.Mutex
	tempMailBoxes  = map[string]*tempMailbox{} // key: 小写地址
	tempMailRecent []string                    // 地址，末尾最新
)

// rememberBox 登记信箱并设为最近使用；超出上限淘汰最久未用的。
func rememberBox(b *tempMailbox) {
	tempMailMu.Lock()
	defer tempMailMu.Unlock()
	key := strings.ToLower(b.Address)
	b.LastUse = time.Now()
	tempMailBoxes[key] = b
	touchRecentLocked(key)
	for len(tempMailBoxes) > tempMailBoxesCap {
		oldest, oldestAt := "", time.Time{}
		for k, v := range tempMailBoxes {
			if oldest == "" || v.LastUse.Before(oldestAt) {
				oldest, oldestAt = k, v.LastUse
			}
		}
		if oldest == "" {
			break
		}
		delete(tempMailBoxes, oldest)
		untouchRecentLocked(oldest)
	}
}

func touchRecentLocked(key string) {
	untouchRecentLocked(key)
	tempMailRecent = append(tempMailRecent, key)
}

func untouchRecentLocked(key string) {
	out := tempMailRecent[:0]
	for _, k := range tempMailRecent {
		if k != key {
			out = append(out, k)
		}
	}
	tempMailRecent = out
}

// lookupBox 按地址 / mailbox id / 缺省（最近使用）定位信箱。
func lookupBox(id, address string) *tempMailbox {
	tempMailMu.Lock()
	defer tempMailMu.Unlock()
	if address = strings.ToLower(strings.TrimSpace(address)); address != "" {
		b, ok := tempMailBoxes[address]
		if !ok {
			return nil
		}
		b.LastUse = time.Now()
		touchRecentLocked(address)
		return b
	}
	if id = strings.TrimSpace(id); id != "" {
		for k, b := range tempMailBoxes {
			if b.ID == id {
				b.LastUse = time.Now()
				touchRecentLocked(k)
				return b
			}
		}
		return nil
	}
	if len(tempMailRecent) == 0 {
		return nil
	}
	b := tempMailBoxes[tempMailRecent[len(tempMailRecent)-1]]
	if b != nil {
		b.LastUse = time.Now()
	}
	return b
}

// forgetBox 销号后从登记表移除。
func forgetBox(b *tempMailbox) {
	tempMailMu.Lock()
	defer tempMailMu.Unlock()
	key := strings.ToLower(b.Address)
	delete(tempMailBoxes, key)
	untouchRecentLocked(key)
}

// resetTempMailboxesForTest 清空登记表，避免用例之间串味。
func resetTempMailboxesForTest() {
	tempMailMu.Lock()
	defer tempMailMu.Unlock()
	tempMailBoxes = map[string]*tempMailbox{}
	tempMailRecent = nil
}

const tempMailRandAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

func tempMailRand(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, c := range buf {
		sb.WriteByte(tempMailRandAlphabet[int(c)%len(tempMailRandAlphabet)])
	}
	return sb.String(), nil
}

// tempMailReply 是一次 HTTP 往返的原始结果。
type tempMailReply struct {
	Status int
	Header http.Header
	Body   []byte
}

// errText 是只带文案的错误（不做 errors.Is 匹配）。
type errText string

func (e errText) Error() string { return string(e) }

// tempMailCall 发一次请求；连接层失败翻成可操作的文案（带 base，便于改配置）。
// 出口随 ToolSet：代理与 MITM CA 由 SetProxy 按 run 设置，与 Bash/WebFetch 同一出口。
func (t *ToolSet) tempMailCall(ctx context.Context, method, path, token string, body any) (*tempMailReply, error) {
	base := config.TempMailBaseURL()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := toolHTTPClient(t.proxyAddr, t.proxyCA, tempMailHTTPTimeout).Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errText("临时邮箱服务不可达（" + base + "）：" + err.Error() +
			"。公共 mail.tm 被墙/限流时可用 ARTEX_TEMPMAIL_BASE 指到自建的 mail.tm 兼容服务。")
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return &tempMailReply{Status: resp.StatusCode, Header: resp.Header, Body: data}, nil
}

// truncateRunes 按 rune 截断并注明原文长度。
func truncateRunes(s string, limit int) string {
	rs := []rune(s)
	if len(rs) <= limit {
		return s
	}
	return string(rs[:limit]) + "…(已截断，原文 " + strconv.Itoa(len(rs)) + " 字符)"
}

// tempMailMessage 取服务端 JSON 的 message/detail（取不到就回原始片段）。
func tempMailMessage(body []byte) string {
	var m struct {
		Message string `json:"message"`
		Detail  string `json:"detail"`
	}
	if json.Unmarshal(body, &m) == nil {
		if s := strings.TrimSpace(m.Message + " " + m.Detail); s != "" {
			return " 服务端：" + truncateRunes(s, 200)
		}
	}
	if s := strings.TrimSpace(string(body)); s != "" {
		return " 原始响应：" + truncateRunes(s, 200)
	}
	return ""
}

// tempMailStatusError 把非预期状态码翻成模型能照做的动作。
func tempMailStatusError(op string, r *tempMailReply) string {
	detail := tempMailMessage(r.Body)
	switch r.Status {
	case http.StatusTooManyRequests:
		wait := strings.TrimSpace(r.Header.Get("Retry-After"))
		if wait == "" {
			wait = "几"
		}
		return "临时邮箱服务限流（429）：等 " + wait + " 秒再试（限制按请求频次累计，过一会儿才恢复）。" + detail
	case http.StatusUnauthorized:
		return op + " 失败：token 失效（401）且重取仍不通过，可重新 action=create 换一个信箱。" + detail
	case http.StatusUnprocessableEntity, http.StatusConflict:
		return op + " 失败：地址或口令不符合服务要求（" + strconv.Itoa(r.Status) + "）。" + detail
	case http.StatusNotFound:
		return op + " 失败：不存在（404），可能已被服务端回收。" + detail
	}
	return op + " 失败：HTTP " + strconv.Itoa(r.Status) + "。" + detail
}

// tempMailReauth 用留存的地址/口令重取 token（401 后的一次重试）。
func (t *ToolSet) tempMailReauth(ctx context.Context, b *tempMailbox) error {
	r, err := t.tempMailCall(ctx, http.MethodPost, "/token", "", map[string]string{
		"address": b.Address, "password": b.Password,
	})
	if err != nil {
		return err
	}
	if r.Status != http.StatusOK {
		return errText("重建 token 失败：" + tempMailStatusError("取 token", r))
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(r.Body, &out); err != nil || out.Token == "" {
		return errText("重建 token 失败：响应里没有 token。" + tempMailMessage(r.Body))
	}
	b.Token = out.Token
	return nil
}

// authedGet 带 token GET；401 时重取 token 再试一次。
func (t *ToolSet) authedGet(ctx context.Context, b *tempMailbox, path string) (*tempMailReply, error) {
	r, err := t.tempMailCall(ctx, http.MethodGet, path, b.Token, nil)
	if err != nil {
		return nil, err
	}
	if r.Status != http.StatusUnauthorized {
		return r, nil
	}
	if err := t.tempMailReauth(ctx, b); err != nil {
		return nil, err
	}
	return t.tempMailCall(ctx, http.MethodGet, path, b.Token, nil)
}

// tempMailDomain 是 /domains 的元素。
type tempMailDomain struct {
	Domain   string `json:"domain"`
	IsActive *bool  `json:"isActive"`
}

// tempMailDomains 取可用域名（isActive=false 的跳过）。
func (t *ToolSet) tempMailDomains(ctx context.Context) ([]string, error) {
	r, err := t.tempMailCall(ctx, http.MethodGet, "/domains", "", nil)
	if err != nil {
		return nil, err
	}
	if r.Status != http.StatusOK {
		return nil, errText(tempMailStatusError("取域名", r))
	}
	var out struct {
		Member []tempMailDomain `json:"hydra:member"`
	}
	if err := json.Unmarshal(r.Body, &out); err != nil {
		return nil, errText("取域名失败：响应不是预期的 JSON（" + truncateRunes(string(r.Body), 160) + "）")
	}
	var doms []string
	for _, d := range out.Member {
		if d.Domain == "" || (d.IsActive != nil && !*d.IsActive) {
			continue
		}
		doms = append(doms, d.Domain)
	}
	if len(doms) == 0 {
		return nil, errText("取域名失败：服务端没有可用域名（" + config.TempMailBaseURL() + "）")
	}
	return doms, nil
}

// createMailbox 建一个信箱并登记（地址冲突时换局部名重试一次）。
func (t *ToolSet) createMailbox(ctx context.Context) (*tempMailbox, string, error) {
	doms, err := t.tempMailDomains(ctx)
	if err != nil {
		return nil, "", err
	}
	domain := doms[0]
	var lastErr string
	for attempt := 0; attempt < 2; attempt++ {
		local, err := tempMailRand(10)
		if err != nil {
			return nil, "", err
		}
		pass, err := tempMailRand(16)
		if err != nil {
			return nil, "", err
		}
		address := local + "@" + domain
		r, err := t.tempMailCall(ctx, http.MethodPost, "/accounts", "", map[string]string{
			"address": address, "password": pass,
		})
		if err != nil {
			return nil, "", err
		}
		if r.Status == http.StatusUnprocessableEntity || r.Status == http.StatusConflict {
			lastErr = tempMailStatusError("建号", r)
			continue
		}
		if r.Status != http.StatusCreated && r.Status != http.StatusOK {
			return nil, "", errText(tempMailStatusError("建号", r))
		}
		var acc struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(r.Body, &acc)
		box := &tempMailbox{ID: acc.ID, Address: address, Password: pass, Created: time.Now()}
		if err := t.tempMailReauth(ctx, box); err != nil {
			return nil, "", err
		}
		if box.ID == "" {
			box.ID = address
		}
		rememberBox(box)
		return box, domain, nil
	}
	return nil, "", errText("建号失败（两次都撞地址）：" + lastErr)
}

var htmlTagRe = regexp.MustCompile("(?s)<[^>]*>")

// tempEmailTool 是 temp_email 工具。口令不外泄：模型只看到地址与 mailbox id。
func (t *ToolSet) tempEmailTool() actool.CoreTool {
	return writeTool("temp_email",
		"一次性临时邮箱（mail.tm）：注册第三方账号时收验证/激活邮件用，用完销号，不碰真实邮箱。\n"+
			"action=create 建新信箱并返回 address 与 mailbox_id（口令由工具留存，不用管）；action=inbox 列最近邮件"+
			"（邮件 id/发件人/主题/时间，不拉正文）；action=read 取单封【纯文本】正文（截断到 "+strconv.Itoa(tempMailBodyRunes)+" 字符）；"+
			"action=delete 销号；action=domains 列可用域名（当前域名收不到信时换一个）。\n"+
			"inbox/read/delete 不给 mailbox_id/address 时默认操作最近使用的信箱。返回体是 JSON。",
		obj(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"create", "inbox", "read", "delete", "domains"},
				"description": "create=建号 / inbox=列信 / read=读正文 / delete=销号 / domains=列域名",
			},
			"id":         str("邮件 id（action=read 必填）"),
			"address":    str("信箱地址（省略=最近建的那个）"),
			"mailbox_id": str("信箱 id（create 时返回；省略=最近建的那个）"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action    string `json:"action"`
				ID        string `json:"id"`
				Address   string `json:"address"`
				MailboxID string `json:"mailbox_id"`
			}
			_ = json.Unmarshal(in, &a)
			action := strings.ToLower(strings.TrimSpace(a.Action))
			if action == "" {
				return actool.Errorf("缺少 action：给 create / inbox / read / delete / domains 之一"), nil
			}
			switch action {
			case "domains":
				return t.tempMailDomainsResult(ctx)
			case "create":
				return t.tempMailCreateResult(ctx)
			case "inbox", "read", "delete":
				box := lookupBox(a.MailboxID, a.Address)
				if box == nil {
					return actool.Errorf("没有可用信箱（" + tempMailNoBoxHint(a.MailboxID, a.Address) + "）：先 action=create 建一个"), nil
				}
				switch action {
				case "inbox":
					return t.tempMailInboxResult(ctx, box)
				case "read":
					return t.tempMailReadResult(ctx, box, strings.TrimSpace(a.ID))
				}
				return t.tempMailDeleteResult(ctx, box)
			}
			return actool.Errorf("未知 action：" + action + "（可选 create / inbox / read / delete / domains）"), nil
		})
}

func tempMailNoBoxHint(mailboxID, address string) string {
	switch {
	case strings.TrimSpace(address) != "":
		return "地址 " + address + " 不在本进程登记表里"
	case strings.TrimSpace(mailboxID) != "":
		return "信箱 " + mailboxID + " 不在本进程登记表里"
	}
	return "本进程还没有建过信箱"
}

func (t *ToolSet) tempMailDomainsResult(ctx context.Context) (actool.Result, error) {
	doms, err := t.tempMailDomains(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if len(doms) > tempMailDomainLimit {
		doms = doms[:tempMailDomainLimit]
	}
	return jsonResult(map[string]any{"base": config.TempMailBaseURL(), "count": len(doms), "domains": doms})
}

func (t *ToolSet) tempMailCreateResult(ctx context.Context) (actool.Result, error) {
	box, domain, err := t.createMailbox(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return jsonResult(map[string]any{
		"address": box.Address, "mailbox_id": box.ID, "domain": domain,
		"next": "用这个地址去注册；验证邮件到达后 action=inbox（可带 mailbox_id=" + box.ID + "）查看，action=read id=<邮件 id> 读正文，用完 action=delete 销号。",
	})
}

func (t *ToolSet) tempMailInboxResult(ctx context.Context, box *tempMailbox) (actool.Result, error) {
	r, err := t.authedGet(ctx, box, "/messages")
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if r.Status != http.StatusOK {
		return actool.Errorf(tempMailStatusError("收件箱", r)), nil
	}
	var out struct {
		Member []struct {
			ID      string `json:"id"`
			Subject string `json:"subject"`
			Created string `json:"createdAt"`
			From    struct {
				Address string `json:"address"`
				Name    string `json:"name"`
			} `json:"from"`
		} `json:"hydra:member"`
	}
	if err := json.Unmarshal(r.Body, &out); err != nil {
		return actool.Errorf("解析收件箱失败：" + truncateRunes(string(r.Body), 200)), nil
	}
	lines := make([]string, 0, len(out.Member))
	for i, m := range out.Member {
		if i >= tempMailInboxLimit {
			break
		}
		from := m.From.Address
		if m.From.Name != "" {
			from = m.From.Name + " <" + from + ">"
		}
		lines = append(lines, "- id="+m.ID+" | from="+from+" | "+truncateRunes(m.Subject, 120)+" | "+m.Created)
	}
	return jsonResult(map[string]any{
		"address": box.Address, "mailbox_id": box.ID,
		"count": len(lines), "messages": lines,
		"next": "要读正文用 action=read id=<邮件 id>。",
	})
}

func (t *ToolSet) tempMailReadResult(ctx context.Context, box *tempMailbox, id string) (actool.Result, error) {
	if id == "" {
		return actool.Errorf("action=read 需要邮件 id（先 action=inbox 拿到 id）"), nil
	}
	r, err := t.authedGet(ctx, box, "/messages/"+id)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if r.Status != http.StatusOK {
		return actool.Errorf(tempMailStatusError("读信", r)), nil
	}
	var msg struct {
		Subject string   `json:"subject"`
		Text    string   `json:"text"`
		HTML    []string `json:"html"`
		Created string   `json:"createdAt"`
		From    struct {
			Address string `json:"address"`
		} `json:"from"`
	}
	if err := json.Unmarshal(r.Body, &msg); err != nil {
		return actool.Errorf("解析邮件失败：" + truncateRunes(string(r.Body), 200)), nil
	}
	body := strings.TrimSpace(msg.Text)
	if body == "" && len(msg.HTML) > 0 {
		body = strings.Join(strings.Fields(htmlTagRe.ReplaceAllString(msg.HTML[0], " ")), " ")
	}
	if body == "" {
		return jsonResult(map[string]any{
			"id": id, "subject": msg.Subject, "created": msg.Created, "from": msg.From.Address,
			"body": "", "note": "这封邮件没有解析出正文（可能是纯 HTML/附件）。",
		})
	}
	raw := []rune(body)
	out := map[string]any{
		"id": id, "subject": msg.Subject, "created": msg.Created, "from": msg.From.Address,
	}
	if len(raw) > tempMailBodyRunes {
		out["body"] = string(raw[:tempMailBodyRunes])
		out["truncated"] = true
		out["note"] = "正文已截断到 " + strconv.Itoa(tempMailBodyRunes) + " 字符（原文 " + strconv.Itoa(len(raw)) + " 字符）"
		return jsonResult(out)
	}
	out["body"] = body
	return jsonResult(out)
}

func (t *ToolSet) tempMailDeleteResult(ctx context.Context, box *tempMailbox) (actool.Result, error) {
	r, err := t.tempMailCall(ctx, http.MethodDelete, "/me", box.Token, nil)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if r.Status == http.StatusUnauthorized {
		if err := t.tempMailReauth(ctx, box); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if r, err = t.tempMailCall(ctx, http.MethodDelete, "/me", box.Token, nil); err != nil {
			return actool.Errorf(err.Error()), nil
		}
	}
	if r.Status != http.StatusNoContent && r.Status != http.StatusOK {
		return actool.Errorf(tempMailStatusError("销号", r)), nil
	}
	forgetBox(box)
	return jsonResult(map[string]any{"deleted": true, "address": box.Address, "mailbox_id": box.ID})
}

// sortedBoxes 返回当前登记的信箱（按地址序，供测试核对）。
func sortedBoxes() []*tempMailbox {
	tempMailMu.Lock()
	defer tempMailMu.Unlock()
	keys := append([]string(nil), tempMailRecent...)
	sort.Strings(keys)
	out := make([]*tempMailbox, 0, len(keys))
	for _, k := range keys {
		if b, ok := tempMailBoxes[k]; ok {
			out = append(out, b)
		}
	}
	return out
}
