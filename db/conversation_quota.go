package db

import "log"

// ---------- 硬限的报文层 ----------
//
// 本对话体积的大头往往不是活动,而是 llm_records 里属于它的报文
// (session_id="conv-<id>",见 ConvSessionKey)。活动删光、报文一字不动,硬限就在报文
// 体量上完全失灵——只会亮 trim_overflow。所以裁剪必须分级下钻到报文,级序按「信息量
// 损失由小到大」:
//
//	一级 清 raw_request/raw_response——未加工的原始 HTTP 帧,与归一化报文内容重复
//	二级 清 request_body/response_body——归一化报文没了,但 token/耗时/状态/模型名仍在行里
//	三级 整行删最旧的报文记录
//	四级 删最旧的活动行(原有行为,现在排最后)
//
// 每级都用同一收敛判据:最旧优先、回落即停。每级带轮次上限(convTrimMaxPasses)与
// 批次上限(convTrimRowBatch);最新一条报文永不整行删,清字段则不受此限(它无损)。
// 只剩最新一条且它自己就超限时打 overflow 并停手,不再空转。
//
// 性能约定:一轮只取一次候选(顺带带回各候选的可裁字节),判据吃这份结果,不逐条 SUM;
// 只有真正写完后再整体重算一次体积。

// convLLMRawBytes / convLLMBodyBytes 是一条报文各组的可裁字节(候选查询的投影列)。
const (
	convLLMRawBytes  = `octet_length(COALESCE(raw_request,'')) + octet_length(COALESCE(raw_response,''))`
	convLLMBodyBytes = `octet_length(COALESCE(request_body,'')) + octet_length(COALESCE(response_body,''))`
)

// convLLMRecordCols 是两级清字段共用的投影:四列各自的可裁字节,供判据按级取用。
const convLLMRecordCols = convLLMRawBytes + `,` + convLLMBodyBytes

// ConvLLMRawCandidatesSQL 一级候选:最旧的、仍带着原始帧的报文行。$1=session_id,$2=批次上限。
const ConvLLMRawCandidatesSQL = `SELECT id, ` + convLLMRecordCols + `
FROM llm_records
WHERE session_id=$1 AND (COALESCE(raw_request,'')<>'' OR COALESCE(raw_response,'')<>'')
ORDER BY id LIMIT $2`

// ConvLLMBodyCandidatesSQL 二级候选:仍带任何报文文本的行——含只剩原始帧的行,因为二级
// 把原始帧一并清掉。$1=session_id,$2=批次上限。
const ConvLLMBodyCandidatesSQL = `SELECT id, ` + convLLMRecordCols + `
FROM llm_records
WHERE session_id=$1
  AND (COALESCE(raw_request,'')<>'' OR COALESCE(raw_response,'')<>''
       OR COALESCE(request_body,'')<>'' OR COALESCE(response_body,'')<>'')
ORDER BY id LIMIT $2`

// ConvLLMDeleteCandidatesSQL 三级候选:最旧的报文行,整行删。keepID(最新的那一条)永不删,
// 它是这一层唯一保底的记录。$1=session_id,$2=keepID,$3=批次上限。
const ConvLLMDeleteCandidatesSQL = `SELECT id, ` + convLLMTextBytes + ` AS b
FROM llm_records WHERE session_id=$1 AND id<>$2 ORDER BY id LIMIT $3`

// ConvLLMClearRawSQL 一级写:只把两列原始帧置空,行与其余列全留。
const ConvLLMClearRawSQL = `UPDATE llm_records SET raw_request=NULL, raw_response=NULL WHERE id=ANY($1::bigint[])`

// ConvLLMClearBodySQL 二级写:报文两列与可能残留的原始帧一起置空,行仍留。
const ConvLLMClearBodySQL = `UPDATE llm_records SET raw_request=NULL, raw_response=NULL, request_body=NULL, response_body=NULL WHERE id=ANY($1::bigint[])`

// ConvLLMDeleteSQL 三级写:整行删。
const ConvLLMDeleteSQL = `DELETE FROM llm_records WHERE id=ANY($1::bigint[])`

// ConvLLMKeepSQL 取本对话最新一条报文 id(0=没有报文)。它是永不整行删的保底行。
const ConvLLMKeepSQL = `SELECT COALESCE(max(id),0) FROM llm_records WHERE session_id=$1`

// ConvLLMRecordSize 是一条报文的可裁字节(按列拆开,便于按级只算该级真正释放的部分)。
// Err 是 error 文本:清字段清不掉它,只有整行删才释放——整行删的候选查询把整行字节扫进
// Err(见 planConvTier),freedBy 因此对每一级都精确。
type ConvLLMRecordSize struct {
	ID       int64
	RawReq   int64
	RawResp  int64
	ReqBody  int64
	RespBody int64
	Err      int64
}

// ConvLLMField 是报文层的一个操作级:清原始帧 / 清原始帧+报文体 / 整行删。
type ConvLLMField int

const (
	ConvLLMFieldRaw ConvLLMField = iota
	ConvLLMFieldBody
	ConvLLMFieldDelete
)

// freedBy 返回按这一级处理该行能释放的字节。二级把原始帧一并清掉;三级整行删,
// 连清不掉的 error 文本一起释放。
func (s ConvLLMRecordSize) freedBy(f ConvLLMField) int64 {
	if f == ConvLLMFieldRaw {
		return s.RawReq + s.RawResp
	}
	if f == ConvLLMFieldBody {
		return s.RawReq + s.RawResp + s.ReqBody + s.RespBody
	}
	return s.RawReq + s.RawResp + s.ReqBody + s.RespBody + s.Err
}

// PlanConvLLMTrim 是报文层的裁剪判据(纯函数,便于无库测试):按给定顺序(最旧优先)
// 一条条处理,体积回落即停;候选耗尽仍超限则置 overflow,调用方据此停手。
func PlanConvLLMTrim(sizes []ConvLLMRecordSize, f ConvLLMField, total, limit int64) (choose []int64, freed int64, overflow bool) {
	if total <= limit {
		return nil, 0, false
	}
	for _, s := range sizes {
		if total-freed <= limit {
			break
		}
		choose = append(choose, s.ID)
		freed += s.freedBy(f)
	}
	overflow = total-freed > limit
	return choose, freed, overflow
}

// convLLMClearedFields 数这一批真正清掉的列数(只数非空列;整行删不计字段)。
func convLLMClearedFields(sizes []ConvLLMRecordSize, chosen []int64, f ConvLLMField) int {
	if f == ConvLLMFieldDelete {
		return 0
	}
	byID := make(map[int64]ConvLLMRecordSize, len(sizes))
	for _, s := range sizes {
		byID[s.ID] = s
	}
	n := 0
	for _, id := range chosen {
		s := byID[id]
		if s.RawReq > 0 {
			n++
		}
		if s.RawResp > 0 {
			n++
		}
		if f == ConvLLMFieldRaw {
			continue
		}
		if s.ReqBody > 0 {
			n++
		}
		if s.RespBody > 0 {
			n++
		}
	}
	return n
}

// convLLMHopeless 判断报文层是否已删无可删:只剩最新一条报文,且它自己就超限。
// 此时删活动再干净也回不到限内,调用方停手并让 overflow 保留。
func (d *DB) convLLMHopeless(keepID int64) (bool, error) {
	if keepID == 0 {
		return false, nil
	}
	var b int64
	err := d.QueryRow(`SELECT `+convLLMTextBytes+` FROM llm_records WHERE id=$1`, keepID).Scan(&b)
	return b > ConvDataLimit, err
}

// logConvTrim 把报文层的裁剪计数落日志:活动计数由 server 侧打印,这里补齐报文部分,
// 否则「报文被清空了」在日志里看不出来。
func logConvTrim(convID int64, res ConvTrimResult) {
	if res.TrimmedRecords == 0 && res.ClearedFields == 0 {
		return
	}
	log.Printf("[conv %d] data limit %d bytes reached: trimmed %d llm records, cleared %d payload fields (%d bytes), now %d bytes, overflow=%v",
		convID, ConvDataLimit, res.TrimmedRecords, res.ClearedFields, res.RecordBytes, res.Bytes, res.Overflow)
}
