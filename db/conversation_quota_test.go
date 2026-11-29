package db

// conversation_quota_test.go：硬限报文层的无库回归——级序(报文先于活动、字段先于整行)、
// 收敛判据(回落即停)、单条超大不死循环、批次/轮次上限、session_id 关联面。

import (
	"strings"
	"testing"
)

// TestConvTrimTierOrder 级序必须是:报文重字段 → 报文体 → 整行删报文 → 活动。
// 报文先于活动是本改动的全部理由:先删活动往往删光也不够。
func TestConvTrimTierOrder(t *testing.T) {
	want := []convTrimTier{convTrimRecordRaw, convTrimRecordBody, convTrimRecordDelete, convTrimActivity}
	if len(convTrimTiers) != len(want) {
		t.Fatalf("级数 = %d, want %d", len(convTrimTiers), len(want))
	}
	for i := range want {
		if convTrimTiers[i] != want[i] {
			t.Fatalf("级序[%d] = %v, want %v（%v）", i, convTrimTiers[i], want[i], convTrimTiers)
		}
	}
	// 活动必须是最后一级:任何报文级都排在它前面。
	for i, tier := range convTrimTiers {
		if tier == convTrimActivity && i != len(convTrimTiers)-1 {
			t.Fatalf("活动出现在第 %d 级,报文还没裁完", i)
		}
	}
}

// TestConvTrimBoundsAreBounded 批次与轮次都必须有上限,总轮次因此有硬上界。
func TestConvTrimBoundsAreBounded(t *testing.T) {
	if convTrimRowBatch <= 0 || convTrimRowBatch > 5000 {
		t.Fatalf("convTrimRowBatch = %d, want 1..5000", convTrimRowBatch)
	}
	if convTrimMaxPasses <= 0 || convTrimMaxPasses > 8 {
		t.Fatalf("convTrimMaxPasses = %d, want 1..8", convTrimMaxPasses)
	}
	if got, cap := len(convTrimTiers)*convTrimMaxPasses, 24; got > cap {
		t.Fatalf("总轮次上界 %d, want <= %d", got, cap)
	}
}

// TestConvLLMCandidateSQL 候选 SQL:只按 session_id(本对话)、最旧优先、有上限;
// 清字段与整行删必须是不同的语句,且清字段不删行。
func TestConvLLMCandidateSQL(t *testing.T) {
	for name, sqlText := range map[string]string{
		"raw":    ConvLLMRawCandidatesSQL,
		"body":   ConvLLMBodyCandidatesSQL,
		"delete": ConvLLMDeleteCandidatesSQL,
	} {
		if !strings.Contains(sqlText, "session_id=$1") {
			t.Errorf("%s 候选未按 session_id 限定: %s", name, sqlText)
		}
		if strings.Contains(sqlText, "conversation_id") {
			t.Errorf("%s 候选误用 conversation_id: %s", name, sqlText)
		}
		if !strings.Contains(sqlText, "ORDER BY id") {
			t.Errorf("%s 候选非最旧优先: %s", name, sqlText)
		}
	}
	if !strings.Contains(ConvLLMRawCandidatesSQL, "raw_request") || !strings.Contains(ConvLLMRawCandidatesSQL, "raw_response") {
		t.Error("一级候选必须挑还有原始帧的行")
	}
	if !strings.Contains(ConvLLMBodyCandidatesSQL, "request_body") || !strings.Contains(ConvLLMBodyCandidatesSQL, "response_body") {
		t.Error("二级候选必须挑还有报文体的行")
	}
	if !strings.Contains(ConvLLMDeleteCandidatesSQL, "id<>$2") {
		t.Errorf("整行删未排除最新的保底行: %s", ConvLLMDeleteCandidatesSQL)
	}
	if !strings.Contains(ConvLLMKeepSQL, "session_id=$1") {
		t.Errorf("保底行取值未按 session_id 限定: %s", ConvLLMKeepSQL)
	}
	if strings.Contains(ConvLLMClearRawSQL, "DELETE") || strings.Contains(ConvLLMClearBodySQL, "DELETE") {
		t.Error("清字段级不该删行")
	}
	for _, col := range []string{"raw_request=NULL", "raw_response=NULL"} {
		if !strings.Contains(ConvLLMClearRawSQL, col) {
			t.Errorf("一级清字段缺 %q: %s", col, ConvLLMClearRawSQL)
		}
	}
	for _, col := range []string{"raw_request=NULL", "raw_response=NULL", "request_body=NULL", "response_body=NULL"} {
		if !strings.Contains(ConvLLMClearBodySQL, col) {
			t.Errorf("二级清字段缺 %q: %s", col, ConvLLMClearBodySQL)
		}
	}
}

// TestPlanConvLLMTrimOldestFirst 超限时从最旧一条开始清,回落即停。
func TestPlanConvLLMTrimOldestFirst(t *testing.T) {
	sizes := []ConvLLMRecordSize{{ID: 1, RawReq: 30}, {ID: 2, RawReq: 30}, {ID: 3, RawReq: 30}}
	choose, freed, overflow := PlanConvLLMTrim(sizes, ConvLLMFieldRaw, 100, 50)
	if len(choose) != 2 || choose[0] != 1 || choose[1] != 2 {
		t.Fatalf("choose = %v, want [1 2]（最旧先清、够用即停）", choose)
	}
	if freed != 60 {
		t.Errorf("freed = %d, want 60", freed)
	}
	if overflow {
		t.Error("overflow = true, 清两条后 40 <= 50 不该置位")
	}
}

// TestPlanConvLLMTrimStopsExactlyAtLimit 恰好回落即停,不多清一条。
func TestPlanConvLLMTrimStopsExactlyAtLimit(t *testing.T) {
	sizes := []ConvLLMRecordSize{{ID: 1, RawReq: 30, RawResp: 20}, {ID: 2, RawReq: 50}}
	choose, _, overflow := PlanConvLLMTrim(sizes, ConvLLMFieldRaw, 100, 50)
	if len(choose) != 1 || choose[0] != 1 || overflow {
		t.Fatalf("choose = %v overflow = %v, want [1] 且无 overflow", choose, overflow)
	}
}

// TestPlanConvLLMTrimUnderLimitNoop 未超限不动任何行。
func TestPlanConvLLMTrimUnderLimitNoop(t *testing.T) {
	choose, freed, overflow := PlanConvLLMTrim([]ConvLLMRecordSize{{ID: 1, ReqBody: 10}}, ConvLLMFieldBody, 10, 50)
	if len(choose) != 0 || freed != 0 || overflow {
		t.Fatalf("choose = %v freed = %d overflow = %v, want 全空", choose, freed, overflow)
	}
}

// TestPlanConvLLMTrimBodyTierAlsoFreesRaw 二级清原始帧+报文体,预算要按四列算。
func TestPlanConvLLMTrimBodyTierAlsoFreesRaw(t *testing.T) {
	sizes := []ConvLLMRecordSize{{ID: 1, RawReq: 10, ReqBody: 40}}
	choose, freed, overflow := PlanConvLLMTrim(sizes, ConvLLMFieldBody, 100, 50)
	if len(choose) != 1 || freed != 50 || overflow {
		t.Fatalf("choose = %v freed = %d overflow = %v, want [1]/50/false", choose, freed, overflow)
	}
}

// TestPlanConvLLMTrimNothingClearableOverflows 候选清不出字节(只剩 error 文本)时置
// overflow;下一轮候选为空即停手,不会再来一遍——这就是单条超大的收敛点。
func TestPlanConvLLMTrimNothingClearableOverflows(t *testing.T) {
	sizes := []ConvLLMRecordSize{{ID: 1}, {ID: 2}}
	choose, freed, overflow := PlanConvLLMTrim(sizes, ConvLLMFieldBody, 1000, 50)
	if !overflow {
		t.Fatal("overflow = false, 清不出字节仍超限应为 true")
	}
	if freed != 0 || len(choose) != len(sizes) {
		t.Fatalf("choose = %v freed = %d, want 全部候选且 0 字节", choose, freed)
	}
	// 第二轮的候选集(字段已清空,查询按空过滤后不再返回)。
	choose2, _, overflow2 := PlanConvLLMTrim(nil, ConvLLMFieldBody, 1000, 50)
	if len(choose2) != 0 || !overflow2 {
		t.Fatalf("第二轮 choose = %v overflow = %v, want 空且仍 overflow（调用方据此 break）", choose2, overflow2)
	}
}

// TestPlanConvLLMTrimDeleteFreesResidualErrorText 整行删连清不掉的 error 文本一起释放,
// 这是删行为什么仍需要存在。
func TestPlanConvLLMTrimDeleteFreesResidualErrorText(t *testing.T) {
	sizes := []ConvLLMRecordSize{{ID: 1, Err: 60}, {ID: 2, Err: 60}}
	choose, freed, overflow := PlanConvLLMTrim(sizes, ConvLLMFieldDelete, 100, 50)
	if len(choose) != 1 || freed != 60 || overflow {
		t.Fatalf("choose = %v freed = %d overflow = %v, want [1]/60/false", choose, freed, overflow)
	}
}

// TestConvLLMClearedFields 只数真正非空、真正被清掉的列。
func TestConvLLMClearedFields(t *testing.T) {
	sizes := []ConvLLMRecordSize{{ID: 1, RawReq: 5, RawResp: 0, ReqBody: 7}, {ID: 2, RawReq: 5, RawResp: 5}}
	if got := convLLMClearedFields(sizes, []int64{1}, ConvLLMFieldRaw); got != 1 {
		t.Errorf("一级字段数 = %d, want 1（空列不计）", got)
	}
	if got := convLLMClearedFields(sizes, []int64{1}, ConvLLMFieldBody); got != 2 {
		t.Errorf("二级字段数 = %d, want 2（raw+body 各自的非空列）", got)
	}
	if got := convLLMClearedFields(sizes, []int64{1, 2}, ConvLLMFieldDelete); got != 0 {
		t.Errorf("整行删字段数 = %d, want 0", got)
	}
}

// convTrimModel 是 trimConversation 的无库模型:同一级序、同一判据、同一轮次上限。
// 用来证明「单条超大」不会死循环,并给出实际轮次。
type convTrimModel struct {
	limit    int64
	total    int64
	newest   int64 // 最新一条报文清不掉的残余字节
	older    []ConvLLMRecordSize
	acts     []ConvActivitySize
	rounds   int
	overflow bool
	tierDone []convTrimTier
}

func (m *convTrimModel) run() {
	for _, tier := range convTrimTiers {
		if m.total <= m.limit {
			return
		}
		if tier == convTrimActivity {
			if len(m.acts) == 0 {
				continue
			}
			if m.newest > m.limit {
				m.overflow = true // 只剩最新一条且单条已超限:停手
				return
			}
		}
		for pass := 0; pass < convTrimMaxPasses && m.total > m.limit; pass++ {
			m.rounds++
			switch tier {
			case convTrimRecordRaw, convTrimRecordBody:
				field := ConvLLMFieldRaw
				if tier == convTrimRecordBody {
					field = ConvLLMFieldBody
				}
				choose, freed, _ := PlanConvLLMTrim(modelWithField(m.older, field), field, m.total, m.limit)
				if len(choose) == 0 {
					continue
				}
				m.total -= freed
				modelClearFields(m.older, choose, field)
			case convTrimRecordDelete:
				choose, freed, _ := PlanConvLLMTrim(m.older, ConvLLMFieldDelete, m.total, m.limit)
				if len(choose) == 0 {
					continue
				}
				m.total -= freed
				m.older = modelDropRecords(m.older, choose)
			case convTrimActivity:
				choose, freed, _ := PlanConvTrim(m.acts, m.total, m.limit)
				if len(choose) == 0 {
					continue
				}
				m.total -= freed
				m.acts = nil
			}
		}
		m.tierDone = append(m.tierDone, tier)
	}
	m.overflow = m.total > m.limit // 与 trimConversation 一致:overflow 是收尾结论
}

// modelDropRecords 移除被整行删掉的行(只删选中的,其余保留)。
func modelDropRecords(sizes []ConvLLMRecordSize, chosen []int64) []ConvLLMRecordSize {
	done := make(map[int64]struct{}, len(chosen))
	for _, id := range chosen {
		done[id] = struct{}{}
	}
	out := make([]ConvLLMRecordSize, 0, len(sizes))
	for _, s := range sizes {
		if _, hit := done[s.ID]; !hit {
			out = append(out, s)
		}
	}
	return out
}

// modelWithField 模拟该级候选查询:只返回这一级还清得出字节的行(行本身仍在库里)。
func modelWithField(sizes []ConvLLMRecordSize, field ConvLLMField) []ConvLLMRecordSize {
	out := make([]ConvLLMRecordSize, 0, len(sizes))
	for _, s := range sizes {
		if s.freedBy(field) > 0 {
			out = append(out, s)
		}
	}
	return out
}

// modelClearFields 就地清掉这些行的字段(行保留,整行删是下一级的事)。
func modelClearFields(sizes []ConvLLMRecordSize, chosen []int64, field ConvLLMField) {
	done := make(map[int64]struct{}, len(chosen))
	for _, id := range chosen {
		done[id] = struct{}{}
	}
	for i := range sizes {
		if _, hit := done[sizes[i].ID]; !hit {
			continue
		}
		if field == ConvLLMFieldRaw {
			sizes[i].RawReq, sizes[i].RawResp = 0, 0
			continue
		}
		sizes[i].RawReq, sizes[i].RawResp, sizes[i].ReqBody, sizes[i].RespBody = 0, 0, 0, 0
	}
}

// TestConvTrimModelStopsOnOversizedNewestRecord 最新一条报文自己就超限:清字段/删行都
// 回不到限内,必须打 overflow 停在活动层之前,且轮次不超过上界。
func TestConvTrimModelStopsOnOversizedNewestRecord(t *testing.T) {
	m := &convTrimModel{
		limit:  100,
		total:  250,
		newest: 150, // 清不掉的残余 > limit
		older:  []ConvLLMRecordSize{{ID: 1, RawReq: 50, ReqBody: 50}},
		acts:   []ConvActivitySize{{ID: 10, Bytes: 50}},
	}
	m.run()
	if !m.overflow {
		t.Fatal("overflow = false, 单条超限应为 true")
	}
	if m.rounds > len(convTrimTiers)*convTrimMaxPasses {
		t.Fatalf("轮次 = %d, 超过上界 %d", m.rounds, len(convTrimTiers)*convTrimMaxPasses)
	}
	if len(m.acts) != 1 {
		t.Fatalf("活动被裁到 %d 条, 单条超限应停手", len(m.acts))
	}
}

// TestConvTrimModelRecordsGoBeforeActivities 体积能回到限内时,报文被清光而活动留着。
func TestConvTrimModelRecordsGoBeforeActivities(t *testing.T) {
	m := &convTrimModel{
		limit: 100,
		total: 260,
		older: []ConvLLMRecordSize{{ID: 1, RawReq: 80, ReqBody: 80}},
		acts:  []ConvActivitySize{{ID: 10, Bytes: 100}},
	}
	m.run()
	if m.total > m.limit {
		t.Fatalf("total = %d, want <= %d", m.total, m.limit)
	}
	if len(m.acts) != 1 {
		t.Fatalf("活动被裁了,报文够用就不该动活动: acts=%v", m.acts)
	}
	if m.overflow {
		t.Error("overflow = true, 已回到限内")
	}
}

// TestConvTrimModelDeletesRecordsBeforeActivities 报文只清字段不够时整行删报文,仍不动活动。
func TestConvTrimModelDeletesRecordsBeforeActivities(t *testing.T) {
	// 清字段清不掉的 error 文本只有整行删才释放,所以这一层是真的在干活。
	m := &convTrimModel{
		limit: 50,
		total: 300,
		older: []ConvLLMRecordSize{{ID: 1, RawReq: 100, Err: 100}, {ID: 2, RawReq: 50, Err: 10}},
		acts:  []ConvActivitySize{{ID: 10, Bytes: 100}},
	}
	m.run()
	if len(m.acts) != 1 {
		t.Fatalf("活动被裁了,报文删完才轮得到它: acts=%v", m.acts)
	}
	if len(m.older) != 1 || m.older[0].ID != 2 {
		t.Fatalf("报文未按最旧优先删: %v", m.older)
	}
	if m.total > m.limit || m.overflow {
		t.Fatalf("total = %d overflow = %v, want <= 50 且无 overflow", m.total, m.overflow)
	}
}
