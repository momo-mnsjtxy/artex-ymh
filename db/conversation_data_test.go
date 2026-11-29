package db

// conversation_data_test.go：不依赖 PG 的硬限回归——记账 SQL 的构造、裁剪决策的
// 顺序与收敛（最旧先删、回落即停、单条过大不死循环）。

import (
	"strings"
	"testing"
)

func TestConvDataLimitIs5GiB(t *testing.T) {
	if ConvDataLimit != 5<<30 {
		t.Fatalf("ConvDataLimit = %d, want 5<<30", ConvDataLimit)
	}
}

// TestConvBytesSumSQL 记账必须覆盖活动文本列与该对话的 llm_records 报文，且按对话限定。
func TestConvBytesSumSQL(t *testing.T) {
	for _, frag := range []string{
		"octet_length(COALESCE(detail,''))",
		"octet_length(COALESCE(summary,''))",
		"conversation_activities WHERE conversation_id=$1",
		"conversation_activities WHERE conversation_id=$1",
		"llm_records WHERE session_id=$2",
		"octet_length(COALESCE(request_body,''))",
		"octet_length(COALESCE(raw_response,''))",
	} {
		if !strings.Contains(ConvBytesSumSQL, frag) {
			t.Errorf("ConvBytesSumSQL 缺片段 %q:\n%s", frag, ConvBytesSumSQL)
		}
	}
	if got := ConvSessionKey(42); got != "conv-42" {
		t.Errorf("ConvSessionKey = %q", got)
	}
}

// TestConvTrimCandidatesSQL 候选必须最旧优先、排除保留 id、且有上限。
func TestConvTrimCandidatesSQL(t *testing.T) {
	if !strings.Contains(ConvTrimCandidatesSQL, "id<>$2") {
		t.Errorf("候选未排除保留行: %s", ConvTrimCandidatesSQL)
	}
	if !strings.Contains(ConvTrimCandidatesSQL, "ORDER BY id LIMIT $3") {
		t.Errorf("候选非最旧优先/无上限: %s", ConvTrimCandidatesSQL)
	}
}

// TestPlanConvTrimDeletesOldestFirst 超限时从最旧开始删，回到限内立刻停。
func TestPlanConvTrimDeletesOldestFirst(t *testing.T) {
	sizes := []ConvActivitySize{{ID: 1, Bytes: 40}, {ID: 2, Bytes: 40}, {ID: 3, Bytes: 40}}
	del, freed, overflow := PlanConvTrim(sizes, 100, 50)
	if len(del) != 2 || del[0] != 1 || del[1] != 2 {
		t.Fatalf("del = %v, want [1 2]（最旧先删、够用即停）", del)
	}
	if freed != 80 {
		t.Errorf("freed = %d, want 80", freed)
	}
	if overflow {
		t.Errorf("overflow = true, 删两条后 20 <= 50 不该置位")
	}
}

// TestPlanConvTrimUnderLimitNoop 未超限不删。
func TestPlanConvTrimUnderLimitNoop(t *testing.T) {
	del, freed, overflow := PlanConvTrim([]ConvActivitySize{{ID: 1, Bytes: 10}}, 10, 50)
	if len(del) != 0 || freed != 0 || overflow {
		t.Fatalf("del=%v freed=%d overflow=%v, want 全空", del, freed, overflow)
	}
}

// TestPlanConvTrimSingleRowOverflow 单条过大：删光候选仍超限 → overflow，不再继续删。
func TestPlanConvTrimSingleRowOverflow(t *testing.T) {
	sizes := []ConvActivitySize{{ID: 1, Bytes: 10}, {ID: 2, Bytes: 10}}
	del, _, overflow := PlanConvTrim(sizes, 1000, 50) // 最新一条(id=3,1000B)未在候选里
	if !overflow {
		t.Fatal("overflow = false, 删光候选仍 1000 > 50 应为 true")
	}
	if len(del) != len(sizes) {
		t.Fatalf("del = %v, want 全部候选（最新一条由调用方保留）", del)
	}
}

// TestPlanConvTrimStopsExactlyAtLimit 恰好回落即停，不多删一条。
func TestPlanConvTrimStopsExactlyAtLimit(t *testing.T) {
	sizes := []ConvActivitySize{{ID: 1, Bytes: 50}, {ID: 2, Bytes: 50}}
	del, _, overflow := PlanConvTrim(sizes, 100, 50)
	if len(del) != 1 || del[0] != 1 || overflow {
		t.Fatalf("del=%v overflow=%v, want [1] 且无 overflow", del, overflow)
	}
}
