package agent

// toolcatalog_cleanup_test.go：cleanup_agent_data 的目录登记回归——名称/绑定/入参说明
// 与 dry_run 缺省值必须稳定（配置面与模型都依赖它们）。

import "testing"

func TestCleanupAgentDataToolShape(t *testing.T) {
	tool := NewToolSet(nil, "").cleanupAgentDataTool()
	if tool.Name() != "cleanup_agent_data" {
		t.Fatalf("name = %q", tool.Name())
	}
	if tool.Description() == "" {
		t.Fatal("empty description")
	}
	props, _ := tool.InputSchema()["properties"].(map[string]any)
	for _, k := range []string{"task_id", "intent_id", "conversation_id", "dry_run"} {
		if _, ok := props[k]; !ok {
			t.Errorf("schema missing %q", k)
		}
	}
	dr, _ := props["dry_run"].(map[string]any)
	if dr["default"] != false {
		t.Errorf("dry_run default = %v, want false（默认真删）", dr["default"])
	}
}

// 未给任何标识时工具自己报错，不落到需要 DB 的分支上。
func TestCleanupAgentDataToolNeedsScope(t *testing.T) {
	tool := NewToolSet(nil, "").cleanupAgentDataTool()
	// nil store 时 needExploration 先拦下（seed 壳从不被调用，这里只验它的措辞可达）。
	res, err := tool.Call(nil, []byte(`{}`), nil) //nolint:staticcheck
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || len(res.Content) == 0 {
		t.Fatalf("want 不可用错误结果, got %+v", res)
	}
}

// 内置目录里必须存在该工具且绑定 planner（DB 播种据此建行）。
func TestCleanupAgentDataSeededForPlanner(t *testing.T) {
	for _, s := range BuiltinToolSeeds() {
		if s.Key != "cleanup_agent_data" {
			continue
		}
		for _, a := range s.Agents {
			if a == "planner" {
				return
			}
		}
		t.Fatalf("cleanup_agent_data agents = %v, want planner", s.Agents)
	}
	t.Fatal("cleanup_agent_data 未入 seed 目录")
}
