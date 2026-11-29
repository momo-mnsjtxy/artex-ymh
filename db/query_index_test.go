package db

// query_index_test.go：不依赖 PG 的查询约束回归——列表 SQL 的过滤是否落在
// WHERE（而不是读回内存筛）、列表是否都带 LIMIT、过滤列是否都有对应索引。

import (
	"os"
	"strings"
	"testing"
)

// TestSessionListQuery 任务/状态过滤必须进 SQL，且末尾固定倒序 + 上限。
func TestSessionListQuery(t *testing.T) {
	cases := []struct {
		name       string
		status     string
		taskID     int64
		limit      int
		wantWhere  string
		wantArgs   []any
		wantNoTask bool
	}{
		{name: "全局无过滤", wantArgs: []any{sessionListMax}, wantNoTask: true},
		{name: "按任务", taskID: 42, wantWhere: "WHERE created_by_task=$1", wantArgs: []any{int64(42), sessionListMax}},
		{name: "按任务+状态", status: SessionAlive, taskID: 42, wantWhere: "WHERE created_by_task=$1 AND status=$2", wantArgs: []any{int64(42), SessionAlive, sessionListMax}},
		{name: "仅状态", status: SessionAlive, wantWhere: "WHERE status=$1", wantArgs: []any{SessionAlive, sessionListMax}},
	}
	for _, c := range cases {
		q, args := sessionListQuery(c.status, c.taskID, c.limit)
		if c.wantWhere != "" && !strings.Contains(q, c.wantWhere) {
			t.Errorf("%s: SQL 缺过滤片段 %q: %s", c.name, c.wantWhere, q)
		}
		if c.wantNoTask && strings.Contains(q, "WHERE") {
			t.Errorf("%s: 不该有 WHERE: %s", c.name, q)
		}
		if !strings.HasSuffix(q, "ORDER BY id DESC LIMIT $"+itoa(int64(len(c.wantArgs)))) {
			t.Errorf("%s: 末尾应为倒序 + 上限: %s", c.name, q)
		}
		if len(args) != len(c.wantArgs) {
			t.Fatalf("%s: args = %v", c.name, args)
		}
		for i := range args {
			if args[i] != c.wantArgs[i] {
				t.Errorf("%s: args[%d] = %v, want %v", c.name, i, args[i], c.wantArgs[i])
			}
		}
	}
}

// TestListQueriesHaveLimit 台账列表都必须带上限，别回退成无界全表读。
func TestListQueriesHaveLimit(t *testing.T) {
	for _, f := range []string{"sessions.go", "tunnels.go", "credentials.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("读 %s: %v", f, err)
		}
		body := string(src)
		if !strings.Contains(body, "ORDER BY id DESC LIMIT $") {
			t.Errorf("%s 的列表查询缺 LIMIT", f)
		}
		if !strings.Contains(body, "ListMax") {
			t.Errorf("%s 的列表上限常量不见了", f)
		}
	}
}

// TestSchemaHasFilterIndexes 过滤/排序列必须有索引（防止新查询配旧索引，或索引被删）。
func TestSchemaHasFilterIndexes(t *testing.T) {
	src, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatalf("读 schema.sql: %v", err)
	}
	schema := string(src)
	for _, idx := range []string{
		"idx_sessions_task",             // sessions WHERE created_by_task=$1
		"idx_tunnels_task",              // tunnels WHERE task_id=$1
		"idx_tunnels_state",             // tunnels WHERE state=...
		"idx_credentials_task",          // credentials WHERE task_id=$1
		"idx_findings_task",             // findings WHERE task_id=$1 ORDER BY created_at DESC
		"idx_findings_task_status_time", // findings WHERE task_id=$1 AND status=$2 ...
		"idx_av2_honeypot_score",        // assets WHERE honeypot_score>0 ORDER BY honeypot_score DESC
	} {
		if !strings.Contains(schema, idx) {
			t.Errorf("schema.sql 缺索引 %s", idx)
		}
	}
	// 同列不得重复建索引：每个过滤列最多一个以它结尾的单列索引。
	dupes := []string{
		"ON sessions(created_by_task);",
		"ON tunnels(task_id);",
		"ON tunnels(state);",
		"ON credentials(task_id);",
	}
	for _, d := range dupes {
		if n := strings.Count(schema, d); n != 1 {
			t.Errorf("%q 出现 %d 次（应为 1）", d, n)
		}
	}
}
