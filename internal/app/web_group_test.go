package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// snapshotGroupState 深拷贝规则与分组状态，测试结束还原，避免相互污染。
func snapshotGroupState(t *testing.T) {
	t.Helper()
	mu.Lock()
	oldRules := append([]LogicalRule(nil), rules...)
	oldGroups := append([]string(nil), ruleGroups...)
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		rules = oldRules
		ruleGroups = oldGroups
		mu.Unlock()
	})
}

func postForm(t *testing.T, h http.HandlerFunc, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func decodeJSONMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应不是合法 JSON: %v, body=%s", err, rec.Body.String())
	}
	return out
}

func TestNormalizeGroupName(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"普通名称", "香港节点", "香港节点", false},
		{"裁剪首尾空白", "  香港节点  ", "香港节点", false},
		{"空串表示默认分组", "   ", "", false},
		{"刚好32字符", strings.Repeat("组", 32), strings.Repeat("组", 32), false},
		{"超过32字符", strings.Repeat("组", 33), "", true},
		{"包含换行", "香港\n节点", "", true},
		{"包含制表符", "香港\t节点", "", true},
		{"保留名默认分组", "默认分组", "", true},
		{"保留名全部分组", "全部分组", "", true},
		{"保留名哨兵", "__NEW__", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := normalizeGroupName(c.in)
			if c.wantErr {
				if err == nil {
					t.Fatalf("期望报错，实际通过并返回 %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("期望通过，实际报错: %v", err)
			}
			if got != c.want {
				t.Fatalf("规范化结果 = %q, 期望 %q", got, c.want)
			}
		})
	}
}

func TestGroupHandlersLifecycle(t *testing.T) {
	newTestDB(t)
	snapshotGroupState(t)

	mu.Lock()
	rules = []LogicalRule{sampleRule("r1"), sampleRule("r2")}
	rules[0].Group = "香港"
	rules[1].Group = ""
	for _, r := range rules {
		upsertRuleNoLock(r)
	}
	ruleGroups = nil
	mu.Unlock()

	// 新建分组：首尾空白被裁剪
	rec := postForm(t, handleAddGroup, url.Values{"name": {"  香港 "}})
	if rec.Code != http.StatusOK {
		t.Fatalf("新建分组状态码 = %d, body=%s", rec.Code, rec.Body.String())
	}
	if resp := decodeJSONMap(t, rec); resp["success"] != true || resp["group"] != "香港" {
		t.Fatalf("新建分组响应异常: %v", resp)
	}

	// 重复分组（忽略大小写）应被拒绝
	mu.Lock()
	registerGroupNoLock("HK")
	mu.Unlock()
	rec = postForm(t, handleAddGroup, url.Values{"name": {"hk"}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("重复分组应返回 409，实际 %d", rec.Code)
	}

	// 保留名称应被拒绝
	rec = postForm(t, handleAddGroup, url.Values{"name": {"默认分组"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("保留名称应返回 400，实际 %d", rec.Code)
	}

	// 重命名：组内规则一并迁移
	rec = postForm(t, handleRenameGroup, url.Values{"old": {"香港"}, "new": {"香港B"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("重命名状态码 = %d, body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if rules[0].Group != "香港B" {
		t.Fatalf("重命名后规则分组 = %q, 期望 香港B", rules[0].Group)
	}
	if findGroupIndexNoLock("香港B") < 0 || findGroupIndexNoLock("香港") >= 0 {
		t.Fatalf("分组列表未同步: %v", ruleGroups)
	}
	mu.Unlock()

	// 从数据库重新加载后仍应保留分组
	mu.Lock()
	rules = nil
	ruleGroups = nil
	mu.Unlock()
	loadConfig()
	mu.Lock()
	if len(rules) != 2 {
		t.Fatalf("重载后规则数量 = %d, 期望 2", len(rules))
	}
	groupOfR1 := ""
	foundR1 := false
	for _, r := range rules {
		if r.ID == "r1" {
			foundR1 = true
			groupOfR1 = r.Group
		}
	}
	if !foundR1 || groupOfR1 != "香港B" {
		t.Fatalf("重载后规则分组丢失: found=%v group=%q", foundR1, groupOfR1)
	}
	if findGroupIndexNoLock("香港B") < 0 || findGroupIndexNoLock("HK") < 0 {
		t.Fatalf("重载后分组丢失: %v", ruleGroups)
	}
	mu.Unlock()

	// 删除分组：组内规则回落默认分组，规则本身保留
	rec = postForm(t, handleDeleteGroup, url.Values{"name": {"香港B"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("删除分组状态码 = %d, body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	groupOfR1 = ""
	for _, r := range rules {
		if r.ID == "r1" {
			groupOfR1 = r.Group
		}
	}
	if groupOfR1 != "" {
		t.Fatalf("删除分组后规则应移入默认分组，实际 %q", groupOfR1)
	}
	if findGroupIndexNoLock("香港B") >= 0 {
		t.Fatalf("分组未被移除: %v", ruleGroups)
	}
	mu.Unlock()

	// 删除不存在的分组返回 404
	rec = postForm(t, handleDeleteGroup, url.Values{"name": {"不存在"}})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("删除不存在分组应返回 404，实际 %d", rec.Code)
	}
}

func TestGroupHandlersRejectGet(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"add":    handleAddGroup,
		"rename": handleRenameGroup,
		"delete": handleDeleteGroup,
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s 接口应拒绝 GET，实际 %d", name, rec.Code)
		}
	}
}

func TestListGroupsUnionAndSort(t *testing.T) {
	snapshotGroupState(t)
	mu.Lock()
	ruleGroups = []string{"b组"}
	rules = []LogicalRule{{ID: "r1", Group: "a组"}, {ID: "r2", Group: ""}}
	got := listGroupsNoLock()
	mu.Unlock()

	want := []string{"a组", "b组"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("分组并集/排序异常: %v, 期望 %v", got, want)
	}
}

// 校验仪表盘模板能正常解析渲染，且空分组也会出现在筛选/表单下拉框中。
func TestDashboardRendersGroupControls(t *testing.T) {
	snapshotGroupState(t)
	mu.Lock()
	rules = []LogicalRule{sampleRule("r1")}
	rules[0].Group = "香港节点"
	ruleGroups = []string{"香港节点", "空分组"}
	oldAgents := agents
	agents = map[string]*AgentInfo{}
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		agents = oldAgents
		mu.Unlock()
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handleDashboard(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("仪表盘状态码 = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`<option value="空分组">空分组</option>`,
		`data-group="香港节点"`,
		`id="groupManageModal"`,
		`openGroupManage()`,
		`gmRenameGroup(this)`,
		`gmDeleteGroup(this)`,
		`1 条`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("仪表盘缺少预期内容: %s", want)
		}
	}
	// 分组的新建/删除入口已统一收进「分组管理」弹窗，不再散落在各下拉框与分组标题里
	for _, gone := range []string{
		`handleRuleGroupSelect(this)`,
		`+ 新建分组`,
		`event.stopPropagation();renameGroup(this)`,
		`event.stopPropagation();deleteGroup(this)`,
	} {
		if strings.Contains(body, gone) {
			t.Errorf("仪表盘不应再包含旧入口: %s", gone)
		}
	}
}
