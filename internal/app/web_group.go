// web_group.go — 转发规则分组的持久化与增删改接口
//
// 分组此前只存在于前端下拉框里（刷新即丢失），添加/编辑规则时也无法创建。
// 现在分组作为独立实体持久化在 rule_groups 表，规则仍通过 rules.group_name 关联；
// 删除分组时组内规则回落到默认分组（空字符串），不会误删规则。

package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"
)

// maxGroupNameRunes 分组名称长度上限（按字符数计，中文按 1 个字符算）。
const maxGroupNameRunes = 32

// reservedGroupNames 是界面占位选项与默认分组的展示名，不能作为真实分组名，
// 否则下拉框会出现两个同名选项，或 "__NEW__" 被当作分组名写进规则。
var reservedGroupNames = map[string]bool{
	"默认分组":    true,
	"全部分组":    true,
	"__NEW__": true,
}

func isReservedGroupName(name string) bool {
	return reservedGroupNames[name]
}

// normalizeGroupName 统一分组名的存储形态：裁剪首尾空白，空串表示"默认分组"。
// 超过长度上限、包含控制字符或占用系统保留名称时返回错误。
func normalizeGroupName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", nil
	}
	if utf8.RuneCountInString(name) > maxGroupNameRunes {
		return "", fmt.Errorf("分组名称过长（最多 %d 个字符）", maxGroupNameRunes)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("分组名称不能包含控制字符")
		}
	}
	if isReservedGroupName(name) {
		return "", fmt.Errorf("%q 是系统保留名称，请换一个分组名", name)
	}
	return name, nil
}

// groupExistsNoLock 判断分组是否已存在（忽略大小写，避免 HK 与 hk 并存）。
// 调用方必须持有 mu。
func groupExistsNoLock(name string) bool {
	if name == "" {
		return false
	}
	for _, g := range ruleGroups {
		if strings.EqualFold(g, name) {
			return true
		}
	}
	return false
}

// findGroupIndexNoLock 返回分组在 ruleGroups 中的下标，找不到返回 -1。
// 调用方必须持有 mu。
func findGroupIndexNoLock(name string) int {
	for i, g := range ruleGroups {
		if strings.EqualFold(g, name) {
			return i
		}
	}
	return -1
}

// registerGroupNoLock 确保分组存在并落库；新建返回 true，已存在返回 false。
// 调用方必须持有 mu。
func registerGroupNoLock(name string) bool {
	if name == "" || groupExistsNoLock(name) {
		return false
	}
	ruleGroups = append(ruleGroups, name)
	if db != nil {
		_, _ = db.Exec("INSERT OR IGNORE INTO rule_groups (name, created_at) VALUES (?, strftime('%s','now'))", name)
	}
	return true
}

// listGroupsNoLock 返回排序后的完整分组列表：持久化分组 + 现有规则引用到的分组。
// 以并集为准，避免历史数据或导入规则产生的分组从下拉框里消失。
// 调用方必须持有 mu。
func listGroupsNoLock() []string {
	seen := make(map[string]string)
	for _, g := range ruleGroups {
		if g != "" {
			seen[strings.ToLower(g)] = g
		}
	}
	for _, r := range rules {
		if r.Group != "" && !isReservedGroupName(r.Group) {
			key := strings.ToLower(r.Group)
			if _, ok := seen[key]; !ok {
				seen[key] = r.Group
			}
		}
	}
	out := make([]string, 0, len(seen))
	for _, g := range seen {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": msg})
}

// handleAddGroup 新建分组。请求：POST name=分组名；返回 JSON。
func handleAddGroup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}
	name, err := normalizeGroupName(r.FormValue("name"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "分组名称不能为空")
		return
	}

	mu.Lock()
	if groupExistsNoLock(name) {
		mu.Unlock()
		writeJSONError(w, http.StatusConflict, "分组已存在")
		return
	}
	registerGroupNoLock(name)
	mu.Unlock()

	addLog(r, "新建分组", fmt.Sprintf("分组: %s", name))
	writeJSON(w, map[string]interface{}{"success": true, "group": name})
}

// handleRenameGroup 重命名分组，并把组内规则一并迁移到新名称。
// 请求：POST old=原名称&new=新名称；返回 JSON。
func handleRenameGroup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}
	oldName := strings.TrimSpace(r.FormValue("old"))
	newName, err := normalizeGroupName(r.FormValue("new"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if oldName == "" {
		writeJSONError(w, http.StatusBadRequest, "缺少原分组名称")
		return
	}
	if newName == "" {
		writeJSONError(w, http.StatusBadRequest, "新分组名称不能为空")
		return
	}

	mu.Lock()
	idx := findGroupIndexNoLock(oldName)
	if idx < 0 {
		mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "分组不存在")
		return
	}
	oldName = ruleGroups[idx]
	// 仅大小写变化时允许（视作同一分组改名），其余情况必须查重
	if !strings.EqualFold(oldName, newName) && groupExistsNoLock(newName) {
		mu.Unlock()
		writeJSONError(w, http.StatusConflict, "分组已存在")
		return
	}
	if oldName == newName {
		mu.Unlock()
		writeJSON(w, map[string]interface{}{"success": true, "group": newName, "moved": 0})
		return
	}

	ruleGroups[idx] = newName
	moved := 0
	if db != nil {
		_, _ = db.Exec("UPDATE rule_groups SET name = ? WHERE name = ?", newName, oldName)
		_, _ = db.Exec("INSERT OR IGNORE INTO rule_groups (name, created_at) VALUES (?, strftime('%s','now'))", newName)
	}
	for i := range rules {
		if strings.EqualFold(rules[i].Group, oldName) {
			rules[i].Group = newName
			upsertRuleNoLock(rules[i])
			moved++
		}
	}
	mu.Unlock()

	addLog(r, "重命名分组", fmt.Sprintf("%s → %s（涉及 %d 条规则）", oldName, newName, moved))
	writeJSON(w, map[string]interface{}{"success": true, "group": newName, "moved": moved})
}

// handleDeleteGroup 删除分组，组内规则移入默认分组（Group 置空）。
// 请求：POST name=分组名；返回 JSON。
func handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "缺少分组名称")
		return
	}

	mu.Lock()
	idx := findGroupIndexNoLock(name)
	if idx < 0 {
		mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "分组不存在")
		return
	}
	actual := ruleGroups[idx]
	ruleGroups = append(ruleGroups[:idx], ruleGroups[idx+1:]...)
	if db != nil {
		_, _ = db.Exec("DELETE FROM rule_groups WHERE name = ?", actual)
	}
	moved := 0
	for i := range rules {
		if strings.EqualFold(rules[i].Group, actual) {
			rules[i].Group = ""
			upsertRuleNoLock(rules[i])
			moved++
		}
	}
	mu.Unlock()

	addLog(r, "删除分组", fmt.Sprintf("分组: %s，%d 条规则移入默认分组", actual, moved))
	writeJSON(w, map[string]interface{}{"success": true, "moved": moved})
}
