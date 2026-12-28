// handlers_rule.go — 转发规则的增删改查、启停、流量重置与批量操作
//
// 由原单文件 main.go（AppVersion v3.3.6）按职责拆分而来，
// 代码逻辑、执行顺序与对外行为完全未改动（同一 package main）。

package app

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"html"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

// assignBridgePort 在 20000–49999 中随机挑选一个未被占用的桥端口。
// 随机尝试失败后线性兜底；端口全部占尽时返回空串由调用方报错。
func assignBridgePort(used map[string]bool) string {
	for i := 0; i < 100; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(30000))
		if err != nil {
			break
		}
		p := fmt.Sprintf("%d", 20000+n.Int64())
		if !used[p] {
			return p
		}
	}
	for p := 20000; p < 50000; p++ {
		s := strconv.Itoa(p)
		if !used[s] {
			return s
		}
	}
	return ""
}

// pickBridgePortNoLock 对照全部现有规则的桥端口与入口端口查重，
// 避免随机端口撞上已有转发监听。extra 用于额外保留（例如本次新建规则的入口端口，
// 当入口与出口是同一台节点时，桥端口绝不能与入口端口相同）。
// 调用方必须持有 mu。
func pickBridgePortNoLock(extra ...string) string {
	used := make(map[string]bool, len(rules)*2+len(extra))
	for _, r := range rules {
		used[r.BridgePort] = true
		used[r.EntryPort] = true
	}
	for _, p := range extra {
		if p != "" {
			used[p] = true
		}
	}
	return assignBridgePort(used)
}

// pickBridgePortForAgent 在全局未占用端口里为指定出口节点挑选桥端口，
// 同时避开该节点上已被入口监听占用的端口（桥端口与入口端口在同一台机器上不能重复）。
func pickBridgePortForAgent(exitAgent string, used map[string]bool, endpoints map[string]bool) string {
	blocked := make(map[string]bool, len(used)+len(endpoints))
	for p := range used {
		blocked[p] = true
	}
	prefix := exitAgent + "|"
	for k := range endpoints {
		if strings.HasPrefix(k, prefix) {
			blocked[strings.TrimPrefix(k, prefix)] = true
		}
	}
	return assignBridgePort(blocked)
}

// endpointKey 把"节点 + 端口"组合成唯一键。
// 端口冲突只可能发生在**同一台节点**上：不同机器监听同一个端口互不影响。
func endpointKey(agent, port string) string {
	return agent + "|" + strings.TrimSpace(port)
}

// usedEndpointsNoLock 收集现有规则占用的全部监听端点，skipID 用于编辑时排除自身。
// 调用方必须持有 mu。
func usedEndpointsNoLock(skipID string) map[string]bool {
	used := make(map[string]bool, len(rules)*2)
	for _, r := range rules {
		if r.ID == skipID {
			continue
		}
		used[endpointKey(r.EntryAgent, r.EntryPort)] = true
		used[endpointKey(r.ExitAgent, r.BridgePort)] = true
	}
	return used
}

// validateEntryPort 校验用户填写的入口端口。
//
// 过去这里完全不校验：端口非数字、超出 1-65535、或与同节点其他规则重复都会
// 直接落库，随后 Agent 侧 net.Listen 失败且静默 return——面板显示"运行中"，
// 实际没有任何监听。现在把错误挡在写库之前。
func validateEntryPort(agent, port string, used map[string]bool) (string, error) {
	p := strings.TrimSpace(port)
	if p == "" {
		return "", fmt.Errorf("入口端口不能为空")
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("入口端口 %q 不是合法端口（1-65535）", port)
	}
	if strings.TrimSpace(agent) == "" {
		return "", fmt.Errorf("入口节点不能为空")
	}
	if used[endpointKey(agent, strconv.Itoa(n))] {
		return "", fmt.Errorf("入口端口 %d 已被节点 %s 上的其他规则占用", n, agent)
	}
	return strconv.Itoa(n), nil
}

// writeRuleError 在规则表单校验失败时给出可读的提示页（而不是一个空白的 400）。
func writeRuleError(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<title>规则校验失败</title><style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#0b1220;color:#e5e7eb;
display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.box{max-width:520px;padding:28px 32px;border:1px solid #334155;border-radius:14px;background:#111a2b}
h1{font-size:17px;margin:0 0 12px;color:#f87171}p{margin:0 0 20px;line-height:1.7;color:#cbd5e1}
a{display:inline-block;padding:9px 18px;border-radius:9px;background:#0d9f76;color:#fff;
text-decoration:none;font-size:14px}</style></head><body><div class="box">
<h1>规则校验失败</h1><p>%s</p><a href="/#rules">返回规则列表</a></div></body></html>`, html.EscapeString(msg))
}

// agentExistsNoLock 判断节点是否已登记（在线或离线均可）。调用方必须持有 mu。
func agentExistsNoLock(name string) bool {
	_, ok := agents[name]
	return ok
}

// validLBStrategies 限定规则允许的负载均衡策略，与前端下拉框保持一致。
var validLBStrategies = map[string]bool{"random": true, "rr": true, "least_conn": true, "fastest": true}

func normalizeProtocol(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		p = "tcp"
	}
	if p != "tcp" && p != "udp" && p != "both" {
		return "", fmt.Errorf("不支持的协议 %q（仅支持 tcp / udp / both）", raw)
	}
	return p, nil
}

func normalizeLBStrategy(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if validLBStrategies[s] {
		return s
	}
	return "random"
}

// validateTargets 校验目标地址列表与目标端口，返回裁剪后的规范值。
func validateTargets(targetIP, targetPort string) (string, string, error) {
	raw := strings.TrimSpace(targetIP)
	if raw == "" {
		return "", "", fmt.Errorf("目标地址不能为空")
	}
	cleaned := make([]string, 0, 4)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.ContainsAny(item, " \t\r\n") {
			return "", "", fmt.Errorf("目标地址 %q 含有空白字符", item)
		}
		cleaned = append(cleaned, item)
	}
	if len(cleaned) == 0 {
		return "", "", fmt.Errorf("目标地址不能为空")
	}
	port, err := strconv.Atoi(strings.TrimSpace(targetPort))
	if err != nil || port < 1 || port > 65535 {
		return "", "", fmt.Errorf("目标端口 %q 不合法（1-65535）", targetPort)
	}
	return strings.Join(cleaned, ","), strconv.Itoa(port), nil
}

// parseNonNegativeFloat 解析可选数值字段：空串按 0 处理，负数/NaN/Inf 拒绝。
func parseNonNegativeFloat(raw, label string) (float64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("%s %q 不是合法数字", label, raw)
	}
	if v < 0 {
		return 0, fmt.Errorf("%s不能为负数", label)
	}
	if v > 1e9 {
		return 0, fmt.Errorf("%s数值过大", label)
	}
	return v, nil
}

const maxRuleNoteRunes = 100

// ruleForm 是新增/编辑规则表单解析后的规范值。
type ruleForm struct {
	Note         string
	Group        string
	EntryAgent   string
	EntryPort    string
	ExitAgent    string
	TargetIP     string
	TargetPort   string
	Protocol     string
	LBStrategy   string
	TrafficLimit int64
	SpeedLimit   int64
}

// parseRuleForm 解析并校验规则表单中与运行时状态无关的字段；
// 入口端口与节点存在性依赖内存表，留到持锁后校验。
func parseRuleForm(r *http.Request) (ruleForm, error) {
	var f ruleForm
	group, err := normalizeGroupName(r.FormValue("group"))
	if err != nil {
		return f, err
	}
	f.Group = group
	f.Note = strings.TrimSpace(r.FormValue("note"))
	if utf8.RuneCountInString(f.Note) > maxRuleNoteRunes {
		return f, fmt.Errorf("规则名称过长（最多 %d 个字符）", maxRuleNoteRunes)
	}
	f.EntryAgent = strings.TrimSpace(r.FormValue("entry_agent"))
	f.EntryPort = strings.TrimSpace(r.FormValue("entry_port"))
	f.ExitAgent = strings.TrimSpace(r.FormValue("exit_agent"))
	if f.ExitAgent == "" {
		return f, fmt.Errorf("出口节点不能为空")
	}
	proto, err := normalizeProtocol(r.FormValue("protocol"))
	if err != nil {
		return f, err
	}
	f.Protocol = proto
	ip, port, err := validateTargets(r.FormValue("target_ip"), r.FormValue("target_port"))
	if err != nil {
		return f, err
	}
	f.TargetIP, f.TargetPort = ip, port
	limitGB, err := parseNonNegativeFloat(r.FormValue("traffic_limit"), "流量限制")
	if err != nil {
		return f, err
	}
	speedMB, err := parseNonNegativeFloat(r.FormValue("speed_limit"), "速度限制")
	if err != nil {
		return f, err
	}
	f.TrafficLimit = int64(limitGB * 1024 * 1024 * 1024)
	f.SpeedLimit = int64(speedMB * 1024 * 1024)
	f.LBStrategy = normalizeLBStrategy(r.FormValue("lb_strategy"))
	return f, nil
}

func handleAddRule(w http.ResponseWriter, r *http.Request) {
	f, err := parseRuleForm(r)
	if err != nil {
		writeRuleError(w, err.Error())
		return
	}

	mu.Lock()
	if !agentExistsNoLock(f.EntryAgent) {
		mu.Unlock()
		writeRuleError(w, "入口节点不存在，请先在「节点部署」接入该节点")
		return
	}
	if !agentExistsNoLock(f.ExitAgent) {
		mu.Unlock()
		writeRuleError(w, "出口节点不存在，请先在「节点部署」接入该节点")
		return
	}
	entryPort, err := validateEntryPort(f.EntryAgent, f.EntryPort, usedEndpointsNoLock(""))
	if err != nil {
		mu.Unlock()
		writeRuleError(w, err.Error())
		return
	}
	finalBridgePort := pickBridgePortNoLock(entryPort)
	if finalBridgePort == "" {
		mu.Unlock()
		http.Error(w, "无可用桥端口（20000-49999 已全部占用）", http.StatusInternalServerError)
		return
	}
	// 规则填写了尚未登记的分组时自动补录，保证下拉框与分组管理能看到它
	if f.Group != "" {
		registerGroupNoLock(f.Group)
	}
	rules = append(rules, LogicalRule{
		ID:           generateUUID(),
		Group:        f.Group,
		Note:         f.Note,
		EntryAgent:   f.EntryAgent,
		EntryPort:    entryPort,
		ExitAgent:    f.ExitAgent,
		TargetIP:     f.TargetIP,
		TargetPort:   f.TargetPort,
		Protocol:     f.Protocol,
		TrafficLimit: f.TrafficLimit,
		SpeedLimit:   f.SpeedLimit,
		BridgePort:   finalBridgePort,
		LBStrategy:   f.LBStrategy,
	})
	upsertRuleNoLock(rules[len(rules)-1])
	mu.Unlock()
	addLog(r, "新增规则", fmt.Sprintf("备注: %s, 入口 %s:%s → 出口 %s:%s", f.Note, f.EntryAgent, entryPort, f.ExitAgent, f.TargetPort))
	go pushConfigToAll()
	http.Redirect(w, r, "/#rules", http.StatusSeeOther)
}

func handleEditRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.FormValue("id"))
	f, err := parseRuleForm(r)
	if err != nil {
		writeRuleError(w, err.Error())
		return
	}

	mu.Lock()
	idx := -1
	for i := range rules {
		if rules[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		mu.Unlock()
		writeRuleError(w, "规则不存在或已被删除")
		return
	}
	if !agentExistsNoLock(f.EntryAgent) {
		mu.Unlock()
		writeRuleError(w, "入口节点不存在，请先在「节点部署」接入该节点")
		return
	}
	if !agentExistsNoLock(f.ExitAgent) {
		mu.Unlock()
		writeRuleError(w, "出口节点不存在，请先在「节点部署」接入该节点")
		return
	}
	entryPort, err := validateEntryPort(f.EntryAgent, f.EntryPort, usedEndpointsNoLock(id))
	if err != nil {
		mu.Unlock()
		writeRuleError(w, err.Error())
		return
	}
	rule := &rules[idx]
	// 监听端点或转发目标变化后，旧的探测结果不再可信，重置为「检测中」
	structuralChange := rule.EntryAgent != f.EntryAgent || rule.EntryPort != entryPort ||
		rule.ExitAgent != f.ExitAgent || rule.TargetIP != f.TargetIP ||
		rule.TargetPort != f.TargetPort || rule.Protocol != f.Protocol
	if f.Group != "" {
		registerGroupNoLock(f.Group)
	}
	rule.Group = f.Group
	rule.Note = f.Note
	rule.EntryAgent = f.EntryAgent
	rule.EntryPort = entryPort
	rule.ExitAgent = f.ExitAgent
	rule.TargetIP = f.TargetIP
	rule.TargetPort = f.TargetPort
	rule.Protocol = f.Protocol
	if rule.TrafficLimit != f.TrafficLimit {
		rule.Alert80, rule.Alert95, rule.Alert100 = false, false, false
	}
	rule.TrafficLimit = f.TrafficLimit
	rule.SpeedLimit = f.SpeedLimit
	rule.LBStrategy = f.LBStrategy
	if structuralChange {
		rule.HealthKnown = false
		rule.TargetStatus = false
		rule.TargetLatency = 0
		rule.BridgeLatency = 0
		rule.BridgeProbed = false
	}
	upsertRuleNoLock(*rule)
	mu.Unlock()
	addLog(r, "编辑规则", fmt.Sprintf("规则 ID: %s", id))
	go pushConfigToAll()
	http.Redirect(w, r, "/#rules", http.StatusSeeOther)
}

func handleToggleRule(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var nowDisabled bool
	mu.Lock()
	for i := range rules {
		if rules[i].ID == id {
			rules[i].Disabled = !rules[i].Disabled
			nowDisabled = rules[i].Disabled
			if !nowDisabled {
				// 重新启用后需要等节点下一轮探测，先把旧结果清掉显示「检测中」
				rules[i].HealthKnown = false
				rules[i].TargetStatus = false
				rules[i].TargetLatency = 0
				rules[i].BridgeLatency = 0
				rules[i].BridgeProbed = false
			}
			upsertRuleNoLock(rules[i])
			break
		}
	}
	mu.Unlock()
	status := "已启用"
	if nowDisabled {
		status = "已禁用"
	}
	addLog(r, "启停规则", fmt.Sprintf("规则 ID: %s, 当前状态: %s", id, status))
	go pushConfigToAll()
	http.Redirect(w, r, "/#rules", http.StatusSeeOther)
}

func handleResetTraffic(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	mu.Lock()
	for i := range rules {
		if rules[i].ID == id {
			rules[i].TotalTx, rules[i].TotalRx = 0, 0
			rules[i].Alert80, rules[i].Alert95, rules[i].Alert100 = false, false, false
			upsertRuleNoLock(rules[i])
			break
		}
	}
	mu.Unlock()
	addLog(r, "重置流量", fmt.Sprintf("规则 ID: %s", id))
	go pushConfigToAll()
	http.Redirect(w, r, "/#rules", http.StatusSeeOther)
}

func handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	mu.Lock()
	var nr []LogicalRule
	for _, x := range rules {
		if x.ID != id {
			nr = append(nr, x)
		}
	}
	rules = nr
	deleteRuleRowNoLock(id)
	mu.Unlock()
	addLog(r, "删除规则", fmt.Sprintf("规则 ID: %s", id))
	go pushConfigToAll()
	http.Redirect(w, r, "/#rules", http.StatusSeeOther)
}

func handleBatchRule(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}
	action := r.FormValue("action")
	ids := strings.Split(r.FormValue("ids"), ",")

	idMap := make(map[string]bool)
	for _, id := range ids {
		if id != "" {
			idMap[id] = true
		}
	}

	mu.Lock()
	if action == "delete" {
		var nr []LogicalRule
		for _, x := range rules {
			if !idMap[x.ID] {
				nr = append(nr, x)
			} else {
				deleteRuleRowNoLock(x.ID)
			}
		}
		rules = nr
	} else if action == "enable" || action == "disable" || action == "reset" {
		for i := range rules {
			if idMap[rules[i].ID] {
				if action == "enable" {
					rules[i].Disabled = false
					rules[i].HealthKnown = false
					rules[i].TargetStatus = false
					rules[i].TargetLatency = 0
					rules[i].BridgeLatency = 0
					rules[i].BridgeProbed = false
				}
				if action == "disable" {
					rules[i].Disabled = true
				}
				if action == "reset" {
					rules[i].TotalTx, rules[i].TotalRx = 0, 0
					rules[i].Alert80, rules[i].Alert95, rules[i].Alert100 = false, false, false
				}
				upsertRuleNoLock(rules[i])
			}
		}
	}
	mu.Unlock()

	batchLabels := map[string]string{"delete": "批量删除", "enable": "批量启用", "disable": "批量禁用", "reset": "批量重置流量"}
	if label, ok := batchLabels[action]; ok {
		addLog(r, "批量规则", fmt.Sprintf("%s %d 条规则", label, len(idMap)))
	}
	go pushConfigToAll()
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

func handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	mu.Lock()
	var target *AgentInfo
	if a, ok := agents[name]; ok {
		if a.IsOnline {
			target = a
		}
		delete(agents, name) // 点击卸载时才彻底删除
	}
	// 专属凭证与添加时间必须一并清理：否则节点重启后会被当成「历史节点」重新恢复，
	// 或旧安装命令仍能凭已卸载节点的凭证接入。
	settingsDirty := false
	if config.AgentTokens != nil {
		if _, ok := config.AgentTokens[name]; ok {
			delete(config.AgentTokens, name)
			settingsDirty = true
		}
	}
	if config.AgentAddTimes != nil {
		if _, ok := config.AgentAddTimes[name]; ok {
			delete(config.AgentAddTimes, name)
			settingsDirty = true
		}
	}
	if settingsDirty && db != nil {
		saveSettingsNoLock()
	}
	mu.Unlock()
	// 同步删除持久化记录，避免 Master 重启后已卸载的节点又以「离线」身份出现
	deleteAgentRecord(name)
	// 网络写放在锁外：黑洞节点最多阻塞本请求 10 秒（写超时），不会冻住全局 mu
	if target != nil {
		target.sendMessage(Message{Type: "uninstall"})
	}
	addLog(r, "卸载节点", fmt.Sprintf("节点: %s", name))
	// 其他节点上引用该节点的入口任务需要重新计算（出口离线后入口监听应撤回）
	go pushConfigToAll()
	http.Redirect(w, r, "/#dashboard", http.StatusSeeOther)
}
