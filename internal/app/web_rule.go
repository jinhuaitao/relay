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
	"math/big"
	"net/http"
	"strconv"
	"strings"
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

func handleAddRule(w http.ResponseWriter, r *http.Request) {
	limitGB, _ := strconv.ParseFloat(r.FormValue("traffic_limit"), 64)
	speedMB, _ := strconv.ParseFloat(r.FormValue("speed_limit"), 64)
	lbStrategy := r.FormValue("lb_strategy")
	if lbStrategy == "" {
		lbStrategy = "random"
	}
	entryAgent := strings.TrimSpace(r.FormValue("entry_agent"))
	exitAgent := strings.TrimSpace(r.FormValue("exit_agent"))
	group, err := normalizeGroupName(r.FormValue("group"))
	if err != nil {
		writeRuleError(w, err.Error())
		return
	}

	mu.Lock()
	entryPort, err := validateEntryPort(entryAgent, r.FormValue("entry_port"), usedEndpointsNoLock(""))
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
	if group != "" {
		registerGroupNoLock(group)
	}
	rules = append(rules, LogicalRule{
		ID:           generateUUID(),
		Group:        group,
		Note:         r.FormValue("note"),
		EntryAgent:   entryAgent,
		EntryPort:    entryPort,
		ExitAgent:    exitAgent,
		TargetIP:     r.FormValue("target_ip"),
		TargetPort:   r.FormValue("target_port"),
		Protocol:     r.FormValue("protocol"),
		TrafficLimit: int64(limitGB * 1024 * 1024 * 1024),
		SpeedLimit:   int64(speedMB * 1024 * 1024),
		BridgePort:   finalBridgePort,
		LBStrategy:   lbStrategy,
	})
	upsertRuleNoLock(rules[len(rules)-1])
	mu.Unlock()
	addLog(r, "新增规则", fmt.Sprintf("备注: %s, 入口 %s:%s → 出口 %s:%s", r.FormValue("note"), entryAgent, entryPort, exitAgent, r.FormValue("target_port")))
	go pushConfigToAll()
	http.Redirect(w, r, "/#rules", http.StatusSeeOther)
}

func handleEditRule(w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("id")
	limitGB, _ := strconv.ParseFloat(r.FormValue("traffic_limit"), 64)
	speedMB, _ := strconv.ParseFloat(r.FormValue("speed_limit"), 64)
	lbStrategy := r.FormValue("lb_strategy")
	if lbStrategy == "" {
		lbStrategy = "random"
	}
	entryAgent := strings.TrimSpace(r.FormValue("entry_agent"))
	group, err := normalizeGroupName(r.FormValue("group"))
	if err != nil {
		writeRuleError(w, err.Error())
		return
	}

	mu.Lock()
	entryPort, err := validateEntryPort(entryAgent, r.FormValue("entry_port"), usedEndpointsNoLock(id))
	if err != nil {
		mu.Unlock()
		writeRuleError(w, err.Error())
		return
	}
	for i := range rules {
		if rules[i].ID == id {
			if group != "" {
				registerGroupNoLock(group)
			}
			rules[i].Group = group
			rules[i].Note = r.FormValue("note")
			rules[i].EntryAgent = entryAgent
			rules[i].EntryPort = entryPort
			rules[i].ExitAgent = strings.TrimSpace(r.FormValue("exit_agent"))
			rules[i].TargetIP = r.FormValue("target_ip")
			rules[i].TargetPort = r.FormValue("target_port")
			rules[i].Protocol = r.FormValue("protocol")
			newLimit := int64(limitGB * 1024 * 1024 * 1024)
			if rules[i].TrafficLimit != newLimit {
				rules[i].Alert80, rules[i].Alert95, rules[i].Alert100 = false, false, false
			}
			rules[i].TrafficLimit = newLimit
			rules[i].SpeedLimit = int64(speedMB * 1024 * 1024)
			rules[i].LBStrategy = lbStrategy
			upsertRuleNoLock(rules[i])
			break
		}
	}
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
	if r.Method != "POST" {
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
	// 同步吊销节点凭证与添加时间：否则重启后 loadConfig 会把它重新恢复为离线节点，
	// 旧节点也可能拿着未失效的 token 再次接入。
	credentialsChanged := false
	if _, ok := config.AgentTokens[name]; ok {
		delete(config.AgentTokens, name)
		credentialsChanged = true
	}
	if _, ok := config.AgentAddTimes[name]; ok {
		delete(config.AgentAddTimes, name)
		credentialsChanged = true
	}
	if credentialsChanged {
		saveSettingsNoLock()
	}
	mu.Unlock()
	// 网络写放在锁外：黑洞节点最多阻塞本请求 10 秒（写超时），不会冻住全局 mu
	if target != nil {
		target.sendMessage(Message{Type: "uninstall"})
	}
	addLog(r, "卸载节点", fmt.Sprintf("节点: %s", name))
	http.Redirect(w, r, "/#dashboard", http.StatusSeeOther)
}
