// config.go — 配置持久化：加载/保存、日志清理、离线节点回收
//
// 由原单文件 main.go（AppVersion v3.3.6）按职责拆分而来，
// 代码逻辑、执行顺序与对外行为完全未改动（同一 package main）。

package app

import (
	"encoding/json"
	"log"
	"strconv"
	"strings"
)

func loadConfig() {
	mu.Lock()
	defer mu.Unlock()
	rows, err := db.Query("SELECT key, value FROM settings")
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var k, v string
			rows.Scan(&k, &v)
			switch k {
			case "web_user":
				config.WebUser = v
			case "web_pass":
				config.WebPass = v
			case "agent_token":
				config.AgentToken = v
			case "agent_tokens":
				json.Unmarshal([]byte(v), &config.AgentTokens)
			case "agent_add_times":
				json.Unmarshal([]byte(v), &config.AgentAddTimes)
			case "agent_ports":
				config.AgentPorts = v
			case "master_domain":
				config.MasterDomain = v
			case "panel_domain":
				config.PanelDomain = v
			case "is_setup":
				config.IsSetup = (v == "true")
			case "tg_bot_token":
				config.TgBotToken = strings.TrimSpace(v)
			case "tg_chat_id":
				config.TgChatID = strings.TrimSpace(v)
			case "two_fa_enabled":
				config.TwoFAEnabled = (v == "true")
			case "two_fa_secret":
				config.TwoFASecret = v
			case "github_client_id":
				config.GithubClientID = v
			case "github_client_secret":
				config.GithubClientSecret = v
			case "github_allowed_users":
				config.GithubAllowedUsers = v
			case "traffic_reset_day":
				d, _ := strconv.Atoi(v)
				config.TrafficResetDay = d
			case "last_reset_month":
				config.LastResetMonth = v
			case "r2_access_key":
				config.R2AccessKey = v
			case "r2_secret_key":
				config.R2SecretKey = v
			case "r2_endpoint":
				config.R2Endpoint = v
			case "r2_bucket":
				config.R2Bucket = v
			}
		}
	}

	if config.AgentTokens == nil {
		config.AgentTokens = make(map[string]string)
	}

	// 恢复已添加过的节点为离线占位：配置里留有凭证或添加时间的节点，
	// 即使主控重启、节点尚未重连，也要保留在节点列表中显示"离线"。
	if agents == nil {
		agents = make(map[string]*AgentInfo)
	}
	knownAgents := make(map[string]bool)
	for name := range config.AgentTokens {
		if name != "" {
			knownAgents[name] = true
		}
	}
	for name := range config.AgentAddTimes {
		if name != "" {
			knownAgents[name] = true
		}
	}
	for name := range knownAgents {
		if _, ok := agents[name]; !ok {
			agents[name] = &AgentInfo{Name: name, Region: "🌍 --", IsOnline: false}
		}
	}

	// 恢复 TG 周备份幂等键，保证进程重启后不会在同一周重复备份
	lastTgBackupDate = ""
	if err := db.QueryRow("SELECT value FROM settings WHERE key = 'last_backup_date'").Scan(&lastTgBackupDate); err != nil {
		lastTgBackupDate = ""
	}

	// 首次初始化令牌：仅在尚未完成 setup 时生成。
	// 远程访问 /setup 必须携带它，避免部署窗口期被端口扫描器抢先设置管理员。
	if !config.IsSetup && setupToken == "" {
		setupToken = generateSalt()[:16]
		log.Printf("🔐 初始化令牌: %s", setupToken)
		log.Printf("   首次部署请用本机访问 http://127.0.0.1%s/setup 直接初始化；", WebPort)
		log.Printf("   从远程访问 /setup 时必须填写上面这串令牌（重启会重新生成）")
	}

	rules = []LogicalRule{}
	rRows, err := db.Query("SELECT id, group_name, note, entry_agent, entry_port, exit_agent, target_ip, target_port, protocol, bridge_port, traffic_limit, disabled, speed_limit, total_tx, total_rx, lb_strategy, alert_80, alert_95, alert_100 FROM rules")
	if err == nil {
		for rRows.Next() {
			var r LogicalRule
			var d, a80, a95, a100 int
			rRows.Scan(&r.ID, &r.Group, &r.Note, &r.EntryAgent, &r.EntryPort, &r.ExitAgent, &r.TargetIP, &r.TargetPort, &r.Protocol, &r.BridgePort, &r.TrafficLimit, &d, &r.SpeedLimit, &r.TotalTx, &r.TotalRx, &r.LBStrategy, &a80, &a95, &a100)
			r.Disabled = (d == 1)
			r.Alert80 = (a80 == 1)
			r.Alert95 = (a95 == 1)
			r.Alert100 = (a100 == 1)
			rules = append(rules, r)
		}
		rRows.Close()
	}

	// 加载分组表；旧版本数据中只存在于 rules.group_name 的分组在下方自动补录。
	ruleGroups = []string{}
	if gRows, err := db.Query("SELECT name FROM rule_groups ORDER BY created_at ASC, name ASC"); err == nil {
		for gRows.Next() {
			var name string
			if err := gRows.Scan(&name); err == nil {
				g, gerr := normalizeGroupName(name)
				if gerr != nil || g == "" {
					continue
				}
				if !groupExistsNoLock(g) {
					ruleGroups = append(ruleGroups, g)
				}
			}
		}
		gRows.Close()
	}
	// 规则里引用但分组表中没有的分组：补录并持久化，保证升级后已有分组不丢失。
	for i := range rules {
		g, err := normalizeGroupName(rules[i].Group)
		if err != nil {
			// 历史脏数据（超长/保留名等）：归入默认分组，避免展示与操作异常
			rules[i].Group = ""
			upsertRuleNoLock(rules[i])
			continue
		}
		if g != rules[i].Group {
			rules[i].Group = g
			upsertRuleNoLock(rules[i])
		}
		if g != "" && !groupExistsNoLock(g) {
			ruleGroups = append(ruleGroups, g)
			_, _ = db.Exec("INSERT OR IGNORE INTO rule_groups (name, created_at) VALUES (?, strftime('%s','now'))", g)
		}
	}
}

// saveConfig 由流量脏标记定时触发：只更新流量与告警列。
// 结构性变更（增删改规则、启停）由各 handler 即时单行持久化，
// 不再每 30 秒全表 DELETE + 重插。
func saveConfig() {
	mu.Lock()
	defer mu.Unlock()
	for _, r := range rules {
		_, _ = db.Exec("UPDATE rules SET total_tx=?, total_rx=?, alert_80=?, alert_95=?, alert_100=? WHERE id=?",
			r.TotalTx, r.TotalRx, b2i(r.Alert80), b2i(r.Alert95), b2i(r.Alert100), r.ID)
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

const ruleUpsertSQL = `INSERT OR REPLACE INTO rules (id, group_name, note, entry_agent, entry_port, exit_agent, target_ip, target_port, protocol, bridge_port, traffic_limit, disabled, speed_limit, total_tx, total_rx, lb_strategy, alert_80, alert_95, alert_100) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`

func ruleArgs(r LogicalRule) []interface{} {
	return []interface{}{
		r.ID, r.Group, r.Note, r.EntryAgent, r.EntryPort, r.ExitAgent, r.TargetIP, r.TargetPort,
		r.Protocol, r.BridgePort, r.TrafficLimit, b2i(r.Disabled), r.SpeedLimit, r.TotalTx, r.TotalRx,
		r.LBStrategy, b2i(r.Alert80), b2i(r.Alert95), b2i(r.Alert100),
	}
}

// upsertRuleNoLock 单行持久化一条规则。调用方必须持有 mu。
func upsertRuleNoLock(r LogicalRule) {
	_, _ = db.Exec(ruleUpsertSQL, ruleArgs(r)...)
}

// deleteRuleRowNoLock 单行删除一条规则。调用方必须持有 mu。
func deleteRuleRowNoLock(id string) {
	_, _ = db.Exec("DELETE FROM rules WHERE id = ?", id)
}

// saveSettingsNoLock 仅持久化 settings 表（口令、域名、TG/R2 凭证等）。
// 调用方必须持有 mu。
func saveSettingsNoLock() {
	conf := config
	// db.Begin 失败时 tx 为 nil，后续 tx.Exec 会直接 panic 掉整个进程。
	// 这里是初始化、改设置、改规则的高频路径，必须先判错再使用。
	tx, err := db.Begin()
	if err != nil {
		log.Printf("⚠️ 保存系统设置失败（无法开启事务）: %v", err)
		return
	}
	setS := func(k, v string) { _, _ = tx.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", k, v) }
	setS("web_user", conf.WebUser)
	setS("web_pass", conf.WebPass)
	setS("agent_token", conf.AgentToken)
	if conf.AgentTokens != nil {
		b, _ := json.Marshal(conf.AgentTokens)
		setS("agent_tokens", string(b))
	}
	if conf.AgentAddTimes != nil {
		b, _ := json.Marshal(conf.AgentAddTimes)
		setS("agent_add_times", string(b))
	}
	setS("agent_ports", conf.AgentPorts)
	setS("master_domain", conf.MasterDomain)
	setS("panel_domain", conf.PanelDomain)
	setS("is_setup", strconv.FormatBool(conf.IsSetup))
	setS("tg_bot_token", conf.TgBotToken)
	setS("tg_chat_id", conf.TgChatID)
	setS("two_fa_enabled", strconv.FormatBool(conf.TwoFAEnabled))
	setS("two_fa_secret", conf.TwoFASecret)
	setS("github_client_id", conf.GithubClientID)
	setS("github_client_secret", conf.GithubClientSecret)
	setS("github_allowed_users", conf.GithubAllowedUsers)
	setS("traffic_reset_day", strconv.Itoa(conf.TrafficResetDay))
	setS("last_reset_month", conf.LastResetMonth)
	setS("r2_access_key", conf.R2AccessKey)
	setS("r2_secret_key", conf.R2SecretKey)
	setS("r2_endpoint", conf.R2Endpoint)
	setS("r2_bucket", conf.R2Bucket)
	if err := tx.Commit(); err != nil {
		log.Printf("⚠️ 保存系统设置失败（提交事务）: %v", err)
	}
}

// saveConfigNoLock 全量落盘（settings + 规则集合）。
// 用于关机、导入覆盖、月度清零等低频场景；用 upsert + 清理失效 ID
// 替代旧的 DELETE FROM rules 全表重插。调用方必须持有 mu。
func saveConfigNoLock() {
	saveSettingsNoLock()

	lRules := make([]LogicalRule, len(rules))
	copy(lRules, rules)

	// 与 saveSettingsNoLock 同理：事务开启失败必须提前返回，不能拿 nil tx 调 Exec。
	tx, err := db.Begin()
	if err != nil {
		log.Printf("⚠️ 全量落盘失败（无法开启事务）: %v", err)
		return
	}
	for _, r := range lRules {
		_, _ = tx.Exec(ruleUpsertSQL, ruleArgs(r)...)
	}
	if len(lRules) == 0 {
		_, _ = tx.Exec("DELETE FROM rules")
	} else {
		ids := make([]interface{}, len(lRules))
		for i, r := range lRules {
			ids[i] = r.ID
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(lRules)), ",")
		_, _ = tx.Exec("DELETE FROM rules WHERE id NOT IN ("+placeholders+")", ids...)
	}
	if err := tx.Commit(); err != nil {
		log.Printf("⚠️ 全量落盘失败（提交事务）: %v", err)
	}
}

func cleanOldLogs() {
	if db == nil {
		return
	}
	_, err := db.Exec("DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY id DESC LIMIT ?)", MaxLogRetention)
	if err != nil {
		log.Printf("⚠️ 清理日志失败: %v", err)
	}
}

// 离线节点不再自动回收：节点断线后保留在 agents 表中显示"离线"，
// 仅在管理员点击"卸载节点"（handleDeleteAgent）时删除。
