// handlers_settings.go — 系统设置、配置导入导出、日志与规则导出
//
// 由原单文件 main.go（AppVersion v3.3.6）按职责拆分而来，
// 代码逻辑、执行顺序与对外行为完全未改动（同一 package main）。

package app

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// normalizeAgentPorts 校验并规范化 Agent 监听端口列表（逗号分隔）。
// 允许带前导冒号（如 ":9999"），去重后按输入顺序输出。
func normalizeAgentPorts(raw string) (string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.TrimSpace(strings.TrimPrefix(p, ":"))
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("Agent 监听端口 %q 不合法（1-65535）", p)
		}
		s := strconv.Itoa(n)
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return "", fmt.Errorf("至少需要配置一个 Agent 监听端口")
	}
	return strings.Join(out, ","), nil
}

// normalizeDomain 规范化域名输入：裁剪空白、去掉误填的协议头与末尾斜杠。
func normalizeDomain(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimSuffix(s, "/")
	if s == "" {
		return "", nil
	}
	if strings.ContainsAny(s, " \t\r\n/\\") {
		return "", fmt.Errorf("域名 %q 格式不正确（只填写主机名，不要包含空格或路径）", raw)
	}
	return s, nil
}

func handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}

	ports, err := normalizeAgentPorts(r.FormValue("agent_ports"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	panelDomain, err := normalizeDomain(r.FormValue("panel_domain"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "面板访问域名: "+err.Error())
		return
	}
	nodeDomain, err := normalizeDomain(r.FormValue("master_domain"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "节点通信域名: "+err.Error())
		return
	}
	newUser := strings.TrimSpace(r.FormValue("web_user"))
	if newUser != "" {
		if utf8.RuneCountInString(newUser) > 64 || strings.ContainsAny(newUser, "\r\n\t") {
			writeJSONError(w, http.StatusBadRequest, "管理员账号不合法（最多 64 个字符，且不能包含控制字符）")
			return
		}
	}
	newPass := r.FormValue("password")
	if newPass != "" && strings.TrimSpace(newPass) == "" {
		writeJSONError(w, http.StatusBadRequest, "新密码不能全为空白字符")
		return
	}

	mu.Lock()
	oldPanelDomain := config.PanelDomain
	oldMasterDomain := config.MasterDomain
	oldPorts := config.AgentPorts

	passwordChanged := false
	if newUser != "" {
		config.WebUser = newUser
	}
	if newPass != "" {
		newHash, err := hashPasswordBcrypt(newPass)
		if err != nil {
			mu.Unlock()
			writeJSONError(w, http.StatusInternalServerError, "口令处理失败")
			return
		}
		config.WebPass = newHash
		passwordChanged = true
	}
	config.AgentPorts = ports
	config.MasterDomain = nodeDomain
	config.PanelDomain = panelDomain
	// TG 凭证必须清洗首尾空白：带空格的 Chat ID 会导致所有身份校验恒不相等，
	// 表现为机器人"完全不响应"
	config.TgBotToken = strings.TrimSpace(r.FormValue("tg_bot_token"))
	config.TgChatID = strings.TrimSpace(r.FormValue("tg_chat_id"))
	config.GithubClientID = strings.TrimSpace(r.FormValue("github_client_id"))
	config.GithubClientSecret = strings.TrimSpace(r.FormValue("github_client_secret"))
	config.GithubAllowedUsers = strings.TrimSpace(r.FormValue("github_allowed_users"))
	config.R2AccessKey = strings.TrimSpace(r.FormValue("r2_access_key"))
	config.R2SecretKey = strings.TrimSpace(r.FormValue("r2_secret_key"))
	config.R2Endpoint = strings.TrimSpace(r.FormValue("r2_endpoint"))
	config.R2Bucket = strings.TrimSpace(r.FormValue("r2_bucket"))

	if rd := r.FormValue("traffic_reset_day"); rd != "" {
		d, _ := strconv.Atoi(rd)
		if d < 0 || d > 31 {
			d = 0
		}
		config.TrafficResetDay = d
	} else {
		config.TrafficResetDay = 0
	}

	saveSettingsNoLock()

	if passwordChanged {
		// 改密后吊销其他设备上的登录会话，仅保留当前浏览器，避免旧会话长期有效
		keep := ""
		if c, err := r.Cookie("sid"); err == nil {
			keep = c.Value
		}
		for sid := range sessions {
			if sid != keep {
				delete(sessions, sid)
			}
		}
	}

	newPanelDomain := config.PanelDomain
	newMasterDomain := config.MasterDomain
	newPorts := config.AgentPorts
	mu.Unlock()

	needRestart := (oldPanelDomain != newPanelDomain) || (oldMasterDomain != newMasterDomain) || (oldPorts != newPorts)

	addLog(r, "修改配置", "更新了系统全局配置")

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":          true,
		"need_restart":     needRestart,
		"redirect_host":    newPanelDomain,
		"password_changed": passwordChanged,
	})

	if needRestart {
		go func() {
			time.Sleep(1 * time.Second)
			doRestart()
		}()
	}
}

// handleTestTelegram 同步发送一条 Telegram 测试消息，让管理员在保存配置后
// 立刻确认 Bot Token 与 Chat ID 是否配对可用，而不用等下一次真实告警。
func handleTestTelegram(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}
	mu.Lock()
	token := strings.TrimSpace(config.TgBotToken)
	chatID := strings.TrimSpace(config.TgChatID)
	mu.Unlock()
	if token == "" || chatID == "" {
		writeJSONError(w, http.StatusBadRequest, "请先填写 Bot Token 与 Chat ID 并保存配置")
		return
	}
	_, detail := tgCall("sendMessage", map[string]interface{}{
		"chat_id":    chatID,
		"text":       "✅ <b>GoRelay Pro</b>\n这是一条测试消息，说明 Telegram 通知配置正常。",
		"parse_mode": "HTML",
	}, 10*time.Second)
	if detail != "" {
		writeJSON(w, map[string]interface{}{"success": false, "error": "发送失败: " + detail})
		return
	}
	addLog(r, "测试通知", "已发送 Telegram 测试消息")
	writeJSON(w, map[string]interface{}{"success": true})
}

// snapshotDB 生成一份内容一致、可直接打开的数据库快照。
//
// 数据库跑在 WAL 模式下，最近的提交可能还停留在 data.db-wal 里，
// 直接 ServeFile 主文件会导出一份"少数据"甚至"撕裂页"的备份——恢复时轻则丢配置、
// 重则打不开。这里优先用 SQLite 的 VACUUM INTO 做一致性快照（内部开启读事务并压实文件），
// 失败时退回"先 checkpoint 再整体拷贝"。
func snapshotDB() (string, error) {
	mu.Lock()
	d := db
	mu.Unlock()
	if d == nil {
		return "", fmt.Errorf("数据库尚未初始化")
	}

	tmp := filepath.Join(os.TempDir(), fmt.Sprintf("gorelay_snapshot_%d.db", time.Now().UnixNano()))
	_ = os.Remove(tmp)

	if _, err := d.Exec("VACUUM INTO ?", tmp); err == nil {
		if fi, serr := os.Stat(tmp); serr == nil && fi.Size() > 0 {
			return tmp, nil
		}
		_ = os.Remove(tmp)
	}

	// 回退路径：先把 WAL 合并回主文件，再整体拷贝
	_, _ = d.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	if err := copyFile(DBFile, tmp); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func handleDownloadConfig(w http.ResponseWriter, r *http.Request) {
	tmp, err := snapshotDB()
	if err != nil {
		addLog(r, "导出配置", "生成数据库快照失败: "+err.Error())
		http.Error(w, "生成备份失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.Remove(tmp)

	name := fmt.Sprintf("gorelay_backup_%s.db", time.Now().Format("20060102_150405"))
	w.Header().Set("Content-Disposition", "attachment; filename="+name)
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, tmp)
	addLog(r, "导出配置", "已导出数据库一致性快照")
}

// validateBackupDB 在替换运行库之前验证上传文件：
// 必须是完整可读的 SQLite，且包含本程序的全部必需表。
// 损坏文件或伪装的恶意文件在此被拒绝，不再有机会打瘫面板。
func validateBackupDB(path string) error {
	vdb, err := sql.Open("sqlite", path)
	if err != nil {
		return fmt.Errorf("无法打开数据库: %v", err)
	}
	defer vdb.Close()
	var ok string
	if err := vdb.QueryRow("PRAGMA quick_check").Scan(&ok); err != nil || ok != "ok" {
		return fmt.Errorf("不是有效的 SQLite 数据库文件")
	}
	for _, t := range []string{"settings", "rules", "logs", "daily_stats"} {
		var name string
		if err := vdb.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", t).Scan(&name); err != nil {
			return fmt.Errorf("缺少必需数据表: %s", t)
		}
	}
	return nil
}

func handleUploadConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}

	// 限制上传体积，防止超大文件耗尽磁盘与内存
	r.Body = http.MaxBytesReader(w, r.Body, 256<<20)

	file, _, err := r.FormFile("db_file")
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "读取上传文件失败"})
		return
	}
	defer file.Close()

	// 1. 先落临时文件并完成合法性校验，全程不触碰运行中的数据库
	tmp, err := os.CreateTemp("", "gorelay_upload_*.db")
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "创建临时文件失败"})
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	_, err = io.Copy(tmp, file)
	tmp.Close()
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "写入临时文件失败（可能超出 256MB 限制）"})
		return
	}
	if err := validateBackupDB(tmpPath); err != nil {
		addLog(r, "恢复配置", "上传文件校验失败: "+err.Error())
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "备份校验失败: " + err.Error()})
		return
	}

	// 2. 校验通过，获取锁并安全地清理旧数据库连接
	mu.Lock()

	if db != nil {
		db.Close()
		db = nil
	}

	os.Remove(DBFile + "-wal")
	os.Remove(DBFile + "-shm")

	// 临时目录可能与工作目录跨分区，rename 失败时回退为整体拷贝
	replaceErr := os.Rename(tmpPath, DBFile)
	if replaceErr != nil {
		replaceErr = copyFile(tmpPath, DBFile)
	}
	if replaceErr != nil {
		// 恢复数据库连接，避免面板进入 db=nil 半瘫态
		initDB()
		mu.Unlock()
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "无法覆盖写入新文件"})
		return
	}

	// 3. 重新初始化数据库连接
	initDB()

	// 4. 清理内存中残留的离线节点，loadConfig 会按恢复后的数据库重新加载；
	//    在线连接保持不变（它们的连接本身仍然有效）。
	for name, a := range agents {
		if !a.IsOnline {
			delete(agents, name)
		}
	}

	// 5. 解锁！必须在 loadConfig 之前解锁，避免内部循环锁死锁
	mu.Unlock()

	// 6. 将新数据库中的配置重新加载到内存中
	loadConfig()

	// 获取恢复后的新面板域名
	mu.Lock()
	newPanelDomain := config.PanelDomain
	mu.Unlock()

	addLog(r, "恢复配置", "已通过校验并恢复数据库备份")

	// 7. 响应前端成功，并下发新的重定向域名
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":       true,
		"redirect_host": newPanelDomain,
	})
}

func handleExportLogs(w http.ResponseWriter, r *http.Request) {
	var logs []OpLog
	if db != nil {
		rows, err := db.Query("SELECT time, ip, COALESCE(category,'') AS category, action, msg FROM logs ORDER BY id DESC")
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var l OpLog
				rows.Scan(&l.Time, &l.IP, &l.Category, &l.Action, &l.Msg)
				logs = append(logs, l)
			}
		}
	}
	b, _ := json.MarshalIndent(logs, "", "  ")
	w.Header().Set("Content-Disposition", "attachment; filename=logs.json")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write(b)
}

func handleClearLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}
	if db != nil {
		// 清空 logs 表
		_, err := db.Exec("DELETE FROM logs")
		if err == nil {
			// 重置自增 ID (SQLite 特定语法)
			db.Exec("DELETE FROM sqlite_sequence WHERE name='logs'")
			// 添加一条清空操作的记录
			addLog(r, "清理日志", "管理员手动清空了所有操作日志")
		}
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"success": true})
}

func handleExportRules(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()
	b, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename=rules_backup.json")
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)
}

func handleImportRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}
	file, _, err := r.FormFile("rules_file")
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "读取上传文件失败"})
		return
	}
	defer file.Close()

	var importedRules []LogicalRule
	if err := json.NewDecoder(io.LimitReader(file, 8<<20)).Decode(&importedRules); err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "解析 JSON 格式失败，请确保文件正确"})
		return
	}

	// 导入前校验：ID 必须非空且唯一；入口端口/协议/目标地址/限额等字段
	// 与手工新建走同一套校验；桥端口冲突时重新分配，避免脏数据造成规则互相覆盖或监听端口打架。
	seenIDs := make(map[string]bool, len(importedRules))
	usedPorts := make(map[string]bool, len(importedRules)*2)
	usedEndpoints := make(map[string]bool, len(importedRules)*2)
	fail := func(msg string) {
		writeJSONError(w, http.StatusBadRequest, "导入文件校验失败: "+msg)
	}
	for i := range importedRules {
		rid := strings.TrimSpace(importedRules[i].ID)
		if rid == "" || seenIDs[rid] {
			writeJSONError(w, http.StatusBadRequest, "导入文件存在空或重复的规则 ID，已拒绝")
			return
		}
		importedRules[i].ID = rid
		seenIDs[rid] = true

		proto, perr := normalizeProtocol(importedRules[i].Protocol)
		if perr != nil {
			fail(perr.Error())
			return
		}
		importedRules[i].Protocol = proto

		tip, tport, terr := validateTargets(importedRules[i].TargetIP, importedRules[i].TargetPort)
		if terr != nil {
			fail(terr.Error())
			return
		}
		importedRules[i].TargetIP, importedRules[i].TargetPort = tip, tport

		if importedRules[i].TrafficLimit < 0 || importedRules[i].SpeedLimit < 0 {
			fail("流量/速度限制不能为负数")
			return
		}
		importedRules[i].LBStrategy = normalizeLBStrategy(importedRules[i].LBStrategy)
		importedRules[i].Note = strings.TrimSpace(importedRules[i].Note)
		if utf8.RuneCountInString(importedRules[i].Note) > maxRuleNoteRunes {
			fail(fmt.Sprintf("规则名称过长（最多 %d 个字符）", maxRuleNoteRunes))
			return
		}

		entryAgent := strings.TrimSpace(importedRules[i].EntryAgent)
		exitAgent := strings.TrimSpace(importedRules[i].ExitAgent)
		if exitAgent == "" {
			fail("出口节点不能为空")
			return
		}
		importedRules[i].EntryAgent = entryAgent
		importedRules[i].ExitAgent = exitAgent

		// 与手工新建同样校验入口端口：同一节点上重复监听会在 Agent 侧静默失败
		port, err := validateEntryPort(entryAgent, importedRules[i].EntryPort, usedEndpoints)
		if err != nil {
			fail(err.Error())
			return
		}
		importedRules[i].EntryPort = port
		usedEndpoints[endpointKey(entryAgent, port)] = true
		usedPorts[port] = true

		// 分组名同样需要规范化，避免导入文件带入空白/保留名/控制字符
		group, gerr := normalizeGroupName(importedRules[i].Group)
		if gerr != nil {
			fail(gerr.Error())
			return
		}
		importedRules[i].Group = group
	}
	for i := range importedRules {
		exitAgent := importedRules[i].ExitAgent
		bp := strings.TrimSpace(importedRules[i].BridgePort)
		n, err := strconv.Atoi(bp)
		if err != nil || n < 1 || n > 65535 || usedPorts[bp] || usedEndpoints[endpointKey(exitAgent, bp)] {
			bp = pickBridgePortForAgent(exitAgent, usedPorts, usedEndpoints)
			if bp == "" {
				json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "无可用桥端口，已拒绝导入"})
				return
			}
		}
		importedRules[i].BridgePort = bp
		usedPorts[bp] = true
		usedEndpoints[endpointKey(exitAgent, bp)] = true
		// 运行期探测状态不随文件导入
		importedRules[i].HealthKnown = false
		importedRules[i].TargetStatus = false
		importedRules[i].TargetLatency = 0
		importedRules[i].BridgeLatency = 0
		importedRules[i].BridgeProbed = false
	}

	mu.Lock()
	rules = importedRules
	// 导入规则中出现的分组同步登记到分组表，保证分组筛选与新建分组可用
	for _, r := range rules {
		if r.Group != "" {
			registerGroupNoLock(r.Group)
		}
	}
	saveConfigNoLock()
	mu.Unlock()

	go pushConfigToAll()

	json.NewEncoder(w).Encode(map[string]interface{}{"success": true})
}

func handleRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}
	addLog(r, "重启服务", "管理员触发了系统重启")
	w.Write([]byte("ok"))
	go func() {
		time.Sleep(500 * time.Millisecond)
		doRestart()
	}()
}
