package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestValidateAgentName(t *testing.T) {
	valid := []string{"Node-01", "node_a.b", "香港节点-01", "  trimmed  "}
	for _, in := range valid {
		got, err := validateAgentName(in)
		if err != nil {
			t.Errorf("合法名称 %q 被拒绝: %v", in, err)
			continue
		}
		if got != strings.TrimSpace(in) {
			t.Errorf("名称规范化结果 = %q，期望 %q", got, strings.TrimSpace(in))
		}
	}
	invalid := []string{"", "   ", "has space", `bad"quote`, "bad'quote", "a;b", "a`b", "a$b", "a|b", "a/b", strings.Repeat("n", 33)}
	for _, in := range invalid {
		if _, err := validateAgentName(in); err == nil {
			t.Errorf("非法名称 %q 应当被拒绝", in)
		}
	}
}

func TestNormalizeAgentPorts(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  bool
	}{
		{"9999", "9999", false},
		{" 9999 , 10086 ", "9999,10086", false},
		{":9999, :10086", "9999,10086", false},
		{"9999,9999,10086", "9999,10086", false},
		{"", "", true},
		{"0", "", true},
		{"70000", "", true},
		{"9999,abc", "", true},
	}
	for _, c := range cases {
		got, err := normalizeAgentPorts(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("非法端口列表 %q 应当报错，实际返回 %q", c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("normalizeAgentPorts(%q) = %q, %v；期望 %q", c.in, got, err, c.want)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  bool
	}{
		{"", "", false},
		{"  panel.example.com  ", "panel.example.com", false},
		{"https://panel.example.com/", "panel.example.com", false},
		{"http://node.example.com", "node.example.com", false},
		{"panel.example.com/path", "", true},
		{"bad domain", "", true},
	}
	for _, c := range cases {
		got, err := normalizeDomain(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("非法域名 %q 应当报错，实际返回 %q", c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("normalizeDomain(%q) = %q, %v；期望 %q", c.in, got, err, c.want)
		}
	}
}

func TestFormatRelativeTime(t *testing.T) {
	if got := formatRelativeTime(0); got != "" {
		t.Errorf("时间戳 0 应返回空串，实际 %q", got)
	}
	now := time.Now()
	if got := formatRelativeTime(now.Add(-20 * time.Second).Unix()); got != "刚刚" {
		t.Errorf("20 秒前应显示「刚刚」，实际 %q", got)
	}
	if got := formatRelativeTime(now.Add(-5 * time.Minute).Unix()); got != "5 分钟前" {
		t.Errorf("5 分钟前显示异常: %q", got)
	}
	if got := formatRelativeTime(now.Add(-3 * time.Hour).Unix()); got != "3 小时前" {
		t.Errorf("3 小时前显示异常: %q", got)
	}
	if got := formatRelativeTime(now.Add(-50 * time.Hour).Unix()); got != "2 天前" {
		t.Errorf("50 小时前显示异常: %q", got)
	}
}

func setupRuleTestEnv(t *testing.T) {
	t.Helper()
	newTestDB(t)
	snapshotConfig(t)
	snapshotAgents(t)
	snapshotGroupState(t)
	mu.Lock()
	agents = map[string]*AgentInfo{
		"entry": {Name: "entry", IsOnline: false},
		"exit":  {Name: "exit", IsOnline: false},
	}
	rules = nil
	ruleGroups = nil
	mu.Unlock()
}

func validRuleForm() url.Values {
	return url.Values{
		"note":          {"测试链路"},
		"group":         {"香港"},
		"entry_agent":   {"entry"},
		"entry_port":    {"10000"},
		"exit_agent":    {"exit"},
		"target_ip":     {" 1.1.1.1 , 2.2.2.2 "},
		"target_port":   {"443"},
		"protocol":      {"both"},
		"traffic_limit": {"10"},
		"speed_limit":   {"5"},
		"lb_strategy":   {"fastest"},
	}
}

func TestAddRuleValidatesAndNormalizes(t *testing.T) {
	setupRuleTestEnv(t)

	rec := postForm(t, handleAddRule, validRuleForm())
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("合法规则应重定向，实际 %d: %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	if len(rules) != 1 {
		mu.Unlock()
		t.Fatalf("期望写入 1 条规则，实际 %d 条", len(rules))
	}
	got := rules[0]
	mu.Unlock()

	if got.TargetIP != "1.1.1.1,2.2.2.2" || got.TargetPort != "443" || got.Protocol != "both" || got.LBStrategy != "fastest" {
		t.Errorf("字段未按预期规范化: %+v", got)
	}
	if got.TrafficLimit != 10<<30 || got.SpeedLimit != 5<<20 {
		t.Errorf("限额换算异常: limit=%d speed=%d", got.TrafficLimit, got.SpeedLimit)
	}
	if got.Group != "香港" || got.Note != "测试链路" || got.ID == "" {
		t.Errorf("基础字段异常: %+v", got)
	}
	if got.BridgePort == "" || got.BridgePort == got.EntryPort {
		t.Errorf("桥端口分配异常: %q (入口 %q)", got.BridgePort, got.EntryPort)
	}

	cases := []struct {
		name   string
		mutate func(url.Values)
		want   string
	}{
		{"协议非法", func(f url.Values) { f.Set("protocol", "icmp") }, "不支持的协议"},
		{"目标端口非法", func(f url.Values) { f.Set("target_port", "70000") }, "目标端口"},
		{"目标地址为空", func(f url.Values) { f.Set("target_ip", "   ") }, "目标地址不能为空"},
		{"目标地址含空白", func(f url.Values) { f.Set("target_ip", "1.1.1.1 2.2.2.2") }, "空白字符"},
		{"流量限制为负", func(f url.Values) { f.Set("traffic_limit", "-1") }, "不能为负数"},
		{"速度限制非数字", func(f url.Values) { f.Set("speed_limit", "abc") }, "不是合法数字"},
		{"出口节点为空", func(f url.Values) { f.Set("exit_agent", "") }, "出口节点不能为空"},
		{"出口节点不存在", func(f url.Values) { f.Set("exit_agent", "ghost") }, "出口节点不存在"},
		{"入口节点不存在", func(f url.Values) { f.Set("entry_agent", "ghost") }, "入口节点不存在"},
		{"入口端口非法", func(f url.Values) { f.Set("entry_port", "0") }, "不是合法端口"},
		{"入口端口冲突", func(f url.Values) { f.Set("entry_port", got.EntryPort) }, "已被节点"},
		{"分组名为保留名", func(f url.Values) { f.Set("group", "默认分组") }, "系统保留名称"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := validRuleForm()
			c.mutate(f)
			rec := postForm(t, handleAddRule, f)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("期望 400，实际 %d: %s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), c.want) {
				t.Errorf("响应未包含 %q: %s", c.want, rec.Body.String())
			}
		})
	}

	mu.Lock()
	defer mu.Unlock()
	if len(rules) != 1 {
		t.Fatalf("非法请求不应写入规则，当前 %d 条", len(rules))
	}
}

func TestEditRuleValidatesAndResetsHealth(t *testing.T) {
	setupRuleTestEnv(t)
	mu.Lock()
	rules = []LogicalRule{{
		ID: "r1", Note: "old", Group: "g1", EntryAgent: "entry", EntryPort: "10000",
		ExitAgent: "exit", TargetIP: "1.1.1.1", TargetPort: "80", Protocol: "tcp",
		BridgePort: "20000", LBStrategy: "random", TrafficLimit: 1024, Alert80: true,
		HealthKnown: true, TargetStatus: true, TargetLatency: 12, BridgeLatency: 30, BridgeProbed: true,
	}}
	mu.Unlock()

	// 不存在的规则给出可读错误
	rec := postForm(t, handleEditRule, url.Values{
		"id": {"nope"}, "note": {"x"}, "entry_agent": {"entry"}, "entry_port": {"10001"},
		"exit_agent": {"exit"}, "target_ip": {"1.1.1.1"}, "target_port": {"80"}, "protocol": {"tcp"},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "规则不存在") {
		t.Fatalf("编辑不存在的规则应返回 400 提示，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 结构性变更：重置探测状态、重置限额告警
	form := url.Values{
		"id": {"r1"}, "note": {"new"}, "group": {"g2"}, "entry_agent": {"entry"}, "entry_port": {"10000"},
		"exit_agent": {"exit"}, "target_ip": {"2.2.2.2"}, "target_port": {"8080"}, "protocol": {"udp"},
		"traffic_limit": {"2"}, "speed_limit": {"1"}, "lb_strategy": {"least_conn"},
	}
	rec = postForm(t, handleEditRule, form)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("合法编辑应重定向，实际 %d: %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	got := rules[0]
	mu.Unlock()
	if got.TargetIP != "2.2.2.2" || got.TargetPort != "8080" || got.Protocol != "udp" || got.LBStrategy != "least_conn" {
		t.Errorf("编辑后字段未更新: %+v", got)
	}
	if got.TrafficLimit != 2<<30 || got.SpeedLimit != 1<<20 {
		t.Errorf("限额换算异常: %+v", got)
	}
	if got.Alert80 {
		t.Error("修改流量限额后应重置告警标记")
	}
	if got.HealthKnown || got.TargetStatus || got.TargetLatency != 0 || got.BridgeLatency != 0 || got.BridgeProbed {
		t.Errorf("结构性变更后应重置探测状态: %+v", got)
	}

	// 仅修改备注不应重置探测状态
	mu.Lock()
	rules[0].HealthKnown = true
	rules[0].TargetStatus = true
	rules[0].TargetLatency = 9
	mu.Unlock()
	form.Set("note", "renamed")
	rec = postForm(t, handleEditRule, form)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("仅改备注应成功，实际 %d: %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if !rules[0].HealthKnown || !rules[0].TargetStatus || rules[0].TargetLatency != 9 {
		t.Errorf("仅修改备注不应重置探测状态: %+v", rules[0])
	}
	if rules[0].Note != "renamed" {
		t.Errorf("备注未更新: %q", rules[0].Note)
	}
}

func TestHealthReportMarksProbed(t *testing.T) {
	setupRuleTestEnv(t)
	mu.Lock()
	rules = []LogicalRule{{ID: "r1"}}
	mu.Unlock()

	handleHealthReport([]HealthReport{
		{TaskID: "r1_exit", Latency: 15},
		{TaskID: "r1_entry", Latency: 42},
	})
	mu.Lock()
	got := rules[0]
	mu.Unlock()
	if !got.HealthKnown || !got.TargetStatus || got.TargetLatency != 15 || got.BridgeLatency != 42 || !got.BridgeProbed {
		t.Fatalf("健康上报后状态异常: %+v", got)
	}

	// 0ms 是合法探测结果（同节点回环/局域网），必须与“未探测”区分开
	handleHealthReport([]HealthReport{{TaskID: "r1_entry", Latency: 0}})
	mu.Lock()
	got = rules[0]
	mu.Unlock()
	if !got.BridgeProbed || got.BridgeLatency != 0 {
		t.Fatalf("0ms 探测应标记为已探测且保留 0 值: %+v", got)
	}

	// 入口→出口探测失败：保留 -1 并标记已探测，前端据此显示“失败”
	handleHealthReport([]HealthReport{{TaskID: "r1_entry", Latency: -1}})
	mu.Lock()
	got = rules[0]
	mu.Unlock()
	if !got.BridgeProbed || got.BridgeLatency != -1 {
		t.Fatalf("入口探测失败应保留 -1: %+v", got)
	}

	handleHealthReport([]HealthReport{{TaskID: "r1_exit", Latency: -1}})
	mu.Lock()
	got = rules[0]
	mu.Unlock()
	if got.TargetStatus || got.TargetLatency != -1 || !got.HealthKnown {
		t.Fatalf("探测失败后应标记为异常但保持已探测: %+v", got)
	}
}

func TestUpdateSettingsValidationAndEffects(t *testing.T) {
	newTestDB(t)
	snapshotConfig(t)
	mu.Lock()
	config.AgentPorts = "9999"
	config.MasterDomain = ""
	config.PanelDomain = ""
	config.WebUser = "admin"
	mu.Unlock()

	base := func() url.Values {
		return url.Values{
			"agent_ports": {"9999"}, "master_domain": {""}, "panel_domain": {""},
			"tg_bot_token": {"  tok  "}, "tg_chat_id": {" 123 "}, "traffic_reset_day": {"1"},
			"github_client_id": {"id"}, "github_client_secret": {"sec"}, "github_allowed_users": {"me"},
			"r2_access_key": {"ak"}, "r2_secret_key": {"sk"}, "r2_endpoint": {"ep"}, "r2_bucket": {"bk"},
			"web_user": {"admin"}, "password": {""},
		}
	}

	// 非法端口
	f := base()
	f.Set("agent_ports", "9999,abc")
	rec := postForm(t, handleUpdateSettings, f)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "不合法") {
		t.Fatalf("非法端口应被拒绝，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 非法域名
	f = base()
	f.Set("panel_domain", "https://panel.example.com/path")
	rec = postForm(t, handleUpdateSettings, f)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法域名应被拒绝，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 合法保存：用户名变更 + 改密吊销其他会话 + 凭证裁剪空白（不改域名/端口，不触发重启）
	mu.Lock()
	sessions["other-device"] = time.Now().Add(time.Hour)
	sessions["keep-me"] = time.Now().Add(time.Hour)
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		delete(sessions, "keep-me")
		delete(sessions, "other-device")
		mu.Unlock()
	})

	f = base()
	f.Set("web_user", "  boss  ")
	f.Set("password", "new-secret")
	req := httptest.NewRequest(http.MethodPost, "/update_settings", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "sid", Value: "keep-me"})
	rec = httptest.NewRecorder()
	handleUpdateSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("合法保存应返回 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	out := decodeJSONMap(t, rec)
	if out["success"] != true {
		t.Fatalf("保存失败: %v", out)
	}
	if out["need_restart"] != false {
		t.Fatalf("未修改域名/端口不应触发重启: %v", out)
	}
	if out["password_changed"] != true {
		t.Fatalf("应标记密码已修改: %v", out)
	}

	mu.Lock()
	user := config.WebUser
	passOK := verifyPassword(config.WebPass, "new-secret")
	tgTok, tgChat := config.TgBotToken, config.TgChatID
	_, keep := sessions["keep-me"]
	_, other := sessions["other-device"]
	mu.Unlock()
	if user != "boss" {
		t.Errorf("管理员账号未更新: %q", user)
	}
	if !passOK {
		t.Error("新密码未生效")
	}
	if tgTok != "tok" || tgChat != "123" {
		t.Errorf("TG 凭证未裁剪空白: %q / %q", tgTok, tgChat)
	}
	if !keep {
		t.Error("当前浏览器会话应保留")
	}
	if other {
		t.Error("改密后其他设备会话应被吊销")
	}
}

func TestGenAgentTokenValidation(t *testing.T) {
	newTestDB(t)
	snapshotConfig(t)
	mu.Lock()
	config.AgentTokens = map[string]string{}
	config.AgentAddTimes = map[string]int64{}
	mu.Unlock()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/gen_agent_token?name="+url.QueryEscape("bad name"), nil)
	handleGenAgentToken(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法节点名应返回 400，实际 %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/gen_agent_token?name="+url.QueryEscape("香港节点-01"), nil)
	handleGenAgentToken(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("合法节点名应返回 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	tk := strings.TrimSpace(rec.Body.String())
	if len(tk) < 16 {
		t.Fatalf("生成的凭证异常: %q", tk)
	}
	mu.Lock()
	stored := config.AgentTokens["香港节点-01"]
	_, hasTime := config.AgentAddTimes["香港节点-01"]
	mu.Unlock()
	if stored != tk || !hasTime {
		t.Fatalf("凭证未持久化到配置: stored=%q hasTime=%v", stored, hasTime)
	}
}

func TestTestTelegramRequiresConfig(t *testing.T) {
	snapshotConfig(t)
	mu.Lock()
	config.TgBotToken = ""
	config.TgChatID = ""
	mu.Unlock()

	rec := postForm(t, handleTestTelegram, url.Values{})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "请先填写") {
		t.Fatalf("未配置时应提示先保存配置，实际 %d: %s", rec.Code, rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/test_tg", nil)
	rec = httptest.NewRecorder()
	handleTestTelegram(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET 应返回 405，实际 %d", rec.Code)
	}
}

func TestBatchRuleRejectsGet(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/batch", nil)
	rec := httptest.NewRecorder()
	handleBatchRule(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("批量接口应拒绝 GET，实际 %d", rec.Code)
	}
}
