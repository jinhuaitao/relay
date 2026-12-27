package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// snapshotAgents 保存并还原全局 agents 表，避免测试间相互影响。
func snapshotAgents(t *testing.T) {
	t.Helper()
	mu.Lock()
	old := agents
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		agents = old
		mu.Unlock()
	})
}

// 主控重启后，配置里留有凭证的节点应恢复为离线节点，而不是从列表中消失。
func TestLoadConfigRestoresKnownAgentsOffline(t *testing.T) {
	newTestDB(t)
	snapshotConfig(t)
	snapshotAgents(t)

	mu.Lock()
	agents = make(map[string]*AgentInfo)
	config.AgentTokens = map[string]string{"Node-01": "tk1"}
	config.AgentAddTimes = map[string]int64{"Node-01": 100, "Node-02": 200}
	saveSettingsNoLock()
	// 清空内存配置，模拟进程重启后从数据库重新加载
	config.AgentTokens = nil
	config.AgentAddTimes = nil
	mu.Unlock()

	loadConfig()

	mu.Lock()
	defer mu.Unlock()
	for _, name := range []string{"Node-01", "Node-02"} {
		a, ok := agents[name]
		if !ok {
			t.Fatalf("节点 %s 未从配置恢复", name)
		}
		if a.IsOnline {
			t.Fatalf("恢复的节点 %s 应为离线状态", name)
		}
	}
}

// 卸载节点必须同时删除节点记录、专属凭证与添加时间，否则重启后又会"复活"。
func TestDeleteAgentRemovesCredentialsAndRecord(t *testing.T) {
	newTestDB(t)
	snapshotConfig(t)
	snapshotAgents(t)

	mu.Lock()
	agents = map[string]*AgentInfo{
		"Node-01": {Name: "Node-01", IsOnline: false},
	}
	config.AgentTokens = map[string]string{"Node-01": "tk1", "Node-02": "tk2"}
	config.AgentAddTimes = map[string]int64{"Node-01": 100, "Node-02": 200}
	saveSettingsNoLock()
	mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/delete_agent?name=Node-01", nil)
	rec := httptest.NewRecorder()
	handleDeleteAgent(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("卸载节点状态码 = %d", rec.Code)
	}

	mu.Lock()
	_, agentExists := agents["Node-01"]
	_, tokenExists := config.AgentTokens["Node-01"]
	_, addTimeExists := config.AgentAddTimes["Node-01"]
	_, otherTokenExists := config.AgentTokens["Node-02"]
	mu.Unlock()
	if agentExists || tokenExists || addTimeExists {
		t.Fatalf("卸载后节点记录或凭证未清理: agent=%v token=%v addTime=%v", agentExists, tokenExists, addTimeExists)
	}
	if !otherTokenExists {
		t.Fatal("卸载节点不应影响其他节点的凭证")
	}

	// 重新加载配置后，已卸载节点不应被恢复
	mu.Lock()
	agents = make(map[string]*AgentInfo)
	config.AgentTokens = nil
	config.AgentAddTimes = nil
	mu.Unlock()
	loadConfig()
	mu.Lock()
	defer mu.Unlock()
	if _, ok := agents["Node-01"]; ok {
		t.Fatal("已卸载节点在重启后不应被恢复")
	}
	if _, ok := agents["Node-02"]; !ok {
		t.Fatal("未卸载节点应保留")
	}
}

// 离线节点仍应出现在节点部署页面，并显示"离线"徽标。
func TestDashboardShowsOfflineAgent(t *testing.T) {
	newTestDB(t)
	snapshotConfig(t)
	snapshotAgents(t)

	mu.Lock()
	agents = map[string]*AgentInfo{
		"Node-Offline": {Name: "Node-Offline", IsOnline: false, Region: "🌍 --"},
	}
	rules = nil
	ruleGroups = nil
	mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handleDashboard(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("仪表盘状态码 = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Node-Offline") {
		t.Fatal("离线节点未出现在节点列表中")
	}
	if !strings.Contains(body, "离线") {
		t.Fatal("离线节点缺少离线状态标识")
	}
}
