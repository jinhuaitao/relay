package app

import (
	"context"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

func TestValidateEntryPort(t *testing.T) {
	used := map[string]bool{
		endpointKey("nodeA", "10000"): true,
		endpointKey("nodeB", "10000"): true,
	}

	cases := []struct {
		name    string
		agent   string
		port    string
		wantErr bool
		want    string
	}{
		{"合法端口", "nodeA", "12345", false, "12345"},
		{"首尾空白被裁剪", "nodeA", "  12345  ", false, "12345"},
		{"同节点端口冲突", "nodeA", "10000", true, ""},
		{"不同节点同端口允许", "nodeC", "10000", false, "10000"},
		{"空端口", "nodeA", "", true, ""},
		{"非数字", "nodeA", "abc", true, ""},
		{"端口为 0", "nodeA", "0", true, ""},
		{"端口越界", "nodeA", "70000", true, ""},
		{"负数", "nodeA", "-1", true, ""},
		{"缺少节点名", "", "12345", true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := validateEntryPort(c.agent, c.port, used)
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
				t.Fatalf("端口规范化结果 = %q, 期望 %q", got, c.want)
			}
		})
	}
}

func TestProbeTargetAllowed(t *testing.T) {
	allowed := []string{"1.1.1.1", "8.8.8.8", "2001:4860:4860::8888", "[2606:4700::1111]"}
	blocked := []string{
		"127.0.0.1", "::1", "10.1.2.3", "192.168.1.1", "172.16.0.1",
		"169.254.1.1", "fe80::1", "100.64.0.1", "0.0.0.0", "224.0.0.1",
		"", "not-an-ip",
	}
	for _, ip := range allowed {
		if !probeTargetAllowed(ip) {
			t.Errorf("公网地址 %q 应当允许探测", ip)
		}
	}
	for _, ip := range blocked {
		if probeTargetAllowed(ip) {
			t.Errorf("非公网地址 %q 不应允许探测（SSRF 面）", ip)
		}
	}
}

func TestPickBridgePortAvoidsExtra(t *testing.T) {
	// 清空规则表，保证随机端口不会被已有规则挤走
	saved := rules
	rules = nil
	t.Cleanup(func() { rules = saved })

	const reserved = "20000"
	for i := 0; i < 200; i++ {
		if got := pickBridgePortNoLock(reserved); got == reserved {
			t.Fatalf("桥端口分配忽略了保留端口 %s", reserved)
		}
	}
}

func TestRuleLimiterSharedPerTask(t *testing.T) {
	tid := "test-limiter-" + t.Name()
	t.Cleanup(func() { ruleLimiters.Delete(tid) })

	if l := loadRuleLimiter(tid); l != nil {
		t.Fatal("未设置限速时不应存在限速器")
	}

	setRuleLimiter(tid, 1024)
	a, b := loadRuleLimiter(tid), loadRuleLimiter(tid)
	if a == nil || b == nil {
		t.Fatal("设置限速后应能取到限速器")
	}
	if a != b {
		t.Fatal("同一规则必须共享同一个令牌桶，否则限速退化为每连接限速")
	}

	setRuleLimiter(tid, 0)
	if l := loadRuleLimiter(tid); l != nil {
		t.Fatal("清除限速后不应残留限速器")
	}
}

// waitTokens 必须在 n > Burst 时分段申请，而不是让 WaitN 直接报错。
func TestWaitTokensSplitsAboveBurst(t *testing.T) {
	// 速率足够高，等待时间可忽略；burst 故意设得很小以触发分段
	lim := rate.NewLimiter(rate.Limit(1e9), 1024)
	if err := waitTokens(context.Background(), lim, 5000); err != nil {
		t.Fatalf("超出 burst 的申请应当分段完成，实际报错: %v", err)
	}

	// 取消应当立刻中断等待。
	// 新建的令牌桶是满的，先请求 2×burst：第一段立即通过，第二段才开始等待。
	lim2 := rate.NewLimiter(rate.Limit(1), 1024)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- waitTokens(ctx, lim2, 2048) }()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("期望 context.Canceled，实际 %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("取消后等待未中断")
	}
}

func TestRecentLogsCachedReturnsCopy(t *testing.T) {
	// 无数据库时不应 panic，且返回值可安全遍历
	for range recentLogsCached(15) {
	}
	invalidateLogCache()
}
