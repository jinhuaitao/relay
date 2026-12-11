package app

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

// closedPort 返回一个当前无人监听的本机地址，用于制造拨号失败。
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("无法申请临时端口: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// openPort 启动一个真实监听并返回其地址，用于模拟健康后端。
func openPort(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("无法启动测试监听: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func TestDialWithFailoverRetriesNextTarget(t *testing.T) {
	goodAddr, closeGood := openPort(t)
	defer closeGood()
	badAddr := closedPort(t)

	tid := "failover-ok"
	// rr 首次自增后取模，2 个候选时先选下标 1；把坏目标放在第 2 位，
	// 保证第一次选路必定命中它，从而真正走到重试分支。
	targets := []string{goodAddr, badAddr}
	defer func() {
		targetHealthMap.Delete(goodAddr)
		targetHealthMap.Delete(badAddr)
		connCounters.Delete(goodAddr)
		connCounters.Delete(badAddr)
		rrCounters.Delete(tid)
	}()

	conn, ctr, err := dialWithFailover(context.Background(), tid, targets, "rr")
	if err != nil {
		t.Fatalf("重试后应连上健康目标，却失败: %v", err)
	}
	defer conn.Close()
	defer atomic.AddInt64(ctr, -1)

	if v, ok := targetHealthMap.Load(badAddr); !ok || v.(int64) != -1 {
		t.Errorf("失败目标应被标记为 -1，实际 %v（存在=%v）", v, ok)
	}
	if v, ok := connCounters.Load(goodAddr); !ok || v.(*int64) != ctr {
		t.Errorf("返回的计数器应属于健康目标 %s", goodAddr)
	}
	if got := atomic.LoadInt64(ctr); got != 1 {
		t.Errorf("健康目标的连接计数应为 1，实际 %d", got)
	}
	if v, ok := connCounters.Load(badAddr); ok && atomic.LoadInt64(v.(*int64)) != 0 {
		t.Errorf("失败目标的连接计数应归还为 0，实际 %d", atomic.LoadInt64(v.(*int64)))
	}
}

func TestDialWithFailoverAllFailReleasesCounters(t *testing.T) {
	bad1 := closedPort(t)
	bad2 := closedPort(t)
	tid := "failover-all-bad"
	targets := []string{bad1, bad2}
	defer func() {
		for _, a := range targets {
			targetHealthMap.Delete(a)
			connCounters.Delete(a)
		}
		rrCounters.Delete(tid)
	}()

	conn, ctr, err := dialWithFailover(context.Background(), tid, targets, "rr")
	if err == nil {
		conn.Close()
		t.Fatalf("全部目标不可用时必须返回错误")
	}
	if conn != nil || ctr != nil {
		t.Errorf("失败时不应返回连接与计数器")
	}
	for _, a := range targets {
		if v, ok := connCounters.Load(a); ok && atomic.LoadInt64(v.(*int64)) != 0 {
			t.Errorf("目标 %s 的连接计数未归还: %d", a, atomic.LoadInt64(v.(*int64)))
		}
	}
}

func TestSelectTargetExcludingSkipsTried(t *testing.T) {
	a, b := "10.0.0.1:80", "10.0.0.2:80"
	targetHealthMap.Store(a, int64(5))
	targetHealthMap.Store(b, int64(6))
	defer func() {
		targetHealthMap.Delete(a)
		targetHealthMap.Delete(b)
		rrCounters.Delete("exclude-test")
	}()

	exclude := map[string]bool{a: true}
	for i := 0; i < 10; i++ {
		if got := selectTargetExcluding("exclude-test", []string{a, b}, "rr", exclude); got != b {
			t.Fatalf("被排除的目标仍被选中: %q", got)
		}
	}

	exclude[b] = true
	if got := selectTargetExcluding("exclude-test", []string{a, b}, "rr", exclude); got != "" {
		t.Errorf("全部被排除时应返回空串，实际 %q", got)
	}
}

// 回归：fallback 分支曾直接回退原始 targets，带空格的目标会一路传到 dial。
func TestSelectTargetFallbackTrimsWhitespace(t *testing.T) {
	a, b := "10.0.0.9:80", "10.0.0.8:80"
	defer func() {
		targetHealthMap.Delete(a)
		targetHealthMap.Delete(b)
		rrCounters.Delete("trim-test")
	}()

	// 健康表为空 → 必然走 fallback 分支
	for i := 0; i < 6; i++ {
		got := selectTarget("trim-test", []string{" " + a + " ", b + "  "}, "rr")
		if got != a && got != b {
			t.Fatalf("fallback 返回了意外目标: %q", got)
		}
		if strings.TrimSpace(got) != got {
			t.Fatalf("fallback 返回了未 trim 的目标: %q", got)
		}
	}
}

// 回归：单目标规则失败后不应无限重试，直接返回 errNoTarget。
func TestDialWithFailoverSingleTargetNoRetry(t *testing.T) {
	bad := closedPort(t)
	tid := "failover-single"
	defer func() {
		targetHealthMap.Delete(bad)
		connCounters.Delete(bad)
		rrCounters.Delete(tid)
	}()

	conn, _, err := dialWithFailover(context.Background(), tid, []string{bad}, "rr")
	if err == nil {
		conn.Close()
		t.Fatal("单目标不可用时应返回错误")
	}
}
