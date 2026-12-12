// proxy.go — 转发内核：监听、负载均衡选路、TCP/UDP 双向复制与限速
//
// 由原单文件 main.go（AppVersion v3.3.6）按职责拆分而来，
// 代码逻辑、执行顺序与对外行为完全未改动（同一 package main）。

package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

type IpTracker struct {
	mu    sync.Mutex
	refs  map[string]int
	count *int64
}

// --- 规则级共享限速 ---
//
// 旧实现把 rate.Limiter 建在 copyCount 内部，而每个 TCP 连接会起两个 copyCount
// （Tx / Rx 各一个），于是面板上填的 SpeedLimit 实际是"每连接、每方向"各一份：
// 单连接双向最高 2×，N 个并发连接最高 2N×。这与"最高带宽峰值限速"的产品语义不符。
//
// 现在改为每规则一个令牌桶，所有连接、两个方向、以及 UDP 报文共用同一份额度。
var ruleLimiters sync.Map // tid -> *rate.Limiter

// limiterBurst 是令牌桶的突发容量。取 TCP 复制缓冲大小：
// 既能吸收一次完整缓冲区的突发，又不会让低速规则出现长时间静默。
const limiterBurst = CopyBufferSize

// setRuleLimiter 为规则安装（或清除）限速器。
// bytesPerSec <= 0 表示不限速，直接删除条目避免规则删除后残留。
func setRuleLimiter(tid string, bytesPerSec int64) {
	if bytesPerSec > 0 {
		ruleLimiters.Store(tid, rate.NewLimiter(rate.Limit(bytesPerSec), limiterBurst))
		return
	}
	ruleLimiters.Delete(tid)
}

// loadRuleLimiter 取出规则共享的限速器，未配置限速时返回 nil。
func loadRuleLimiter(tid string) *rate.Limiter {
	if v, ok := ruleLimiters.Load(tid); ok {
		return v.(*rate.Limiter)
	}
	return nil
}

// waitTokens 按令牌桶的 burst 上限分段申请令牌。
// rate.Limiter.WaitN 在 n > Burst 时会直接返回错误，而 UDP 单包可达 64KB
// （大于 TCP 的 32KB burst），因此不能直接调用 WaitN。
func waitTokens(ctx context.Context, l *rate.Limiter, n int) error {
	burst := l.Burst()
	if burst <= 0 {
		return nil
	}
	for n > 0 {
		chunk := n
		if chunk > burst {
			chunk = burst
		}
		if err := l.WaitN(ctx, chunk); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

func (t *IpTracker) Add(addr string) {
	host, _, _ := net.SplitHostPort(addr)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refs[host]++
	if t.refs[host] == 1 {
		atomic.AddInt64(t.count, 1)
	}
}

func (t *IpTracker) Remove(addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if count, exists := t.refs[host]; !exists || count <= 0 {
		return
	}

	t.refs[host]--

	if t.refs[host] <= 0 {
		delete(t.refs, host)
		if atomic.LoadInt64(t.count) > 0 {
			atomic.AddInt64(t.count, -1)
		}
	}
}

// startProxy 启动一条规则在本节点上的监听。
//
// 监听器改为**同步创建**：端口被占用、无权限、地址非法这类失败必须能被调用方
// 感知并回报主控。旧实现把 net.Listen 放在 goroutine 里，失败时直接 return，
// 表现为"面板显示运行中、实际没有任何监听"，运维极难定位。
func startProxy(t ForwardTask) error {
	ctx, cancel := context.WithCancel(context.Background())
	var closers []func()
	var l sync.Mutex
	activeConns := make(map[net.Conn]struct{})
	closed := false
	closeAll := func() {
		l.Lock()
		defer l.Unlock()
		if closed {
			return
		}
		closed = true
		cancel() // Stop TCP pumps even when both are waiting on a rate limiter.
		for _, f := range closers {
			f()
		}
		for c := range activeConns {
			c.Close()
		}
	}
	runningListeners.Store(t.ID, closeAll)

	// 规则级共享限速器：本规则所有连接/方向共用一份额度
	setRuleLimiter(t.ID, t.SpeedLimit)

	v, ok := agentUserCounts.Load(t.ID)
	if !ok {
		var zero int64
		v, _ = agentUserCounts.LoadOrStore(t.ID, &zero)
	}
	userCountPtr := v.(*int64)
	ipTracker := &IpTracker{refs: make(map[string]int), count: userCountPtr}

	// 先同步建监听，失败立即返回错误
	var tcpLn net.Listener
	if t.Protocol == "tcp" || t.Protocol == "both" {
		ln, err := net.Listen("tcp", t.Listen)
		if err != nil {
			setRuleLimiter(t.ID, 0)
			runningListeners.Delete(t.ID)
			return fmt.Errorf("TCP 监听 %s 失败: %w", t.Listen, err)
		}
		tcpLn = ln
		l.Lock()
		closers = append(closers, func() { ln.Close() })
		l.Unlock()
	}
	var udpLn *net.UDPConn
	if t.Protocol == "udp" || t.Protocol == "both" {
		addr, rerr := net.ResolveUDPAddr("udp", t.Listen)
		if rerr != nil {
			if tcpLn != nil {
				tcpLn.Close()
			}
			setRuleLimiter(t.ID, 0)
			runningListeners.Delete(t.ID)
			return fmt.Errorf("UDP 地址解析 %s 失败: %w", t.Listen, rerr)
		}
		ln, err := net.ListenUDP("udp", addr)
		if err != nil {
			if tcpLn != nil {
				tcpLn.Close()
			}
			setRuleLimiter(t.ID, 0)
			runningListeners.Delete(t.ID)
			return fmt.Errorf("UDP 监听 %s 失败: %w", t.Listen, err)
		}
		udpLn = ln
		l.Lock()
		closers = append(closers, func() { ln.Close() })
		l.Unlock()
	}
	if tcpLn == nil && udpLn == nil {
		setRuleLimiter(t.ID, 0)
		runningListeners.Delete(t.ID)
		return fmt.Errorf("未知协议 %q（仅支持 tcp / udp / both）", t.Protocol)
	}

	if tcpLn != nil {
		go func(ln net.Listener) {
			for {
				c, e := ln.Accept()
				if e != nil {
					break
				}
				l.Lock()
				if closed {
					c.Close()
					l.Unlock()
					continue
				}
				activeConns[c] = struct{}{}
				l.Unlock()
				ipTracker.Add(c.RemoteAddr().String())
				go func(conn net.Conn) {
					pipeTCP(ctx, conn, t.ID, t.LBStrategy)
					l.Lock()
					delete(activeConns, conn)
					l.Unlock()
					ipTracker.Remove(conn.RemoteAddr().String())
				}(c)
			}
		}(tcpLn)
	}
	if udpLn != nil {
		// stop 信号随 closeAll 下发，确保会话清理协程随规则删除退出，不再泄漏
		udpStop := make(chan struct{})
		l.Lock()
		closers = append(closers, func() { close(udpStop) })
		l.Unlock()
		go handleUDP(udpLn, t.ID, ipTracker, t.LBStrategy, udpStop)
	}
	return nil
}

// selectTarget 按策略从 targets 中选一个目标（不排除任何候选）。
func selectTarget(tid string, targets []string, strategy string) string {
	return selectTargetExcluding(tid, targets, strategy, nil)
}

// selectTargetExcluding 与 selectTarget 相同，但会跳过 exclude 中的目标。
// 拨号失败重试时用它把已失败的目标剔除，避免反复撞同一个坏节点。
func selectTargetExcluding(tid string, targets []string, strategy string, exclude map[string]bool) string {
	var valid []string
	var latencies []int64

	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" || (exclude != nil && exclude[t]) {
			continue
		}
		if v, ok := targetHealthMap.Load(t); ok {
			lat := v.(int64)
			if lat >= 0 {
				valid = append(valid, t)
				latencies = append(latencies, lat)
			}
		}
	}

	// 健康表里没有任何可用目标（首次下发尚未探测，或全部故障）时回退到未探测的
	// 全量候选。这里必须写回 trim 后的值：原实现直接回退原始 targets，
	// 带空格的 target 会一路传到 dial 导致必然失败。
	if len(valid) == 0 {
		for _, t := range targets {
			t = strings.TrimSpace(t)
			if t == "" || (exclude != nil && exclude[t]) {
				continue
			}
			valid = append(valid, t)
		}
		latencies = make([]int64, len(valid))
	}

	// 目标全部为空（规则未配置 target，或全部已被排除），返回空串让调用方放弃
	if len(valid) == 0 {
		return ""
	}

	if len(valid) == 1 {
		return valid[0]
	}

	switch strategy {
	case "rr":
		v, _ := rrCounters.LoadOrStore(tid, new(uint64))
		c := v.(*uint64)
		idx := atomic.AddUint64(c, 1) % uint64(len(valid))
		return valid[idx]

	case "least_conn":
		var best string
		var minConn int64 = -1
		for _, t := range valid {
			v, _ := connCounters.LoadOrStore(t, new(int64))
			c := atomic.LoadInt64(v.(*int64))
			if minConn == -1 || c < minConn {
				minConn = c
				best = t
			}
		}
		if best == "" {
			best = valid[0]
		}
		return best

	case "fastest":
		var best string
		var minLat int64 = -1
		for i, t := range valid {
			lat := latencies[i]
			if minLat == -1 || lat < minLat {
				minLat = lat
				best = t
			}
		}
		if best == "" {
			best = valid[0]
		}
		return best

	default:
		// math/rand 的顶层函数在 Go 1.20+ 自动随机播种且并发安全，
		// 单次开销约 18ns，远低于 crypto/rand + big.Int 的约 380ns。
		return valid[rand.Intn(len(valid))]
	}
}

// consumeQuota 在转发字节后扣减剩余流量额度，耗尽即关闭该任务的监听
// （节点侧硬熔断）。与主控的推送式熔断互为兜底，消除上报周期内的超额流量。
func consumeQuota(tid string, n int64) {
	v, ok := taskRemaining.Load(tid)
	if !ok {
		return
	}
	if atomic.AddInt64(v.(*int64), -n) <= 0 {
		if closeFunc, ok := runningListeners.Load(tid); ok {
			closeFunc.(func())()
		}
	}
}

func pipeTCP(ctx context.Context, src net.Conn, tid string, strategy string) {
	defer src.Close()

	var targetStr string
	if v, ok := activeTargets.Load(tid); ok {
		targetStr = v.(string)
	} else {
		return
	}

	allTargets := strings.Split(targetStr, ",")

	dst, connCtr, err := dialWithFailover(ctx, tid, allTargets, strategy)
	if err != nil {
		return
	}
	// 与旧实现保持同一释放顺序：先关连接，再归还连接计数
	defer atomic.AddInt64(connCtr, -1)
	defer dst.Close()

	v, ok := agentTraffic.Load(tid)
	if !ok {
		return
	}
	relayTCPPair(ctx, src, dst, v.(*TrafficCounter), tid, tcpHalfCloseIdle)
}

// maxDialAttempts 是一次新建连接最多尝试的后端个数上限。
// 实际次数取 min(候选数, 上限)：候选只有 1 个时不做无意义的重复拨号，
// 多目标容灾时也不会因为上限太小而放弃仍然健康的后端。
const maxDialAttempts = 3

var errNoTarget = errors.New("无可用目标")

// dialWithFailover 按策略选路并建立连接。失败时立即把该目标标记为不可用、
// 从候选里剔除后换下一个重试，避免单个后端故障直接丢弃客户端连接。
// 原实现只拨一次，失败即断，容灾粒度只能等下一个新连接。
func dialWithFailover(ctx context.Context, tid string, targets []string, strategy string) (net.Conn, *int64, error) {
	tried := make(map[string]bool)
	dialer := net.Dialer{Timeout: 2 * time.Second}
	var lastErr error

	attempts := len(targets)
	if attempts > maxDialAttempts {
		attempts = maxDialAttempts
	}
	for i := 0; i < attempts; i++ {
		best := selectTargetExcluding(tid, targets, strategy, tried)
		if best == "" {
			break
		}
		tried[best] = true

		vConn, _ := connCounters.LoadOrStore(best, new(int64))
		ctr := vConn.(*int64)
		atomic.AddInt64(ctr, 1)

		conn, err := dialer.DialContext(ctx, "tcp", best)
		if err == nil {
			return conn, ctr, nil
		}

		// 失败立刻归还计数，并标记不健康：下一轮选路会跳过它，
		// 主控面板也能在一个上报周期内看到该目标转为异常。
		atomic.AddInt64(ctr, -1)
		targetHealthMap.Store(best, int64(-1))
		lastErr = err
	}

	if lastErr == nil {
		lastErr = errNoTarget
	}
	return nil, nil, lastErr
}

const tcpHalfCloseIdle = 2 * time.Minute

// Propagate a clean EOF as a FIN without closing the still-writable socket.
// Only half-closed connections have a forwarding idle deadline.
func relayTCPPair(ctx context.Context, src, dst net.Conn, cnt *TrafficCounter, tid string, halfCloseIdle time.Duration) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// 每规则一个共享令牌桶：两个方向、所有连接共用同一份额度
	limiter := loadRuleLimiter(tid)

	finished := make(chan bool, 2)
	progress := make(chan struct{}, 1)
	var draining atomic.Bool
	touch := func() {
		if draining.Load() {
			select {
			case progress <- struct{}{}:
			default:
			}
		}
	}
	pump := func(to, from net.Conn, count *int64) {
		clean := false
		if copyCount(ctx, to, from, count, limiter, tid, touch) == nil {
			if writer, ok := to.(interface{ CloseWrite() error }); ok {
				clean = writer.CloseWrite() == nil
			}
		}
		finished <- clean
	}
	go pump(dst, src, &cnt.Tx)
	go pump(src, dst, &cnt.Rx)

	pending := 2
	var timer *time.Timer
	// 定时器在函数出口统一停止：绝不能在 for 循环体内 defer，
	// 否则每轮都会往 defer 链上追加一条，直到函数返回才执行。
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	var idle <-chan time.Time
drain:
	for {
		select {
		case clean := <-finished:
			pending--
			if pending == 0 {
				return
			}
			if !clean {
				break drain
			}
			if timer == nil {
				timer = time.NewTimer(halfCloseIdle)
			} else {
				timer.Reset(halfCloseIdle)
			}
			idle = timer.C
			draining.Store(true)
		case <-progress:
			if timer != nil {
				timer.Reset(halfCloseIdle)
			}
		case <-idle:
			// Prefer a write already queued when the idle timer fired.
			select {
			case <-progress:
				timer.Reset(halfCloseIdle)
			default:
				break drain
			}
		case <-ctx.Done():
			break drain
		}
	}

	// Abort socket I/O and limiter waits before releasing connection counters.
	cancel()
	src.Close()
	dst.Close()
	for range pending {
		<-finished
	}
}

func handleUDP(ln *net.UDPConn, tid string, tracker *IpTracker, strategy string, stop <-chan struct{}) {
	udpSessions := &sync.Map{}
	v, ok := agentTraffic.Load(tid)
	if !ok {
		return
	}
	cnt := v.(*TrafficCounter)
	// 规则级限速同样约束 UDP：旧实现完全没有对 UDP 应用 SpeedLimit
	limiter := loadRuleLimiter(tid)

	// 限速等待需要一个可取消的 ctx：规则被删除时 stop 会关闭，
	// 否则低速规则（如 1KB/s）的读循环会在令牌等待里滞留数十秒才退出。
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				now := time.Now()
				udpSessions.Range(func(key, value interface{}) bool {
					s := value.(*udpSession)
					if now.Sub(s.lastActive) > 45*time.Second {
						s.conn.Close()
						udpSessions.Delete(key)
						tracker.Remove(key.(string))
					}
					return true
				})
			}
		}
	}()

	// 每个数据包从池中借还缓冲，避免长期独占导致池失效
	for {
		bufPtr := udpBufPool.Get().(*[]byte)
		buf := *bufPtr
		n, srcAddr, err := ln.ReadFromUDP(buf)
		if err != nil {
			udpBufPool.Put(bufPtr)
			break
		}
		// 等待令牌会短暂阻塞读循环，未取走的报文由内核 socket 缓冲承接，
		// 队列写满后内核丢包——这正是限速规则应当表现出的行为。
		if limiter != nil {
			if werr := waitTokens(ctx, limiter, n); werr != nil {
				udpBufPool.Put(bufPtr)
				continue
			}
		}
		atomic.AddInt64(&cnt.Tx, int64(n))
		consumeQuota(tid, int64(n))
		sAddr := srcAddr.String()
		val, ok := udpSessions.Load(sAddr)
		if ok {
			s := val.(*udpSession)
			s.lastActive = time.Now()
			s.conn.Write(buf[:n])
			udpBufPool.Put(bufPtr)
		} else {
			var currentTargetStr string
			if v, ok := activeTargets.Load(tid); ok {
				currentTargetStr = v.(string)
			} else {
				udpBufPool.Put(bufPtr)
				continue
			}
			targets := strings.Split(currentTargetStr, ",")
			bestTarget := selectTarget(tid, targets, strategy)
			if bestTarget == "" {
				udpBufPool.Put(bufPtr)
				continue
			}

			vConn, _ := connCounters.LoadOrStore(bestTarget, new(int64))
			atomic.AddInt64(vConn.(*int64), 1)

			dstAddr, _ := net.ResolveUDPAddr("udp", bestTarget)
			newConn, err := net.DialUDP("udp", nil, dstAddr)
			if err != nil {
				atomic.AddInt64(vConn.(*int64), -1)
				udpBufPool.Put(bufPtr)
				continue
			}
			s := &udpSession{conn: newConn, lastActive: time.Now()}
			udpSessions.Store(sAddr, s)
			tracker.Add(sAddr)
			newConn.Write(buf[:n])
			udpBufPool.Put(bufPtr)
			go func(c *net.UDPConn, sa *net.UDPAddr, k string, bt string) {
				bPtr := udpBufPool.Get().(*[]byte)
				defer udpBufPool.Put(bPtr)
				b := *bPtr
				for {
					c.SetReadDeadline(time.Now().Add(65 * time.Second))
					m, _, e := c.ReadFromUDP(b)
					if e != nil {
						c.Close()
						udpSessions.Delete(k)
						tracker.Remove(k)
						atomic.AddInt64(vConn.(*int64), -1)
						break
					}
					// 回程方向同样计入规则级限速额度
					if limiter != nil {
						if werr := waitTokens(ctx, limiter, m); werr != nil {
							continue
						}
					}
					ln.WriteToUDP(b[:m], sa)
					atomic.AddInt64(&cnt.Rx, int64(m))
					consumeQuota(tid, int64(m))
				}
			}(newConn, srcAddr, sAddr, bestTarget)
		}
	}
}

// copyCount returns nil only on a clean read EOF.
func copyCount(ctx context.Context, dst io.Writer, src io.Reader, c *int64, limiter *rate.Limiter, tid string, progress func()) error {
	bufPtr := bufPool.Get().(*[]byte)
	defer bufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		nr, err := src.Read(buf)
		if nr > 0 {
			// 规则级令牌桶：平滑消费令牌，替代粗暴的 time.Sleep。
			// limiter 由调用方按 tid 共享，因此这里是"整条规则"的总带宽上限。
			if limiter != nil {
				if waitErr := waitTokens(ctx, limiter, nr); waitErr != nil {
					return waitErr
				}
			}

			// 必须写完整个切片：dst.Write 允许短写，未补齐会截断转发流
			toWrite := buf[0:nr]
			for len(toWrite) > 0 {
				nw, werr := dst.Write(toWrite)
				if nw > 0 {
					atomic.AddInt64(c, int64(nw))
					consumeQuota(tid, int64(nw))
					toWrite = toWrite[nw:]
					progress()
				}
				if werr != nil {
					return werr
				}
				if nw == 0 {
					return io.ErrShortWrite
				}
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
