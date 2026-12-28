// utils.go — 通用工具：UUID/Salt/口令散列、客户端 IP、操作日志、版本号比较
//
// 由原单文件 main.go（AppVersion v3.3.6）按职责拆分而来，
// 代码逻辑、执行顺序与对外行为完全未改动（同一 package main）。

package app

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

func generateUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func generateSalt() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func hashPassword(password, salt string) string {
	h := sha256.New()
	h.Write([]byte(salt + password))
	return hex.EncodeToString(h.Sum(nil))
}

func md5Hash(s string) string {
	h := md5.New()
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))
}

// hashPasswordBcrypt 是新口令的唯一散列方式（自适应成本，抗 GPU 爆破）。
func hashPasswordBcrypt(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(b), err
}

// verifyPassword 兼容三代存储格式：bcrypt、加盐 SHA256（salt$hash）、旧版无盐 MD5。
// 后两种仅为存量数据保留，登录成功后由调用方升级为 bcrypt。
func verifyPassword(stored, password string) bool {
	if stored == "" {
		return false
	}
	if strings.HasPrefix(stored, "$2") {
		return bcrypt.CompareHashAndPassword([]byte(stored), []byte(password)) == nil
	}
	parts := strings.Split(stored, "$")
	if len(parts) == 2 {
		return hashPassword(password, parts[0]) == parts[1]
	}
	return md5Hash(password) == stored
}

// cloudflareNets 是 Cloudflare 官方公布的回源网段。
// CF-Connecting-IP 只有在这批网段直连时才可信，否则任何人都能伪造该头
// 绕过登录防爆破封禁、污染审计日志。
var cloudflareNets = func() []*net.IPNet {
	cidrs := []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	}
	var nets []*net.IPNet
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}()

func isCloudflareIP(ip net.IP) bool {
	for _, n := range cloudflareNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// getClientIP 只在可信来源下采纳代理头：
//   - CF-Connecting-IP：仅当 TCP 层对端属于 Cloudflare 官方网段；
//   - X-Forwarded-For：仅当对端是本机/内网（本机反代场景）。
//
// 其余情况一律使用 TCP 层 RemoteAddr，伪造头不再影响封禁与日志。
func getClientIP(r *http.Request) string {
	if r == nil {
		return "System"
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote := net.ParseIP(host)
	if remote != nil {
		if isCloudflareIP(remote) {
			if ip := r.Header.Get("CF-Connecting-IP"); ip != "" && net.ParseIP(ip) != nil {
				return ip
			}
		}
		if remote.IsLoopback() || remote.IsPrivate() {
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				first := strings.TrimSpace(strings.Split(xff, ",")[0])
				if net.ParseIP(first) != nil {
					return first
				}
			}
		}
	}
	return host
}

// isLoopbackRequest 判断请求是否来自本机（127.0.0.0/8 或 ::1）。
// 注意：这里必须只看 TCP 层的 RemoteAddr，不能信任 X-Forwarded-For /
// CF-Connecting-IP —— 那些头可被伪造，用它做"本机"判定等于没有校验。
func isLoopbackRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// cgnatNet 是 RFC 6598 的运营商级 NAT 网段，Go 的 IsPrivate 不覆盖它。
var cgnatNet = func() *net.IPNet {
	_, n, err := net.ParseCIDR("100.64.0.0/10")
	if err != nil {
		return nil
	}
	return n
}()

// probeTargetAllowed 判断主控是否可以主动 Dial 节点自报的地址。
//
// 主控会按节点汇报的 IPv4/IPv6 做入站连通性探测（见 handleAgentConn）。
// 如果不加限制，任何持有合法 token 的节点都能让主控去连接**内网任意地址与端口**，
// 把面板变成一台内网扫描器 / SSRF 跳板。这里只放行公网单播地址：
// 内网、回环、链路本地、CGNAT、组播一律跳过，直接回退到 TCP 层的 RemoteAddr
// （真实来源地址）——既堵住探测面，也不影响正常节点的上线判定。
func probeTargetAllowed(ipStr string) bool {
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(ipStr), "[]"))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if cgnatNet != nil && cgnatNet.Contains(ip) {
		return false
	}
	// 0.0.0.0/8 与 IPv4 广播地址同样不应被探测
	if v4 := ip.To4(); v4 != nil && (v4[0] == 0 || v4.Equal(net.IPv4bcast)) {
		return false
	}
	return true
}

// geoLookupDisabled 允许通过环境变量彻底关闭节点地理位置查询。
//
// 该查询会把节点的公网 IP 发给第三方服务（即使走 HTTPS，仍是第三方）。
// 对隐私敏感或内网隔离的环境，可用 RELAY_DISABLE_GEO=1 关掉，
// 代价只是节点卡片上少一个国旗 Emoji。
func geoLookupDisabled() bool {
	v := strings.TrimSpace(os.Getenv("RELAY_DISABLE_GEO"))
	return v == "1" || strings.EqualFold(v, "true")
}

// --- 最近日志缓存 ---
//
// broadcastLoop 每秒都要把最近 15 条日志推给所有面板。直接查库会让这条
// 1Hz 的推送持续占用唯一的 SQLite 连接（SetMaxOpenConns(1)），与每日流量刷盘、
// 规则落盘互相排队。这里加一层短 TTL 缓存：日志写入时主动失效，保证不陈旧。
const logCacheTTL = 5 * time.Second

func invalidateLogCache() {
	logCacheMu.Lock()
	logCacheTime = time.Time{}
	logCacheMu.Unlock()
}

// recentLogsCached 返回最近 limit 条日志。返回的切片整体替换、从不原地修改，
// 因此并发读取旧切片是安全的。
func recentLogsCached(limit int) []OpLog {
	logCacheMu.Lock()
	defer logCacheMu.Unlock()

	if !logCacheTime.IsZero() && time.Since(logCacheTime) < logCacheTTL {
		return logCache
	}
	if db == nil {
		return logCache
	}

	rows, err := db.Query("SELECT time, ip, COALESCE(category,'') AS category, action, msg FROM logs ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return logCache
	}
	defer rows.Close()

	out := make([]OpLog, 0, limit)
	for rows.Next() {
		var l OpLog
		if rows.Scan(&l.Time, &l.IP, &l.Category, &l.Action, &l.Msg) == nil {
			out = append(out, l)
		}
	}
	logCache = out
	logCacheTime = time.Now()
	return out
}

// enableKeepAlive 在底层 TCP 连接上开启 keepalive 探测。
// 没有它，节点断电或链路黑洞时内核要等默认的十几分钟重传超时才会报错，
// 期间面板会一直把死节点显示为"在线"。
func enableKeepAlive(c net.Conn) {
	if c == nil {
		return
	}
	var tcp *net.TCPConn
	switch v := c.(type) {
	case *net.TCPConn:
		tcp = v
	case *tls.Conn:
		if tc, ok := v.NetConn().(*net.TCPConn); ok {
			tcp = tc
		}
	}
	if tcp == nil {
		return
	}
	_ = tcp.SetKeepAlive(true)
	_ = tcp.SetKeepAlivePeriod(TCPKeepAlive)
}

// categorizeLog 根据操作类型关键字自动推断日志分类，向后兼容无显式分类的调用
func categorizeLog(action string) string {
	switch {
	case strings.Contains(action, "登录") || strings.Contains(action, "登出") || strings.Contains(action, "退出") || strings.Contains(action, "登陆"):
		return "login"
	case strings.Contains(action, "上线") || strings.Contains(action, "下线") || strings.Contains(action, "节点") || strings.Contains(action, "卸载"):
		return "node"
	case strings.Contains(action, "规则") || strings.Contains(action, "流量") || strings.Contains(action, "分组"):
		return "rule"
	case strings.Contains(action, "配置") || strings.Contains(action, "设置"):
		return "config"
	default:
		return "system"
	}
}

func addLog(r *http.Request, action, msg string) {
	ip := getClientIP(r)
	now := time.Now().Format("01-02 15:04:05")
	category := categorizeLog(action)
	if db != nil {
		_, _ = db.Exec("INSERT INTO logs (time, ip, category, action, msg) VALUES (?,?,?,?,?)", now, ip, category, action, msg)
	}
	invalidateLogCache()
}

func addSystemLog(ip, action, msg string) {
	now := time.Now().Format("01-02 15:04:05")
	category := categorizeLog(action)
	if db != nil {
		_, _ = db.Exec("INSERT INTO logs (time, ip, category, action, msg) VALUES (?,?,?,?,?)", now, ip, category, action, msg)
	}
	invalidateLogCache()
}

// compareVersions 语义化版本比较，返回 >0 表示 a 更新、<0 表示 b 更新、0 表示相等
func compareVersions(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(strings.SplitN(pa[i], "-", 2)[0])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(strings.SplitN(pb[i], "-", 2)[0])
		}
		if x > y {
			return 1
		}
		if x < y {
			return -1
		}
	}
	return 0
}

func formatBytes(b int64) string {
	const u = 1024
	if b < u {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(u), 0
	for n := b / u; n >= u; n /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// maxAgentNameRunes 节点名称长度上限（与前端输入框限制保持一致）。
const maxAgentNameRunes = 32

// validateAgentName 校验节点名称：非空、不超过 32 个字符，且不能包含空白、
// 控制字符或 Shell 元字符。节点名称会被拼进一键安装命令（双引号包裹），
// 放行引号/分号/反引号等字符会造成命令注入或参数错乱。
func validateAgentName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("节点名称不能为空")
	}
	if utf8.RuneCountInString(name) > maxAgentNameRunes {
		return "", fmt.Errorf("节点名称最多 %d 个字符", maxAgentNameRunes)
	}
	for _, r := range name {
		if unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("\"'`$;&|<>/\\", r) {
			return "", fmt.Errorf("节点名称不能包含空白、引号或 Shell 特殊字符")
		}
	}
	return name, nil
}

// formatRelativeTime 把 Unix 秒时间戳格式化为「x 分钟前 / x 小时前 / x 天前」。
// 0 或未来时间返回空串，由模板决定不渲染。
func formatRelativeTime(unix int64) string {
	if unix <= 0 {
		return ""
	}
	d := time.Since(time.Unix(unix, 0))
	if d < 0 {
		return "刚刚"
	}
	switch {
	case d < time.Minute:
		return "刚刚"
	case d < time.Hour:
		return fmt.Sprintf("%d 分钟前", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d 小时前", int(d.Hours()))
	default:
		return fmt.Sprintf("%d 天前", int(d.Hours()/24))
	}
}
