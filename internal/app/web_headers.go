// web_headers.go — 统一的 HTTP 安全响应头
//
// 面板等同于全网节点的执行权（可以下发 uninstall 让节点自毁、可以让节点
// 监听任意端口），因此必须显式关闭"被第三方页面嵌套"与"内容类型嗅探"这类
// 低成本攻击面。这里对**所有**经 webHandler 的响应统一加头，避免某个
// 新增 handler 忘记设置而留下缺口。

package app

import "net/http"

// contentSecurityPolicy 说明各条指令的取舍：
//   - script-src 必须保留 'unsafe-inline'：仪表盘有内联脚本与内联事件处理器，
//     改成 nonce 需要重写全部模板，收益不足以覆盖风险。
//     但外部脚本已全部内嵌（见 web_static.go），不再放行任何第三方脚本域。
//   - style-src / font-src 放行 Google Fonts：字体是纯装饰资源，失败会优雅降级。
//   - connect-src 需要 ws:/wss:：仪表盘用同源 WebSocket 做实时推送。
//   - frame-ancestors 'none' 与 X-Frame-Options: DENY 互为兜底，
//     防止点击劫持（"删除规则""卸载节点"都是一键生效的高危操作）。
const contentSecurityPolicy = "default-src 'self'; " +
	"script-src 'self' 'unsafe-inline'; " +
	"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
	"font-src 'self' data: https://fonts.gstatic.com; " +
	"img-src 'self' data: blob:; " +
	"connect-src 'self' ws: wss:; " +
	"object-src 'none'; " +
	"base-uri 'self'; " +
	"form-action 'self'; " +
	"frame-ancestors 'none'"

// securityHeaders 包装整个面板 mux。
// HSTS 仅在确认走 TLS 时下发：明文 HTTP 阶段发 HSTS 会把用户锁在无法访问的状态。
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		if isMasterTLS || r.Header.Get("X-Forwarded-Proto") == "https" {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}
