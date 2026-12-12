// web_static.go — 内嵌的第三方前端静态资源服务
//
// 资源位于 internal/app/web/static/，编译期经 go:embed 打进二进制：
//
//	chart.umd.js       Chart.js 4.4.1（MIT）
//	remixicon.css      Remix Icon 3.5.0 样式表（Apache-2.0）
//	remixicon.woff2    图标字体（现代浏览器）
//	remixicon.woff     图标字体（旧浏览器回退）
//
// 改为内嵌后，面板不再向 cdn.jsdelivr.net 发起任何请求：
// 既消除了 CDN 不可达导致的图表/图标全丢，也消除了第三方脚本被替换的风险。

package app

import (
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
)

const (
	staticRootDir = "web/static"
	// 文件名固定、内容随版本编译进二进制，给一周缓存即可；
	// 升级后最迟一周内自动换新（与图标策略一致）。
	staticCacheCTL = "public, max-age=604800"
)

// staticDir 是 staticRootDir 的只读视图。
var staticDir = func() fs.FS {
	sub, err := fs.Sub(staticFS, staticRootDir)
	if err != nil {
		return staticFS
	}
	return sub
}()

// staticMIME 显式声明 MIME：woff2/woff 在部分环境的 mime 表里缺失，
// 缺失时会被当成 octet-stream，字体可能被浏览器拒绝加载。
var staticMIME = map[string]string{
	".js":    "application/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".woff2": "font/woff2",
	".woff":  "font/woff",
	".map":   "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
}

// handleStatic 服务 /static/* 下的内嵌资源。
func handleStatic(w http.ResponseWriter, r *http.Request) {
	// path.Clean 消解 ".." 之类的路径穿越；内嵌 FS 本身也只读且有根，
	// 双重保险后不可能读到 web/static 之外的文件。
	name := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/static/"))[1:]
	if name == "" || strings.Contains(name, "/") {
		http.NotFound(w, r)
		return
	}

	data, err := fs.ReadFile(staticDir, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	ct, ok := staticMIME[strings.ToLower(path.Ext(name))]
	if !ok {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", staticCacheCTL)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Write(data)
}
