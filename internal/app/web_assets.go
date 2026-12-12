// web_assets.go — 前端资源（编译期用 go:embed 内嵌进二进制）
//
// 模板与静态文件位于 internal/app/web/，修改后重新编译即可生效；
// 对外仍是单文件二进制部署，运行时不依赖任何外部文件。

package app

import "embed"

//go:embed web/setup.html
var setupHtml string

//go:embed web/login.html
var loginHtml string

//go:embed web/dashboard.html
var dashboardHtml string

//go:embed web/manifest.json
var manifestJSON string

//go:embed web/sw.js
var serviceWorkerJS string

// 图标资源整目录内嵌（PNG / ICO / SVG），由 web_pwa.go 统一对外提供。
// 新增图标时直接放进 web/icons/ 即可，重新编译后生效。
//
//go:embed web/icons
var iconsFS embed.FS

// 第三方前端依赖（Chart.js / Remixicon）随二进制内嵌。
// 过去这些资源来自公共 CDN：CDN 被投毒或不可达会直接影响面板渲染，
// 且无法加 SRI（jsdelivr 的 chart.js 默认指向 latest，哈希不稳定）。
// 内嵌后运行期完全不依赖任何外部静态资源，离线环境也能完整渲染。
//
//go:embed web/static
var staticFS embed.FS
