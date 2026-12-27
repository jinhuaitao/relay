# 项目结构说明

GoRelay Pro 的全部实现位于 `internal/app`（单一 `package app`），按文件名前缀分层。
仓库根目录的 `main.go` 仅调用 `app.Main()`，`internal/` 保证实现包不被外部模块导入。

## 分层与职责

| 前缀 | 文件 | 职责 |
|------|------|------|
| `core_` | `core_consts.go` | 版本、端口、缓冲尺寸等常量；TCP/UDP 缓冲池 |
| | `core_types.go` | 规则、节点、控制消息、报表等数据结构；Agent 连接写串行化 |
| | `core_globals.go` | 进程级全局状态（DB 句柄、配置、运行时表、会话） |
| | `core_db.go` | SQLite 建表、WAL 参数、增量迁移 |
| | `core_config.go` | 配置加载/持久化（单行 upsert + 流量列增量刷新）、日志清理、已知节点加载与持久化、过期会话回收 |
| | `core_utils.go` | UUID/盐/bcrypt 口令、可信代理客户端 IP、操作日志、版本比较 |
| | `core_sysinfo.go` | Linux /proc CPU/内存/磁盘采集 |
| `master_` | `master_core.go` | 主控：autocert TLS、监听、Agent 认证与生命周期、统计/健康处理、WebSocket 广播、路由注册 |
| `node_` | `node_agent.go` | Agent：重连循环、心跳、目标健康探测、任务差量更新、流量硬熔断额度 |
| | `node_proxy.go` | 转发内核：TCP/UDP 监听、4 种负载均衡选路、令牌桶限速、额度扣减 |
| `web_` | `web_auth.go` | 登录限速、会话中间件、CSRF/同源校验、GitHub OAuth（state）、2FA |
| | `web_page.go` | 仪表盘模板渲染 |
| | `web_rule.go` | 规则增删改查、启停、批量操作、桥端口分配、入口端口校验 |
| | `web_group.go` | 规则分组：名称规范化与保留名校验、分组表持久化、新建/重命名/删除接口 |
| | `web_settings.go` | 系统设置、数据库快照导出/校验恢复、日志与规则导入导出 |
| | `web_headers.go` | 统一安全响应头（CSP / X-Frame-Options / HSTS / nosniff） |
| | `web_pwa.go` / `web_assets.go` / `web_static.go` | PWA 资源；go:embed 前端内嵌；内嵌的 Chart.js / Remixicon 静态资源 |
| `tg_` | `tg_api.go` | Telegram HTTP 封装：错误检查、长消息分片、编辑失败降级 |
| | `tg_bot.go` | 内联键盘 Bot 长轮询与交互 |
| | `tg_backup.go` | 周备份（一致性快照）+ Cloudflare R2 容灾 |
| `ops_` | `ops_service.go` | systemd/OpenRC 安装卸载、重启、自毁、信号处理 |
| | `ops_update.go` | 主控/节点自更新 |
| | `ops_traffic.go` | 月度流量清零、每日流量日报 |

## 关键调用链路

### 规则下发

```
面板 /add /edit /toggle /batch ──► rules 内存表 + 单行持久化
        └─► pushConfigToAll()
              ├─ 出口 Agent: {ID}_exit  监听 BridgePort → TargetIP:TargetPort（负载均衡）
              └─ 入口 Agent: {ID}_entry 监听 EntryPort → 出口IP:BridgePort
                    携带 TrafficLimit/UsedTraffic，节点侧额度耗尽即本地熔断
```

### 流量统计

```
Agent copyCount/handleUDP 原子计数（同时扣减熔断额度）
  ──每秒──► Master handleStatsReport 累加进规则
              ├─ 80%/95%/100% 阶梯 TG 告警
              ├─ dailyTxBuf/dailyRxBuf（5s 刷盘 daily_stats）
              └─ configDirty ──30s──► 仅 UPDATE 流量/告警列
```

### 备份

```
下载 /download_config ─┐
TG 周备份 / 手动备份 ──┼─► snapshotDB()（VACUUM INTO 一致性快照）
R2 容灾备份 ───────────┘
恢复 /upload_config ──► 临时文件 + quick_check + 必需表校验 ──► 替换运行库
```

### 分组

```
规则表单 / 筛选器「+ 新建分组」 ──► /group/add     ──► rule_groups 表 + 内存 ruleGroups
分组标题重命名 / 删除           ──► /group/rename  ──► 同步迁移 rules.group_name
                                └─► /group/delete  ──► 组内规则回落默认分组（group_name=''）
```

分组名在写入前统一规范化（裁剪空白、≤32 字符、禁止控制字符与保留名，查重忽略大小写）；
加载配置时会把旧数据中只存在于 `rules.group_name` 的分组自动补录进 `rule_groups`，
仪表盘下拉框展示「持久化分组 ∪ 规则引用的分组」，空分组也会保留。

## 前端

`internal/app/web/` 下的 HTML/JSON/JS 与图标全部经 `go:embed` 编译进二进制，
运行时不依赖外部文件。

`internal/app/web/static/` 内嵌了第三方前端依赖（Chart.js、Remix Icon 样式与字体），
由 `/static/*` 提供。面板不再向任何公共 CDN 请求脚本或样式，离线环境可完整渲染；
仅字体（Inter / JetBrains Mono）仍可选地从 Google Fonts 加载，失败时回退系统字体。

`web_headers.go` 对所有面板响应统一加 CSP、`X-Frame-Options: DENY`、
`X-Content-Type-Options: nosniff`、`Referrer-Policy` 与（TLS 下的）HSTS。

## 限速语义

`SpeedLimit` 是**每规则**的总带宽上限：同一条规则的所有连接、两个方向以及
UDP 报文共用一个令牌桶（`ruleLimiters`，按 task ID 索引）。令牌按 burst 分段申请，
因此 UDP 的 64KB 大包也能被正确限速。

## 验证

```bash
go build ./...
go vet ./...
go test ./...
```