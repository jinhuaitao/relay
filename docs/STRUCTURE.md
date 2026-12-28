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

### 页面与职责

| 页面 | 模板 | 职责 | 关键交互 / 接口 |
|------|------|------|------------------|
| 初始化 | `setup.html` | 首次部署创建管理员，生成全局 Agent Token | `POST /setup`（远程需一次性令牌）；前端校验两次密码一致 |
| 登录 | `login.html` | 账号密码登录、2FA 动态码、GitHub OAuth 入口 | `POST /login`、`GET /oauth/github/login` |
| 概览监控 | `dashboard.html#dashboard` | KPI、30 天趋势、实时速率、规则监控表、流量 Top5 | WebSocket `/ws` 每秒推送；`#kpi-online` / `#kpi-rules` 随推送更新 |
| 转发管理 | `dashboard.html#rules` | 规则增删改、启停、重置流量、分组管理、批量操作、导入导出 | `/add` `/edit` `/delete` `/toggle` `/reset_traffic` `/batch` `/group/*` `/export_rules` `/import_rules` |
| 节点部署 | `dashboard.html#deploy` | 生成一键安装命令、查看节点状态/资源/最后在线、更新与卸载节点 | `/gen_agent_token` `/update_agent` `/update_all_agents` `/delete_agent` |
| 系统日志 | `dashboard.html#logs` | 按分类/关键词筛选、导出、清空操作日志 | 首屏由 `LogsJSON` 预置，WS 推送增量刷新；`/export_logs` `/clear_logs` |
| 系统设置 | `dashboard.html#settings` | 基础网络、安全认证（GitHub/2FA）、通知（TG/R2）、外观主题、管理员凭据与系统维护 | `/update_settings` `/test_tg` `/2fa/*` `/download_config` `/upload_config` `/restart` `/check_update` `/update_sys` |

页面间关系：所有页面共用同一份服务端渲染的规则/节点/分组/日志快照，进入页面后由
`/ws` 的 `stats` 帧持续刷新状态徽标、速率与日志；写操作统一走表单或 `fetch` 后重定向/局部刷新，
由 Master 重新下发任务到 Agent。

### 状态语义

- 规则状态徽标优先级：`已暂停`（Disabled）> `流量耗尽`（限额已满）> `检测中`（出口尚未完成首轮健康探测）
  > `运行中` / `异常`（由 `_exit` 健康上报决定）。
- 结构性编辑（入口/出口/端口/目标/协议变化）或重新启用规则时，会重置 `HealthKnown` 与延迟，
  面板先显示「检测中」，等 Agent 下一轮探测后再给出真实状态。
- 离线节点保留在列表中，并展示 `agents.last_seen` 对应的「最后在线」时间；只有显式卸载节点才会
  同时清理节点记录、专属凭证与添加时间。

### 表单校验

- 规则表单在服务端统一校验：协议枚举、目标地址/端口、流量/速度限制（非负）、出口节点存在性、
  入口端口合法性与同节点冲突、负载均衡策略；导入规则复用同一套校验并重新分配冲突的桥端口。
- 设置表单校验监听端口列表与域名格式（自动裁剪协议头/末尾斜杠），修改密码后吊销其他设备会话。
- 节点名称限制为 1–32 个字符，禁止空白、引号与 Shell 元字符，避免拼接安装命令时被注入。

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