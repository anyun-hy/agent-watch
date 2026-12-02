# 版本摘要

该摘要根据现有源码和版本发布记录整理。后续版本遵循语义化版本（SemVer）：缺陷修复递增 patch，功能/品牌升级递增 minor，破坏性架构变更递增 major。

## 4.5.7 — 2026-12-02

- **重构「VPN 与节点」外置/内置双工作区与 TAG 实时联动下拉选择**：
  - 解耦顶栏「工作区视图切换」与「实际流量模式切换」，彻底消除复用外部 VPN 时下方平铺 32 个内置节点与满屏蓝色按钮的混排干扰。
  - **外置 VPN 工作区**：新增本机 TAG / Clash 实时运行态 4 宫格透视卡（[vpn_observer.rs](crates/watch-runtime/src/vpn_observer.rs) 只读枚举控制器实时模式、策略组与递归展开后的真实落地节点），将原本 3 个无标签手输框升级为带标签的 **三级联动下拉 `Picker`（模式 → 策略组 → 节点）** 与 **「⟳ 一键填入当前 TAG 实测状态」**。
  - **内置独立 VPN 工作区**：升级为紧凑隧道主控台 + 单行订阅配额条 + 对标 Surge / Clash Verge 的 **自适应 2～3 列可点击节点卡片网格**（[ManagedVpnPanel.swift](monitor/Sources/ManagedVpnPanel.swift)，直接点击卡片选定/切换节点，消除单列 700px 空白断层）。
- **修复内置 VPN Shadowsocks `obfs` / `v2ray-plugin` 节点测速超时（`timeout: global`）**：
  - [vpn_profile.rs](crates/watch-core/src/vpn_profile.rs) 新增 Clash 多行/行内 `{mode: http, host: ...}` 嵌套选项与 `ss://?plugin=...` 解析，对接随包 `watch-vpn-core`（`sing-box`）内置进程内 `obfs-local` 与 `v2ray-plugin` 插件，并在直绑物理网卡模式下启用 `ipv4_only` DNS 策略；[managed_vpn.rs](crates/watch-runtime/src/managed_vpn.rs) 与 [vpn_dispatch.rs](crates/watch-engine/src/vpn_dispatch.rs) 新增测速报错中文化与旧版订阅首次测速自动静默补齐 `plugin` 参数。
- **统一「槽位专属绑定」与「受控启动预检」权威城市数据源，消除同 IP 误报跨城瞬移**：
  - [slot_passport.rs](crates/watch-core/src/slot_passport.rs)、[slot_passport_store.rs](crates/watch-runtime/src/slot_passport_store.rs) 与 [CockpitAccountSheets.swift](monitor/Sources/CockpitAccountSheets.swift) 统一以 Rust 权威出口城市为准（不再由前端 `ipapi.is` 街道/町丁名如 `Hatsudai` 覆盖 `Tokyo`），新增「同公网 IP 直接放行」铁律与家宽重拨换 IP 时的 `city` / `region`（一级行政区）+ 同 `ASN` 协同校验。
- **修复首次初始化检查第 7 步「环境策略与守护激活」死锁（`stale_plan`）**：
  - 修复 [onboarding.rs](crates/watch-runtime/src/onboarding.rs) 与 [macos.rs](crates/watch-runtime/src/macos.rs) 在处理 `confirmed-protection:` 预览与写入时，仅从系统补读 `watchdog` 状态而遗漏补读 `updater`（`io.local.claudewatch.update`）注册状态的问题：当第 4 步已开启 `auto_update` 注册定时更新任务而环境审计回执 `display_facts.local.updater` 为 `null` 时，避免预览误生成重复 `"updater"` 动作导致确认复核阶段恒报 `确认期间守护计划或证据发生变化，请重新预览`。

## 4.5.6 — 2026-12-01

- **统一双产品驾驶舱（Cockpit）账号与受控启动闭环**：
  - 统一 Claude 与 ChatGPT / Codex 槽位管理面板：分离纯后台存档（`保存至 A/B`，不打断运行中应用）与槽位切换（`切换至此号` / `切换并重开` / `＋ 登录新号`），拆分桌面端 `▶ 受控启动` 与 `▾ 终端启动受控 CLI`，移除旧版 `切换完成后返回环境状态` 复选框，新增 6 维「体检」抽屉、分产品「⚙ 配置」弹窗与状态栏实时槽位徽章。
  - 新增 **「强制受控启动预检单」**：每次启动前实时核验本机对齐、代理网关、出口 IP/地区、白名单及槽位专属通行证五道关卡，未全部通过前硬锁启动按钮。
- **反扫盘伪装容器、`AES-256-GCM` 全密文胶囊与沙箱无痕净化**：
  - 新增 [encrypted_vault.rs](crates/watch-runtime/src/encrypted_vault.rs)，废除明文 `Claude Watch Accounts` 目录与明文槽位树，统一迁入无特征隐藏缓存目录 `~/.cache/io.darwin.prefetch/`，使用 `HKDF-SHA256` + `AES-256-GCM` 认证加密封存双产品卡槽胶囊、槽位环境通行证与内置 VPN 凭据（自动迁移并覆写擦除旧明文残留）。
  - 净化 `watch-sandbox-launcher`：移除注入目标进程的 `CW_CONTROLLED_SANDBOX` / `CW_EXECUTOR_BOOT_ID` 等环境变量及 `--disable-quic` / `--force-webrtc-ip-handling-policy` 冗余命令行参数；对桌面端目标启用 `(deny process-info*)`（仅放行 `same-sandbox`）并在全目标内核级封锁软件本体、日志、自启项、密文库与跨产品凭据目录（保留 `~/.ssh` 供 CLI `git` 正常使用）。
  - 修复 Claude Desktop `7.37095.0` 因 `Claude Extensions` / `vm_bundles` 庞大目录触发的 `账号文件清单过大，未替换活动资料` 问题，并在切号时彻底清洗 `~/.claude.json` 前任账号组织与实验特征缓存。
- **新增每槽位专属环境与同城同运营商防瞬移通行证（`SlotEnvironmentPassport`）**：
  - 支持为每个 A / B 槽位绑定 `exact_ip`（静态独享住宅精确锁死）或 `same_isp_city`（家庭宽带重拨允许同国家 + 同城市 + 同 `ASN` 运营商轮换，阻断跨城瞬移与机房跳变），并强制拦截同产品 A / B 槽位共用同一出口 IP 或同一 VPN 节点。
- **内置 VPN 单跳物理网卡直出、双 DoH 抗 FakeIP 与网络漫游自愈**：
  - 内置独立隧道与批量测速默认自动识别本机活跃物理硬件网卡（如 `en0`）直绑出站，并采用阿里 `223.5.5.5` + 腾讯 `1.12.12.12` 双加密 DoH 独立解析节点入口域名，彻底消除经过外置全局 `utun` 的二次中转套娃与 FakeIP 干扰（Wi-Fi / 有线切换时守护进程自动重绑自愈），同时保留「借道本机前置隧道（纯海外裸家宽专用）」切换项。
- **纯事件驱动实时出口检测、发包前 `0 字节` 扣包秒验与「真实自然人常驻地」6 大铁律**：
  - 废除固定轮询与全部含 `claude` 字样的跨进程通知名（统一为 `io.local.watchpanel.*`），通过 `SCDynamicStore`、Mihomo `cache.db` / `/logs` 流、全策略组 `selectors_digest`、防抖前 `0ms Hold` 闸门、上游热连接断流哨兵 [egress_watch.rs](crates/watch-runtime/src/egress_watch.rs) 及空闲 `>5s` 新 `CONNECT` 握手 `0 字节` 扣包秒验，封堵静默掉线与节点漂移窗口。
  - 默认强制拦截跨任意国家（非仅中国大陆）、同国跨城、同城跨 `ASN`、机房/代理/Tor（`Hosting`）、`load-balance` 自动轮换组及 `2 小时 ≥3 个 IP` 高频跳变（双 AI 新装默认启用 `force` 秒断），仅放行同国家 + 同城市 + 同 `ASN` 自然住宅重拨；出口 `(context_id, egress_ip)` 未变时复用已验 DNS / WebRTC / STUN 证据实现后台零冗余重刷，并修复「ASN 自治系统与企业主体档案」左列标签折行对齐问题。
- **卡槽专属「🌐 受控隔离浏览器」与沙箱外旁路默认拒绝及告警**：
  - 新增 [controlled_browser.rs](crates/watch-runtime/src/controlled_browser.rs)（`watch-engine browser-launch`），按 `(product, slot)` 独立隔离 `~/.cache/io.darwin.webcache/<claude|openai>/slot-<hmac16>` 数据目录，经受控网关与五道预检关卡安全完成网页 OAuth 登录/续费。
  - 受控沙箱默认启用内核级外部旁路拦截（阻断 `lsopen`、`appleevent-send`、`virtualization`/`vmnet` 及 Docker/OrbStack/Colima Socket），自动将受控 CLI 的本机回调登录 URL 重定向至隔离浏览器 Profile，并对异常旁路调用实时写入审计事件与系统警告通知；完整重置流程同步纳入 `~/.cache/io.darwin.prefetch` 与 `~/.cache/io.darwin.webcache`。

## 4.5.5 — 2026-11-30

- **修复 Claude `7.37095.0` 登录身份读取、切换目标绑定与三态槽位感知**：
  - 修复 `watch-engine` 在执行 Claude `account switch` 时漏绑 `ClaudeDesktop` 观察目标导致的 `尚未绑定观察目标` 报错。
  - 新增纯 Rust 权威身份核验命令 `account identity --product claude`：无论 Claude 桌面端正在运行还是已关闭，均直接从本机 `config.json` 与 `~/.claude.json` 安全交叉核对登录态与公开邮箱/名称（免辅助功能权限、零敏感令牌读取），支持一键保存至 A / B 槽位，并与 ChatGPT 统一三态槽位卡片展示。
- **升级「IP 深度画像」多源权威融合与可选私密密钥机制**：
  - 并发接入 `RIPEstat WHOIS / Abuse`、`PeeringDB` 与 `ipquery.io`，完整补齐 **RIR 机构徽章、WHOIS 企业分配网段与代号、分配属性、登记日期、BGP 互联与宣告规模 / IX 交换中心 / IRR 路由集、实时欺诈风控分、机构登记地址、企业官网域名与专属滥用投诉信箱**；同时兼容新版 `ipapi.is` 匿名扁平结构与可选 `0600` 本机私密密钥配置（请求与回执全程自动脱敏）。
- **优化首页「当前实测出口」IP 主视觉与原生品牌/开发者署名**：
  - 首页出口卡片将纯公网 IP 放大为加粗等宽主视觉（移除重复国家后缀），新增一键复制与截图隐私打码切换，下方聚合展示国家城市、运营商/ASN 与原生标签，并调整右侧地图角标避开左下角地图水印。
  - 升级纯图形流云几何 `A` 应用图标（`16px–1024px` 全尺寸光学居中、无内嵌文字）与 `AnyunApexMark` 矢量标志，并在系统「关于 Agent Watch」面板、侧栏版本行、窗口底栏及设置页脚规范落位 `Crafted by Anyun · © 2026 Anyun` 开发者署名。

## 4.5.4 — 2026-11-30

- **全新设计「环境设置」单闭环架构，彻底替换旧向导折叠区与空变更弹窗**：
  - 首页移除生硬拗口的旧安装向导 11 卡折叠面板与 `应用 0 项变更` 弹窗，升级为清爽的 4 态 **「环境设置」** 卡片：日常一致时单行展示当前生效的 `目标地区`、`目标时区`、`地区格式`、`客户端语言` 与 `常用出口 IP`；出现跨国切节点、同地区换 IP 或 Mac 本机偏离时，自动识别并仅展示变化项与唯一对应动作。
  - 新增 **「修改环境设置」** 双模式配置弹窗：同时支持「跟随当前出口自动设置（兼容外部 VPN 与独立内置 VPN）」与「手动选择目标地区与时区（支持美西/美东等多时区选择）」，支持独立控制是否同步修改本机 Mac 时区/地区格式，并提供一键恢复上次系统设置；「VPN 与节点」页新增跨国出口差异联动提示。
  - Rust 后端 `watch-runtime::repair` 与 `watch-engine::setup_dispatch` 打通独立内置 VPN 模式下的 `region_plan`、手动地区/时区规划、`--no-system-sync` 纯配置更新及 `confirmed-environment.json` 自动同步。

## 4.5.3 — 2026-11-30

- **理顺「系统地区、时区与环境对齐修复」交互并消除假警报**：
  - 展开面板时自动静默加载本机基准，移除冗余的「读取本机基准」按钮，精简为 **`联网检测并生成对齐预览`**（一键串联联网采样与变更预览，全对齐直接提示无需修改）和 **`按已保存基准修复`** 两个清晰入口。
  - 修复离线未联网出口「未知」误标黄色「有差异」（改为柔和灰色 `待联网检测`），自动清洗系统语言 `("en-JP")` 原始格式并识别 `en-*` 与 `English` 等价（正确显示 `已一致`），出口 IP 规范标为 `历史基线`；主区仅突出展示 5 项核心系统对齐项，其余 6 项底层代理参数折叠收进「代理与网络基准参考」。
- **升级「启动与账号」槽位卡片三态视觉区分**：
  - Claude 与 ChatGPT / Codex 共用的 `AccountSlotCard` 明确拉开视觉层次：**当前使用中**（青绿实线边框 + 实心徽章 + `使用中`）、**有账号资料**（蓝实线边框 + 有资料角标 + `已保存资料` / `已登录 · 上次选用`）、**空槽位**（虚线边框 + 弱化浅底 + 灰色徽章 + `空槽位`），一眼即可辨别哪些槽位已有账号数据。

## 4.5.2 — 2026-11-30

- **升级首页「环境与网络诊断」为原生 `MapKit` 高清地图、IP 连续稳定时长与全宽网格布局**：
  - 使用 macOS 原生 `MapKit` 扁平矢量地图替换旧版手绘多边形/经纬网，优先按 `ipIntel` 实测出口坐标与城市居中定位并支持全球常见节点兜底，叠加柔和定位光晕与磨砂城市标签（禁用地图劫持滚动手势，自适应深浅色外观）。
  - 在出口主卡新增实时「当前 IP 连续稳定时长」徽章（读取后端 `ip-history.json` 当前连续段 `first_seen` 并每分钟自动更新，如 `此 IP 已连续稳定 X 天 X 小时未变动`）。
  - 移除内容区 `maxWidth: 1380` 居中硬截断以适配超宽屏铺满显示；将「检测明细」4 组列表重构为 2×2 紧凑状态卡片网格；修正「系统地区、时区与环境对齐修复」过时引导路径（指向「VPN 与节点」），精简操作按钮并将下方对比项重构为自适应多列紧凑卡片网格。

## 4.5.1 — 2026-11-30

- **重构首页「环境与网络诊断」为一屏融合工作台，消除上下双页堆叠与内容截断**：
  - 移除首页重复的「深度风控画像与防泄漏诊断」控制栏与重复刷新按钮，统一由右上角主按钮触发全链路检测；4 宫格 KPI 卡片与分段切换栏（`系统基线与对齐`、`IP 深度画像`、`AI 端点与协议栈`、`DNS / WebRTC 取证`）联动，默认仅展示紧凑首屏与系统基线，点击对应 KPI 或标签原地按需切换深度模块。
  - 出口地图卡启用紧凑形态并与「双 AI 会话与通道」横向并排构成主视觉双卡，将双 AI 状态卡宽度放宽至 `370–460px` 并适当放宽主内容区至 `1380px`，彻底解决 `ChatGPT /...` 与状态徽章省略截断及宽屏留白过大问题。

## 4.5.0 — 2026-11-30

- **升级 6 页标准工作台架构（Plan B）与原生中文字体体系**：
  - 侧边栏收敛为「日常使用」（**环境与网络诊断**〔默认首页〕、**启动与账号**、**VPN 与节点**、**保护与设置**）与「运行监控」（**连接与进程**、**事件记录**）共 6 页，保留旧页名平滑恢复映射；全局标题与正文切换为系统原生无衬线中文，等宽字体仅保留给 IP、ASN、端口、耗时与指纹等技术数值；菜单栏小窗同步显示当前生效通道（独立内置 VPN / 外部 VPN）与 4 项快捷入口。
- **独立「VPN 与节点」页、TAG / Clash 多节点订阅源管理与精准/批量测速**：
  - `watch-core::vpn_profile` 与 `watch-runtime::vpn_vault` 新增 `Subscription-Userinfo` 流量配额与到期时间解析、自动过滤流量/到期公告伪节点、订阅源 URL `0600` 私密存储及一键同步/删除（防误删在用订阅）。
  - `watch-runtime::managed_vpn` 将单节点测速升级为隧道就绪后的 Keep-Alive 热连接真实 RTT（剔除首次握手与 GeoIP 查询耗时），新增多端口 `sing-box` 并发批量测速（`probe-batch`，分批 `<=24` 节点、6 并发 worker，配置经 `stdin` 内存注入）；界面提供双模式切换二次确认、地区胶囊筛选、搜索、延迟排序与 3.5 秒自动消隐提示。
- **独立内置 VPN 模式下 DNS / WebRTC 防泄漏检测通道隔离**：
  - `watch-runtime::native_leak_probes` 与 `watch-engine::evidence_run` 新增按当前模式隔离的 `collect_dns_for_mode` 与 `collect_webrtc_for_mode`：启用独立内置 VPN 时，DNS 探测强制经内置环回 SOCKS5 TCP `:53` TXT（及隧道内 DoH 回退）验证隧道解析出口，WebRTC 核验受控沙盒直连 UDP 阻断，不再误测宿主机外部 VPN；环回代理不可用时严格 Fail-Closed。
- **全界面去重降噪与事件记录可读性升级**：
  - 首页「环境与网络诊断」合并统一顶栏、生效通道条与嵌入式全景诊断，移除重复 IP 评分卡与冗余前缀，6 桶地区细项收敛为「正常 / 需处理」，DNS/WebRTC 瞬时报错恢复后自动清除；「启动与账号」待机隐藏 `[强制结束]`、展示槽位标签并默认折叠健康 CLI 版本；「保护与设置」精简守护服务条并自动为内置 VPN 模式标注 TAG 规则门禁不适用。
  - 「连接与进程」合并实时拓扑、活跃连接表（空时自动收起）与进程列表，全中文化 VPN 监督状态并动态切换「内置 VPN 隧道 / 外部代理分流」；「事件记录」默认过滤健康例行心跳（`monitor_snapshot`），同秒高频受控网关执行记录自动聚合折叠。

## 4.4.4 — 2026-11-29

- **修复 VPN 模式切换未确认即触发、未启用误显放行与连通核验闭环**：
  - 「保护与设置 → AI 专属 VPN 通道」将模式分段切换改为预览态，新增启用确认横幅与二次确认弹窗；CLI 与后台切换增加前置节点/内核校验及有界就绪等待（`verified_ready`），外部 VPN 监督编辑器开放「要求虚拟网卡 (TUN) 已启用」开关，受控网关状态徽章严格绑定真实 `vpn_match` 裁决。
  - 外部 VPN 观测器接入 macOS 内核 `utun*` 路由实测覆写；独立内置 VPN 启动后新增 `verifying` 端到端代理出口连通核验，核验通过前保持通道闭锁（Fail-Closed）。
- **补齐 VPN 节点/出口迁移审计日志、网关阻断目标摘要与并发稳定性**：
  - 补全 VPN 门禁/切换非策略原因码词表；`ChannelSupervisor` 新增本地结构化 `vpn-transition` 审计事件（记录模式切换、节点切换、预期偏离/恢复及出口 IP/国家变更）。
  - `LocalTunnelEnforcer` 新增被阻断目标 `host:port` 窗口聚合摘要（`gateway-block-summary`）与高频重复 `ChannelDiagnostics` 写盘节流，`EventStore::export()` 自动剥离本地敏感字段；消除 `StateStore::private_dir` 并发建目录竞态与 `ChannelDiagnostics` 退出刷盘竞态。

## 4.4.3 — 2026-11-29

- **修复 VPN 双模式切换 `observer_boot_id` 互锁与守护通道假不可用**：
  - `ChannelSupervisor` 在 `PolicyUpdated` 检测到 `vpn_source_mode`（复用本机 VPN / 独立内置 VPN）切换时，清理旧模式的 `latest_vpn_observation` 与 `observer_boot_id` 锁死状态，并由守护线程监听 `channel-update` 通知在切回外部模式时同步将 `managed-vpn-state.json` 置为 `inactive`，消除「保护后台不可用 / unknown」假警。
- **修复 `api.ipapi.is` TLS 偶发重置导致 RPKI `-10` 误扣分与 `ASN 属性` 未取得**：
  - 彻底移除硬猜 `/24` 的 `default_prefix_for_ip`，改为并发查询官方 `RIPEstat network-info` 获取真实 BGP 路由前缀（如 `106.178.0.0/16`）与 ASN，还原准确的 `Valid`（100 分）RPKI 校验；在 `ipapi.is` 限流时自动降级使用 `ipinfo.io` 明确 IP 绑定记录 + `RIPEstat RIR` + `DoH PTR` 补全 ASN 分类、路由前缀及滥用率提示。
- **升级桌面「自动接管官方图标启动 (Opt-in · 默认关闭)」，消除双份 `(Controlled)` 空白图标**：
  - 通过 `watch-engine entry auto-adopt` 在关闭时保持不生成额外 `.app` 且仅作只读观测；按应用手动开启后自动清理旧版 `~/Applications/* (Controlled).app` 包装器，从 Dock / Spotlight 直接点击官方原版图标即可按当前底座模式自动纳入保护或换轨进沙箱。

## 4.4.2 — 2026-11-28

- **优化 `Fake-IP` / `独立内置 VPN` 模式下的 DNS 裁决文案与展示层级**：
  - `watch-core::receipts::dns_state` 在通过原因为 `fake_ip_intercepted` 或 `managed_vpn_remote_dns` 时，直接透出「已实证 Fake-IP 本地接管 AI 域名解析 / 独立内置 VPN 沙箱强制远端解析」精确判词，不再与底层 `TXT` 参考地址产生语义冲突。
  - 「网络全景诊断 → DNS 权威递归解析出口」卡片主区突出展示 `Fake-IP` 本地拦截至远端节点解析状态，格式化采样时间为 `HH:mm:ss`（消除裸 Unix 时间戳），并将不走 Fake-IP 的底层 `TXT` 回显解析器默认折叠收进「底层 TXT 探针回显参考 · 不走 Fake-IP，不影响 Claude 连接」。

## 4.4.1 — 2026-11-27

- **新增「Claude / AI 安全就绪总评横幅」**：
  - 在「网络全景诊断」页最顶部聚合 6 项防封核心指标（落地与注册地区合规、出口 IP 纯净度、AI 端点可达性、DNS 零泄漏、WebRTC/网卡防护、本机时区指纹对齐），直观给出绿/黄/红三档启动安全裁决与一键对齐入口。
- **修复 `Fake-IP` 虚拟网卡模式下的 DNS 假阳性泄漏误报**：
  - `native_leak_probes` 新增对 `claude.ai` 与 `chatgpt.com` 的原生 `QTYPE = A` 与 `HTTPS (Type 65)` 本地拦截核验；实证确认 `198.18.0.0/15` Fake-IP 接管（或处于「独立内置 VPN」沙箱远端解析模式）且海外出口正常时，权威回执直接判定通过，不再因 `TXT` 查询绕过 Fake-IP 而误报国内泄漏。
  - 修复 `watch-core::receipts::local_context` 在独立内置 VPN（零 TUN）模式下误要求 `tun == "ok"` 的问题。
- **修复 WebRTC / STUN 零反射被误报为「检测未完成」的问题**：
  - 当同轮代理 HTTP 出口正常、本机活跃网卡无公网直连 IPv4/IPv6、且多路并发 STUN 返回 0 个公网 UDP 反射候选（UDP 已被虚拟网卡/节点或防火墙阻断）时，权威回执正确判定为通过（无公网 UDP 泄漏）。

## 4.4.0 — 2026-11-27

- **彻底退役 `Net.Coffee` 依赖，升级 100% 纯 Rust 多源权威 IP 风控与路由情报引擎（`watch-engine ip-intel`）**：
  - 以 `api.ipapi.is` 为核心基座（定量企业与 ASN 浮点滥用率 `abuser_score`、十维威胁与商用 VPN/IDC 机房识别、RIR 注册国与 IANA 时区），并发融合 RIPE NCC 官方 `rpki-validation` / `rir-stats-country`、隧道内加密 DoH 逆向 `PTR`（识别真实家庭拨号与云主机特征）以及 `ipinfo.io` + Cloudflare Trace 三源地理漂移比对（纯 Rust Haversine km 偏移计算）。
  - 在 `watch-core::ip_intel` 实现完全透明可审计的 **0–100 纯净度评分与逐项加减分拆解**，并自动比对出口 IP 时区与本机 macOS 系统时区一致性；严格执行独立内置 VPN 未就绪时 Fail-Closed 拒绝回退本机探测。
- **合并为一页式「网络全景诊断」工作台（退役原 4 个碎片检测页）**：
  - 侧边栏「网络检测」收敛为单一入口 **「网络全景诊断」**，一键并发完成四宫格核心结论、IP 十维风控与路由画像、Claude / Anthropic API / ChatGPT / OpenAI API 全端点连通与 Cloudflare 边缘协议栈（`colo` 城市、`TLS`、`http/2`、后量子 `kex`、CF 质询）遥测，以及与启动预检共享同一守护回执的 DNS 递归（新增 `EDNS Client Subnet` 子网透传核验）与 WebRTC / 双栈网卡泄漏取证。
  - 删除冗余的 `AI 连通检测` 内嵌 `iprisk` 卡片及其引发的报错污染；彻底移除 `NetCoffeeScorePage`、`NetCoffeeStore`、`GPTServiceCheckPage`、`LeakCheckPages`。
- **侧边栏「后台保护」更名为「保护与设置」与双模式 VPN 归位**：
  - 侧边栏「后台保护」升级为 **「保护与设置」**（绑定 macOS 标准 `⌘,` 快捷键并兼容旧页名恢复）；「代理与连接」恢复纯只读监控定位。
  - 将「AI 专属 VPN 通道（复用本机 VPN / 独立内置 VPN）」归位至「保护与设置 → 01 · 公用底座」，选中「复用本机 VPN」时仅展示外部监督预期，不再显示冗余的「配置独立节点…」按钮与引导条，仅在点击「独立内置 VPN」时展开独立隧道与节点工作台。

## 4.3.0 — 2026-11-26

- **新增独立内置 VPN 通道模式（`watch-vpn-core`），与本机 VPN 100% 零冲突**：
  - 集成并签名封装官方 arm64 `sing-box` 内核（`watch-vpn-core`），仅在私密回环端口运行，**不开第二个 `utun` 网卡、不修改系统代理、不改系统 DNS、不绑定固定硬件网卡**，完全不影响本机日常 TAG / Clash / Surge，Wi-Fi / 有线 / 热点切换由 macOS 自动选路。
  - 配置通过内存匿名 `stdin` 管道投喂、无磁盘明文残留，生成规则显式剥离客户端 `direct` 兜底，与现有 Seatbelt 沙盒 + `ChannelSupervisor` / `ChannelEnforcer` 单一裁决链无缝合一，异常退出或断连保持毫秒级 Fail-Closed 阻断。
- **「自带 VPN 服务」与「自配节点 / 订阅」一体化管理**：
  - 纯 Rust 协议解析器原生支持 **VLESS Reality + XTLS-Vision + uTLS（Chrome 指纹）**、VMess、Trojan、Shadowsocks、Hysteria2、TUIC、SOCKS5/HTTP，并自动识别纠偏 Clash 节点元数据中 `type: vmess` 携带 `reality-opts` / `flow: xtls-rprx-vision` 的 VLESS Reality 配置。
  - 新增 `0600` 私密凭据库 `vpn-vault.json`，集中隔离节点密钥与自带服务授权码，UI 展示、快照与日志全链路脱敏；支持「自带 VPN 服务」HTTPS 远程拉取（兼容 JSON 清单、Clash YAML 与 Base64 订阅）与单节点真实延迟/出口实测。
- **「代理与连接」双模式工作台与 `v4.2.5/v4.2.6 → v4.3.0` 无缝更新兼容**：
  - 在「代理与连接」顶部提供「复用本机 VPN / 独立内置 VPN」单点切换与节点管理工作台；「后台保护 → 01 · 公用底座」自动同步为只读摘要并支持直达跳转。
  - `watch-vpn-core` 采用独立顶层 `ManagedVpnCoreHash` 校验字段并纳入 RSA 更新签名清单，确保已安装的 `v4.2.5 / v4.2.6` 可无缝应用内升级并自动恢复可执行权限。

## 4.2.6 — 2026-11-26

- **DNS / WebRTC 泄漏检测改为 Rust 进程内原生探针（秒级出结果）**：
  - DNS：零依赖 RFC 1035 TXT 编解码，向系统当前递归解析器并发查询 Akamai `whoami.ds.akahelp.net` 与 Google `o-o.myaddr.l.google.com` 回显，UDP 截断或被拦截时自动改用 TCP；与代理 HTTP trace 出口并行比较，归属信息使用 30 分钟共享缓存（Net.Coffee 为主、IPLeak 为后备）。
  - WebRTC：`getifaddrs` 枚举本机 host 候选（识别未受保护的全局 IPv6），并发多 STUN 服务器取得 srflx 映射，达到法定数量后提前返回，不再等待失联服务器超时；私有地址作为本地观察保留展示。
- **退役 `watch-leak-worker` 与离屏 WKWebView 采集链**：删除 `BackgroundLeakWorker`、`NetCoffeeLeakRunner`、`IPLeakDNSRunner`/`RetryRunner` 及 `ipleak_probe`/`netcoffee_probe` 页面资源与对应测试；构建、更新验签、运行组件安装同步移除该组件，`BuildInfo.plist` 不再声明 `BackgroundEvidenceSchema`（v4.2.5 应用内更新可直接跳过旧组件校验）。证据请求超时由 `180s` 收紧至 `25s`。
- **`network_change` 广播本地快速核对**：收到普通网络变更通知时，先在数十毫秒内核对默认 IPv4 路由、内核监听进程身份与 TAG 控制器状态；全部未变且观测健康则原地续期、不断开 AI 连接，任一变化或失败仍立即失效并按原流程重新核验。
- **网络检测三页即开即显**：「AI 连通检测」「泄漏检测」「IP 评分」打开时自动载入最近结果，没有结果时自动检测一次；IP 评分自动绑定当前观测出口，不再出现空白的「未检测」页面。

## 4.2.5 — 2026-11-26

- **「IP 一致性」变更时间轴与不折行详情弹窗重构**：
  - 后端展示层整合 `confirmed-environment.json` 与 `ip-history.json` 连续观测轨迹，输出原基准最后在线时间、新出口首次发现时间、基准核准时间及最近出口变迁记录。
  - 外层「本轮待核对 · IP 一致性」卡片直接展示出口变更发生时间与原基准最后在线时间，并提供一步直达的「核准为新基准」按钮；详情弹窗拓宽至 `436pt` 并改为双层不折行时间轴排版，消除长 IPv4 地址断行问题。
- **全应用重复配置收敛（确立单点权威配置）**：
  - `受控桌面入口 (Opt-in)` 交互开关唯一收敛至「后台保护 → 02 · AI 应用配置」，「代理与连接」底部改为只读入口状态条与跳转入口。
  - 清理「环境状态」底部的重复代理客户端选择器、旧版服务意愿摘要与临时独立代理诊断框，仅保留清爽的系统地区/时区对齐修复折叠栏。
  - 将「切换完成后返回环境状态」改为前端即时偏好（不再污染后端配置草稿锁死全局按钮），移除 WebRTC 页易混淆的手动预期 IP 输入框，将未完成事务恢复收敛为全局顶部条件横幅，并将工具操作记录归口至「事件记录 › 日志操作」。
- **补齐双 AI（Claude + ChatGPT / Codex）全界面对等体验**：
  - 「环境状态」右侧升级为「双 AI 会话与通道」实时对照卡片；`background` 回执同步输出 `openai_session_guard`，`confirm-baseline` 同步解除双家族已锁旧会话阻断。
  - 「启动与账号」为 Claude 与 ChatGPT / Codex 卡片补齐直接受控启动与进程关闭按钮，并为「启动条件与会话核验」及「后台保护 → 会话基线详情」补齐双应用胶囊切换；移除过时的 `可配置动作少于 Claude` 提示。
- **侧边栏导航精简整合（12 页收敛为 3 组 9 页）**：
  - 精简冗余概览入口，将同构检测页整合为页内胶囊切换的「AI 连通检测」与「泄漏检测」，形成 3 组共 9 个高内聚导航页（`⌘1`～`⌘9`）。
- **应用内更新脱离安装加固与日志收尾**：
  - 脱离安装优先执行已验签暂存目录内的 `watch-engine` 二进制并将安装日志落盘至 `logs/update-install.log`，失败时回写 `update-status.json` 错误状态，自动清扫超 30 分钟的陈旧 `update-stage-*` 目录。
  - 补齐 `guard_event` 非策略状态码白名单并对未变化的 `PendingVerification` 续发做静默去重。

## 4.2.4 — 2026-11-25

- **热修 `sample_guard_environment` 探针后复核误判 `audit_context_changed` 导致持续断流**：
  - 为 `AuditSystem::local_from_process_round_with_max_age` 补齐探针后 `60s` 跨度复核入口，使 `sample_guard_environment` 探针前后同样完整采集并核验 `guard_listener` 与 `guard_identity_evidence`，消除 `v4.2.3` 中因探针后缺少这两项字段导致的 `local_guard_unverified` 反复阻断。
  - 新增 `guard_round_post_probe_recheck_retains_listener_and_identity_evidence_past_intent_ttl` 回归契约测试。

## 4.2.3 — 2026-11-25

- **长会话事件驱动稳定性加固（消除无故闪断与空基线）**：
  - **DNS / WebRTC 同网复用对齐**：`anchor_probe_baseline` 与 `probe_drift` 统一接入 `network_reusable` 同网回执判定；`TUN + 全局` 与公网出口未变时不发起冗余定时轮询，直接锚定同网基线并维持保护有效，仅在真实网卡/路由/节点/IP 事件触发重采后比对漂移。
  - **事件即时驱动 + 10 分钟低频兜底比对**：保留网卡变更、睡眠唤醒与 VPN 节点切换的毫秒级事件即时复核，将无事件时的后台远端出口比对周期从 30 秒拉长至 10 分钟（`GUARD_EGRESS_TTL = 900s`），并解耦本地 `TUN/代理` 状态与外网探针耗时（消除外网响应超 `8s` 误触发 `process_observation_changed` 导致的 7～8 秒闪断）。
  - **受控应用内部 `crashpad_handler` 归属收敛**：识别受控桌面实例启动后 double-fork 至 `ppid = 1` 的同 Bundle 已验签 `crashpad_handler`，消除 `未覆盖 / 发现但未保护` 误报。
- **日志体系降噪与原因码可读性治理**：
  - 去除 `channel_supervisor` 同代静默续期（`Permitted / Forwarding`）的重复 `command_issued` 与 `receipt_received` 落盘，防止无变化续期日志在数小时内撑满轮转冲掉夜间历史记录。
  - 在 `guard_event` 白名单补齐通道监督生命周期原因码，修复 `events.jsonl` 中状态迁移原因显示为 `"other"` 的问题；清理前端缓存命中待命时的 `schedule_deferred` 噪音并收敛例行存活摘要间隔。
- **菜单栏托盘体验优化**：
  - 修复点击桌面或外部应用窗口时托盘卡片不自动收起的问题（弹窗展开期挂载全局/本地点击与 `Esc` 监听，关闭即卸载，且点击托盘不再强拉主窗口抢焦点）。
  - 打通 `currentEnvironment` 与后台最近有效出口回执，修复托盘「当前出口」常驻显示；修复应用未运行（`idle_no_process`）时误显红色「已阻断断流」及托盘红点的问题；拓宽卡片至 `368pt` 消除文字截断并新增底栏「检查更新」快捷入口。
- **「后台保护」页面重构（01 公用底座 + 02 AI 应用独立配置）与默认自动更新**：
  - **顶部「01 · 公用底座」**：将 4 项全局后台服务合并为顶部 2×2 双列网格卡片，并在同一底座卡片内整合紧凑可展开的「只读 VPN 监督预期」基线栏。
  - **底部「02 · AI 应用配置」**：通过 `[ Claude | ChatGPT / Codex ]` 标签整体切换该应用的实时通道状态、受控桌面入口、独立启动前门禁要求（`ChatGPT / Codex` 新增独立 `gpt_require_*` 持久化）与运行中异常处置策略。
  - **自动更新默认开启**：内置官方 GitHub 发布源就绪时，首次初始化默认一并开启 `自动更新`，并对既有安装执行一次性默认启用迁移。

## 4.2.2 — 2026-11-24

- **修复网关控制指令误弹多次管理员密码**：修复 `watch-gateway-broker` 在 `CWGWCMT1`（事务提交）与 `CWGWADM1`（白名单管理转发）写入 `OK\n` 后立即关闭 Unix 套接字导致客户端复核 `LOCAL_PEERTOKEN` 触发 `ENOTCONN (os error 57)` 并错误回退 `osascript` 的竞态缺陷；服务端改为等待客户端主动关闭后再释放连接，确保整个安装与初始化流程严格只弹 1 次管理员密码。
- **大幅优化 Codex / ChatGPT 受控启动速度与稳定性（46 秒阻塞降至约 3 秒）**：
  - 修复 `decode_arguments` 将短生命周期进程退出行（`{"state":"unknown","code":"process_exited"}`）误计为 `root_arguments_unavailable` 进而触发 `channel_inventory_incomplete` 误杀全部活跃连接并锁死 28 秒的问题；严格仅对 3 字段 `process_exited` 确认放行，其余异常继续 fail-closed。
  - 打通沙箱注册与首次建连归属（`SandboxLaunchRegistry`）到主采样循环的即时唤醒通道，消除新建受控进程及子进程最长 5 秒的采样盲窗。
  - 将 `channel_audit` 的两次串行子进程与 5 次完整本地扫描合并为单子进程 `audit-and-egress`（2 次前后一致性校验），并发执行出口、AI 入口、STUN 与受控出口探针，并在网络绑定 DNS/WebRTC 回执已同网有效时跳过冗余 `evidence.sock` IPC。
- **拖拽覆盖升级后台版本同步**：启动及主界面自动比对 `/Applications/Agent Watch.app` 与已安装 `runtime/BuildIdentity.json` 版本身份，检测到拖拽覆盖升级后直接提供一键同步升级后台采集与 Seatbelt 网关入口。
- **侧边栏、顶部横幅与系统菜单直达检查更新**：在左侧边栏底部常驻显示当前版本号与一键「检查更新」按钮，在 macOS 应用菜单新增「检查更新…」，发现新版本时在主窗口任意页面顶部展示一键验签升级横幅，无需再层层展开「后台保护」高级维护栏。

## 4.2.1 — 2026-11-24

- **纯拖拽安装与向导内置后台部署**：从 DMG 移除 `安装或更新后台.command`，直接拖入 `/Applications` 打开即可使用；新增 Rust 权威命令 `watch-engine install-runtime`，首次初始化向导第 3 步检测到后台与 Seatbelt 网关未安装时自动弹出图形化一键部署卡片，不重置辅助功能授权。
- **全流程仅需 1 次管理员密码授权**：在内核鉴权 root 网关（`watch-gateway-broker`）新增 `CWGWCMT1` 事务提交与 `CWGWADM1` 严格白名单管理转发，并在首次网关安装时同步落位编译期哈希固定的 `claude-watch-admin.sh`；彻底消除网关二次 `commit` 弹窗以及后续改时区、关 IPv6、刷 DNS 与时区守护的重复密码弹窗（首次初始化从最多 5 次降至 1 次，日常使用 0 弹窗）。
- **修复菜单栏托盘 96% CPU 死循环**：移除 `StatusBarController` 中引发多屏 `_updateReplicants` 无限重绘的 `effectiveAppearance` KVO，改由 AppKit 原生 `NSImage` 绘制回调实时适配外观，待机 CPU 归零。

## 4.2.0 — 2026-11-24

- **全新菜单栏托盘图标（六边沙箱核）**：淘汰默认系统盾牌图标，改用原生 CoreGraphics 矢量绘制的「六边沙箱核（Hex Agent Core）」菜单栏图标，避免与常见安全/代理工具视觉冲突，并根据后台权威保护状态自动呈现待命单色与绿 / 黄 / 红高对比状态角标，支持深浅菜单栏外观实时重绘。
- **全新 SwiftUI 托盘下拉信息卡片（Popover）**：左键点击托盘弹出实时状态卡片，只读复用权威后端快照展示保护状态、当前版本、新版本提醒、出口 IP 与国旗、本机代理模式、采集心跳、Claude / ChatGPT & Codex 受控守护状态以及常用页面快捷直达；右键保留含实时状态的精简原生菜单。
- **侧边栏品牌图标统一**：主窗口侧边栏同步切换为「六边沙箱核」矢量徽标。

## 4.1.0 — 2026-11-24

- **项目全面更名为 Agent Watch**：统一 GitHub 仓库（`anyun-hy/agent-watch`）、应用包名称（`/Applications/Agent Watch.app`）、可执行文件名（`AgentWatch`）、DMG/更新包命名、界面文案、系统通知及导出文件名，覆盖 Claude、ChatGPT 与 Codex 桌面端及 CLI 守护场景。
- **内置 GitHub Releases 自动更新**：在 Rust 核心内嵌官方发布源与 RSA-4096 公钥，支持应用内一键检查、验签下载与脱离界面原地原子更新，保留全部账号、设置与初始化状态，并自动更新 Seatbelt 根网关指纹。
- **云端自动构建发布**：新增 GitHub Actions `macos-26` (`arm64`) 自动构建与 RSA-4096 签名流水线，推送 `v*.*.*` 标签即自动生成 DMG、更新 ZIP 与签名清单并发布到 GitHub Releases。
- **启动就绪与 VPN 保护加固**：修复孤儿进程 `KERN_PROCARGS2` 识别、优化 VPN 租约提前刷新与非破坏性唤醒路径，避免启动瞬间租约过期导致的延迟。
- **离线脱敏诊断导出升级**：扩展离线诊断采集范围（快照、受控入口、通道覆盖、心跳、代理观测与摘要统计），支持界面一键导出并在 Finder 中定位，严格过滤凭据与 IP 字面量。
- **文档重写**：全新编写面向用户的中英双语 `README.md` / `README.zh-CN.md` 与 DMG 安装说明。

## 4.0.0（v4.0）— 2026-11-11

- 网络接入统一采用 Rust 网关与 nono/Seatbelt，保留免费本机 ad-hoc 签名；旧 NetworkExtension 不再作为可运行后端。
- 补齐桌面受控入口和 CLI 入口管理、脚本与解释器身份绑定，以及当前实例的归属核验；发现应用不等于已经取得保护证据。
- 保留配置驱动的 warn、close 和有效 force。通道断流与进程处置分别执行、分别回执；VPN 与预期不符时拒绝新连接、关闭已有连接并保留进程。
- 移除旧 VPN 写入和重载能力，继续只读核对外部代理事实与 Watch 保存的预期。
- 加固网关安装授权、启动器实时签名和登记验证；限制网关连接、正文和归属检查资源，修正排队事件与执行器的取时一致性。
- 新增及受影响内容已有定向隔离验证，包括实际外部动态库加载防护。完整自动回归、正式安装、真实 AI/VPN 和长期运行验收仍须独立记录，版本编号不代表这些验收已完成。

## 2.9.5 / build 297 — 2026-10-26

- 五个页面共用最新会话状态，Claude 正常关闭后统一显示“后台保护待命，无需操作”。
- 异常锁定、后台不可用和过期记录分别展示；历史启动结果明确标为上次操作。
- 后台保持 2.8.4，保护和回滚逻辑未改变。

## 2.9.4 / build 296 — 2026-10-25

- 按 TAG 实际模式核对完整代理链，移除未指定策略时固定“海外AI”的回退。
- 概览读取自动会话 IP 基准。
- 完整安装／卸载流程处理旧辅助功能记录，新版首次打开请求系统授权。

## 2.9.3 / build 295 — 2026-10-25

- 区分空采样、失败、部分采样和过期；历史路径保留原时间，不参与安全放行。
- Claude 与 ChatGPT / Codex 使用一致的连接状态和固定用途分类。

## 2.9.2 / build 294 — 2026-10-25

- 补齐 TAG TUN / fake-IP 连接关联，保留源连接、进程身份、时间与同一内核映射校验。

## 2.9.1 / build 293 — 2026-10-25

- 接入固定版本上游账号引擎，承接 A/B 资料归档、载入、完整门禁和回滚。

## 2.9.0 / build 292 — 2026-10-25

- 自动环境检测与受控会话 IP 基准；运行中 IP 变化、中国风险和泄漏风险触发停止并保留原因。
