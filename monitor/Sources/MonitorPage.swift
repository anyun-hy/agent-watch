import Foundation

enum PanoramaFocusSection: String, CaseIterable, Identifiable {
    case all = "系统检测与设置"
    case ipIntel = "IP 深度画像"
    case bgpTopology = "BGP 路由拓扑"
    case aiEndpoints = "AI 端点与协议栈"
    case leaks = "DNS / WebRTC 取证"
    var id: String { rawValue }

    var workbenchTabTitle: String {
        switch self {
        case .all:
            return "系统核验矩阵"
        case .ipIntel, .bgpTopology, .aiEndpoints, .leaks:
            return rawValue
        }
    }
}

enum Page: String, CaseIterable {
    case environment = "环境与网络诊断"
    case switcher = "启动与账号"
    case vpn = "VPN 与节点"
    case protection = "保护与设置"
    case network = "连接与进程"
    case events = "事件记录"

    static let primaryPages: [Page] = [.environment, .switcher, .vpn, .protection]
    static let monitorPages: [Page] = [.network]
    static let diagnosticPages: [Page] = []
    static var sidebarPages: [Page] { primaryPages + monitorPages }
    static var orderedPages: [Page] { [.environment, .switcher, .vpn, .protection, .network, .events] }

    static func restored(_ value: String) -> Page {
        switch value {
        case "总控与环境取证", "总控台", "环境状态", "环境与网络诊断", "网络全景诊断", "AI 连通检测", "Claude AI 检测", "GPT / Codex 检测", "泄漏检测", "DNS 泄漏检测", "WebRTC 泄漏检测", "IP 评分", "监控概览", "安全启动与账号":
            return .environment
        case "账号与四槽隔离", "账号与四槽", "启动与账号":
            return .switcher
        case "隧道与节点", "VPN 与路由", "VPN 与节点":
            return .vpn
        case "门禁与守护策略", "策略与设置", "后台保护", "保护与设置":
            return .protection
        case "连接与事件", "代理与连接", "进程活动", "连接与进程":
            return .network
        case "事件记录", "事件时间线":
            return .events
        default:
            return Page(rawValue: value) ?? .environment
        }
    }

    var isPrimary: Bool { Self.primaryPages.contains(self) }
    var isLeakCheck: Bool { self == .environment }
    var isDiagnosticWorkbench: Bool { self == .environment }
    var isManualCheck: Bool { self == .environment || self == .switcher || self == .vpn || self == .protection }

    var sidebarTitle: String {
        switch self {
        case .environment: return "总控与环境取证"
        case .switcher: return "账号与四槽隔离"
        case .vpn: return "隧道与节点"
        case .protection: return "门禁与守护策略"
        case .network: return "连接与事件"
        case .events: return "事件记录"
        }
    }

    func matchesSidebarItem(_ item: Page) -> Bool {
        if item == .network && (self == .network || self == .events) {
            return true
        }
        if self == .network && item == .events {
            return true
        }
        return self == item
    }

    var symbol: String {
        switch self {
        case .environment: return "shield.lefthalf.filled.badge.checkmark"
        case .switcher: return "person.text.rectangle"
        case .vpn: return "network.badge.shield.half.filled"
        case .protection: return "slider.horizontal.3"
        case .network: return "point.3.connected.trianglepath.dotted"
        case .events: return "clock.arrow.circlepath"
        }
    }

    var caption: String {
        switch self {
        case .environment: return "统一核验当前生效通道的出口归属、IP 纯净度、AI 端点连通及系统时区对齐。"
        case .switcher: return "受控启动 Claude 与 ChatGPT / Codex，管理本地 A–D 四槽硬隔离资料。"
        case .vpn: return "切换复用本机外部 VPN 或独立内置 sing-box 隧道，管理多节点订阅与实时测速。"
        case .protection: return "统一管理后台守护、Seatbelt 受控网关、启动前门禁与运行中断流策略。"
        case .network: return "实时观测受控链路拓扑、活跃 TCP/UDP 连接、进程树与关键事件时间线。"
        case .events: return "查看和筛选关键运行事件、Seatbelt 网关记录与诊断导出包。"
        }
    }
}
