import SwiftUI

// MARK: - Three-View Coordinated Microkernel Policy Matrix UI (§10.2, §12.3, T28)
// View 1: Global Frozen-Header 2D Matrix Table (`PolicyMatrixFrozenTableView`) + Read-Only Feature Applicability Table
// View 2: Single-Agent Column Detail Panel (`AgentPrivilegeCheckboxPanel`)
// View 3: Single-Policy Row Batch Editor (`PolicyRowBatchEditSheet`) + Unified Proposal Diff Preview (`PolicyEditPreviewSheet`)

enum PolicyWorkbenchMode: String, CaseIterable, Identifiable {
    case matrixTable = "matrix"
    case singleColumn = "column"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .matrixTable: return "全表矩阵"
        case .singleColumn: return "单列产品"
        }
    }

    var symbol: String {
        switch self {
        case .matrixTable: return "tablecells"
        case .singleColumn: return "sidebar.right"
        }
    }
}

struct PolicyMatrixWorkbenchView: View {
    @Binding var selectedProduct: MonitoredProduct
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore?
    let p: Palette
    var onOpenNetwork: (MonitoredProduct) -> Void

    @State private var mode: PolicyWorkbenchMode = .matrixTable
    @State private var showFeatureApplicability: Bool = false
    @State private var selectedColumnAgentId: String? = nil

    private var activeAgentId: String {
        if let explicit = selectedColumnAgentId,
           store.policyMatrix.agents.contains(where: { $0.agent_id == explicit }) {
            return explicit
        }
        return store.matrixAgentId(for: selectedProduct)
    }

    var body: some View {
        Surface(p) {
            VStack(alignment: .leading, spacing: 14) {
                headerToolbar

                if showFeatureApplicability {
                    Divider()
                    FeatureApplicabilityMatrixCard(store: store, p: p)
                }

                Divider()

                switch mode {
                case .matrixTable:
                    PolicyMatrixFrozenTableView(
                        store: store,
                        monitor: monitor,
                        p: p,
                        onSelectAgentColumn: { agentMeta in
                            selectedColumnAgentId = agentMeta.agent_id
                            if let prod = agentMeta.monitoredProduct {
                                selectedProduct = prod
                            }
                            mode = .singleColumn
                        }
                    )
                    .disabled(!store.loaded)
                case .singleColumn:
                    singleColumnHeaderBar
                    AgentPrivilegeCheckboxPanel(
                        agentId: activeAgentId,
                        store: store,
                        monitor: monitor,
                        p: p,
                        compact: false,
                        includeRiskActions: true
                    )
                    .disabled(!store.loaded)
                }

                ForEach(store.policyWarnings, id: \.self) { warn in
                    Text(tr(warn))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.amber)
                }
            }
        }
        .onChange(of: selectedProduct) { _, nextProd in
            selectedColumnAgentId = store.matrixAgentId(for: nextProd)
        }
        .sheet(item: $store.activeMatrixPreview) { proposal in
            PolicyEditPreviewSheet(
                proposal: proposal,
                store: store,
                p: p
            )
        }
        .sheet(item: Binding<MatrixRowBatchTarget?>(
            get: {
                guard let pid = store.activeRowBatchPolicyId,
                      let row = store.policyMatrix.policies.first(where: { $0.policy_id == pid }) else {
                    return nil
                }
                return MatrixRowBatchTarget(row: row)
            },
            set: { next in
                store.activeRowBatchPolicyId = next?.row.policy_id
            }
        )) { target in
            PolicyRowBatchEditSheet(
                row: target.row,
                store: store,
                p: p
            )
        }
    }

    private var headerToolbar: some View {
        HStack(alignment: .center, spacing: 10) {
            Text(tr("02 · 公共功能与权限矩阵"))
                .font(WatchTypography.small.weight(.semibold))
                .foregroundStyle(p.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(p.elevated, in: RoundedRectangle(cornerRadius: 5))

            HStack(spacing: 3) {
                ForEach(PolicyWorkbenchMode.allCases) { item in
                    let isSelected = mode == item
                    Button {
                        mode = item
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: item.symbol)
                                .font(.system(size: 11, weight: .semibold))
                            Text(tr(item.title))
                                .font(isSelected ? WatchTypography.captionStrong : WatchTypography.caption)
                        }
                        .foregroundStyle(isSelected ? p.text : p.secondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4.5)
                        .background(
                            isSelected ? p.surface : Color.clear,
                            in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                        )
                    }
                    .buttonStyle(WatchPressButtonStyle())
                }
            }
            .padding(2.5)
            .background(p.controlFill, in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    showFeatureApplicability.toggle()
                }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: showFeatureApplicability ? "checkmark.rectangle.stack.fill" : "rectangle.stack")
                        .font(.system(size: 11, weight: .semibold))
                    Text(tr("功能适用性表"))
                        .font(WatchTypography.smallStrong)
                }
                .foregroundStyle(showFeatureApplicability ? p.blue : p.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(
                    (showFeatureApplicability ? p.blue.opacity(0.12) : p.elevated),
                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                )
            }
            .buttonStyle(WatchPressButtonStyle())

            Spacer(minLength: 8)

            Badge(
                text: "修订 #\(store.policyMatrix.saved_revision)",
                color: p.secondary
            )

            if mode == .singleColumn {
                if let activeProd = store.policyMatrix.agents.first(where: { $0.agent_id == activeAgentId })?.monitoredProduct {
                    PageLink(title: "查看连接路径", p: p) {
                        onOpenNetwork(activeProd)
                    }
                } else if !store.policyMatrix.agents.isEmpty {
                    Text(tr("无独立连接拓扑页"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.tertiary)
                }
            } else {
                PageLink(title: "查看连接路径", p: p) {
                    onOpenNetwork(selectedProduct)
                }
            }
        }
    }

    @ViewBuilder
    private var singleColumnHeaderBar: some View {
        let agentsList = store.policyMatrix.agents
        if agentsList.isEmpty {
            HStack {
                Text(tr("当前目录暂无已注册的产品列"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                Spacer()
                Button {
                    mode = .matrixTable
                } label: {
                    Label(tr("返回全表对比"), systemImage: "tablecells")
                        .font(WatchTypography.smallStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        } else {
            HStack(spacing: 6) {
                ForEach(agentsList) { agent in
                    let selected = activeAgentId == agent.agent_id
                    Button {
                        selectedColumnAgentId = agent.agent_id
                        if let prod = agent.monitoredProduct {
                            selectedProduct = prod
                        }
                    } label: {
                        HStack(spacing: 6) {
                            if let prod = agent.monitoredProduct {
                                BrandLogo(brand: prod.brand, size: 13)
                            } else {
                                Image(systemName: "terminal")
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundStyle(selected ? p.text : p.secondary)
                            }
                            Text(agent.display_name)
                                .font(selected ? WatchTypography.captionStrong : WatchTypography.caption)
                        }
                        .foregroundStyle(selected ? p.text : p.secondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(
                            selected ? p.elevated : Color.clear,
                            in: RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                                .strokeBorder(selected ? p.blue.opacity(0.45) : p.border.opacity(0.4), lineWidth: 0.75)
                        )
                    }
                    .buttonStyle(WatchPressButtonStyle())
                }
                Spacer(minLength: 8)
                Button {
                    mode = .matrixTable
                } label: {
                    Label(tr("返回全表对比"), systemImage: "tablecells")
                        .font(WatchTypography.smallStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
    }
}

private struct MatrixRowBatchTarget: Identifiable {
    let row: MatrixProjectedPolicyRowMeta
    var id: String { row.policy_id }
}

// MARK: - §0 Table 1: Read-Only System-Computed Feature Applicability Matrix

struct FeatureApplicabilityMatrixCard: View {
    @ObservedObject var store: SwitcherStore
    let p: Palette

    private let rowTitleWidth: CGFloat = 210
    private let colWidth: CGFloat = 156

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label(tr("公共功能适用性总表（由微内核按客户端能力自动计算 · 无手写支持开关）"), systemImage: "cpu")
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                Spacer()
                Text(tr("目录版本 \(store.policyMatrix.catalog_revision)"))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.tertiary)
            }

            ScrollView(.horizontal, showsIndicators: true) {
                VStack(alignment: .leading, spacing: 0) {
                    HStack(spacing: 0) {
                        Text(tr("公共功能 ↓  Agent →"))
                            .font(WatchTypography.small.weight(.semibold))
                            .foregroundStyle(p.secondary)
                            .frame(width: rowTitleWidth, alignment: .leading)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)

                        ForEach(store.policyMatrix.agents) { agent in
                            Text(agent.display_name)
                                .font(WatchTypography.smallStrong)
                                .foregroundStyle(p.text)
                                .frame(width: colWidth, alignment: .center)
                                .padding(.vertical, 7)
                        }
                    }
                    .background(p.elevated.opacity(0.75))

                    ForEach(GeneratedPolicyCatalog.features, id: \.featureId) { feat in
                        Divider()
                        HStack(spacing: 0) {
                            VStack(alignment: .leading, spacing: 1.5) {
                                Text(tr(feat.title))
                                    .font(WatchTypography.captionStrong)
                                    .foregroundStyle(p.text)
                                Text(feat.ownerService)
                                    .font(WatchTypography.monoSmall)
                                    .foregroundStyle(p.tertiary)
                            }
                            .frame(width: rowTitleWidth, alignment: .leading)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)

                            ForEach(store.policyMatrix.agents) { agent in
                                let app = agent.feature_applicability[feat.featureId]
                                let status = app?.status ?? "not_applicable"
                                let tone: Color = {
                                    switch status {
                                    case "required": return p.blue
                                    case "supported": return p.mint
                                    case "per_account_verified", "warn_only": return p.amber
                                    default: return p.secondary
                                    }
                                }()
                                Text(tr(app?.summaryBadgeText ?? "不适用"))
                                    .font(WatchTypography.smallStrong)
                                    .foregroundStyle(tone)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(tone.opacity(0.11), in: RoundedRectangle(cornerRadius: 4))
                                    .frame(width: colWidth, alignment: .center)
                            }
                        }
                    }
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.border.opacity(0.55), lineWidth: 0.6))
        }
    }
}

// MARK: - View 1: Global Frozen-Header 2D Matrix Table (`(AgentId, PolicyId)`)

struct PolicyMatrixFrozenTableView: View {
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore?
    let p: Palette
    var onSelectAgentColumn: ((MatrixProjectedAgentMeta) -> Void)? = nil

    private let frozenLeftWidth: CGFloat = 256
    private let agentColWidth: CGFloat = 172

    private var groupedPolicies: [(key: String, title: String, symbol: String, rows: [MatrixProjectedPolicyRowMeta])] {
        let defs: [(String, String, String)] = [
            ("privilege", "专属特权与切号隔离", "lock.shield"),
            ("network_gate", "启动前网络与防漏门禁", "network.badge.shield.half.filled"),
            ("risk_action", "运行期异常响应档位", "bolt.shield"),
            ("collaboration", "跨账号会话同步与协作", "arrow.left.arrow.right.square")
        ]
        var knownKeys = Set<String>()
        var result: [(key: String, title: String, symbol: String, rows: [MatrixProjectedPolicyRowMeta])] = []
        for (gk, title, sym) in defs {
            knownKeys.insert(gk)
            let matching = store.policyMatrix.policies.filter { $0.group == gk }
            if !matching.isEmpty {
                result.append((gk, title, sym, matching))
            }
        }
        var dynamicOrder: [String] = []
        for row in store.policyMatrix.policies where !knownKeys.contains(row.group) {
            if !dynamicOrder.contains(row.group) {
                dynamicOrder.append(row.group)
            }
        }
        for gk in dynamicOrder {
            let matching = store.policyMatrix.policies.filter { $0.group == gk }
            if !matching.isEmpty {
                result.append((gk, gk, "square.grid.2x2", matching))
            }
        }
        return result
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                Text(tr("交叉点由 (AgentId, PolicyId) 唯一定位：全表、单列、单行与 CLI 读写同一份稀疏配置，修改单格仅重评该列依赖目标。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                Spacer()
            }

            HStack(alignment: .top, spacing: 0) {
                // Frozen Left Column: Header + Grouped Row Titles + Row Batch Action
                VStack(alignment: .leading, spacing: 0) {
                    HStack {
                        Text(tr("权限 ↓  Agent →"))
                            .font(WatchTypography.smallStrong)
                            .foregroundStyle(p.secondary)
                        Spacer()
                    }
                    .frame(width: frozenLeftWidth, height: 54)
                    .padding(.horizontal, 10)
                    .background(p.elevated.opacity(0.85))

                    ForEach(groupedPolicies, id: \.key) { section in
                        Divider()
                        HStack(spacing: 5) {
                            Image(systemName: section.symbol)
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundStyle(p.blue)
                            Text(tr(section.title))
                                .font(WatchTypography.smallStrong)
                                .foregroundStyle(p.secondary)
                            Spacer()
                        }
                        .frame(width: frozenLeftWidth, height: 28)
                        .padding(.horizontal, 10)
                        .background(p.elevated.opacity(0.42))

                        ForEach(section.rows) { row in
                            Divider()
                            HStack(spacing: 6) {
                                Image(systemName: row.symbol)
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundStyle(p.secondary)
                                    .frame(width: 15)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(tr(row.title))
                                        .font(WatchTypography.captionStrong)
                                        .foregroundStyle(p.text)
                                        .lineLimit(1)
                                    Text(tr(row.detail))
                                        .font(.system(size: 10.5))
                                        .foregroundStyle(p.tertiary)
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 4)
                                Button {
                                    store.activeRowBatchPolicyId = row.policy_id
                                } label: {
                                    Image(systemName: "slider.horizontal.2.square")
                                        .font(.system(size: 11.5, weight: .medium))
                                        .foregroundStyle(p.blue)
                                        .frame(width: 22, height: 22)
                                }
                                .buttonStyle(WatchPressButtonStyle())
                                .help(tr("整行批量编辑：选择多个产品统一设置 \(row.title)"))
                            }
                            .frame(width: frozenLeftWidth, height: 42)
                            .padding(.horizontal, 10)
                        }
                    }
                }
                .background(p.surface)

                Divider()

                // Horizontally Scrollable Product Columns with Frozen Column Headers
                ScrollView(.horizontal, showsIndicators: true) {
                    VStack(alignment: .leading, spacing: 0) {
                        HStack(spacing: 0) {
                            ForEach(store.policyMatrix.agents) { agent in
                                columnHeaderCell(agent)
                                    .frame(width: agentColWidth, height: 54)
                                Divider()
                            }
                        }
                        .background(p.elevated.opacity(0.85))

                        ForEach(groupedPolicies, id: \.key) { section in
                            Divider()
                            HStack(spacing: 0) {
                                ForEach(store.policyMatrix.agents) { _ in
                                    Color.clear.frame(width: agentColWidth, height: 28)
                                    Divider()
                                }
                            }
                            .background(p.elevated.opacity(0.42))

                            ForEach(section.rows) { row in
                                Divider()
                                HStack(spacing: 0) {
                                    ForEach(store.policyMatrix.agents) { agent in
                                        matrixValueCell(agent: agent, row: row)
                                            .frame(width: agentColWidth, height: 42)
                                        Divider()
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(p.border.opacity(0.65), lineWidth: 0.75)
            )
        }
    }

    private func columnHeaderCell(_ agent: MatrixProjectedAgentMeta) -> some View {
        VStack(spacing: 4) {
            HStack(spacing: 5) {
                if let prod = agent.monitoredProduct {
                    BrandLogo(brand: prod.brand, size: 13)
                } else {
                    Image(systemName: "terminal")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(p.secondary)
                }
                Button {
                    onSelectAgentColumn?(agent)
                } label: {
                    Text(agent.display_name)
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                }
                .buttonStyle(WatchPressButtonStyle())
                .help(tr("切换至 \(agent.display_name) 单列详情视图"))
            }

            HStack(spacing: 4) {
                Menu {
                    ForEach(store.policyMatrix.presets) { preset in
                        Button {
                            Task {
                                await store.previewColumnPresetProposal(
                                    agentId: agent.agent_id,
                                    presetId: preset.preset_id
                                )
                            }
                        } label: {
                            Label("\(tr(preset.title)) — \(tr(preset.summary))", systemImage: preset.symbol)
                        }
                    }
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: "wand.and.stars")
                            .font(.system(size: 9.5, weight: .semibold))
                        Text(tr("套用预设"))
                            .font(.system(size: 10.5, weight: .medium))
                    }
                    .foregroundStyle(p.blue)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1.5)
                    .background(p.blue.opacity(0.10), in: RoundedRectangle(cornerRadius: 4))
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .disabled(store.busy)
            }
        }
        .padding(.horizontal, 8)
    }

    @ViewBuilder
    private func matrixValueCell(agent: MatrixProjectedAgentMeta, row: MatrixProjectedPolicyRowMeta) -> some View {
        let cell = store.matrixCell(agentId: agent.agent_id, policyId: row.policy_id)
        let app = cell?.applicability
        let editable = app?.isEditable ?? false
        let isManagedVpn = monitor?.managedVpn.mode == .managed
        let notExecutedInManagedMode = isManagedVpn && row.policy_id == "require_routing"

        if !editable {
            VStack(spacing: 1) {
                Text(tr(app?.nonEditableLabel ?? "—"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.tertiary)
                if cell?.selection_state == "stored_inactive", let saved = cell?.stored_value {
                    Text(tr("保留原值: \(saved.displayLabel)"))
                        .font(.system(size: 9.5))
                        .foregroundStyle(p.amber)
                }
            }
            .help(tr(app?.localizedReason ?? "当前产品不适用此配置项"))
        } else if row.domain_kind == "enum" {
            let allowed = app?.allowed_values ?? row.enum_choices
            let currentVal = store.matrixStringValue(agentId: agent.agent_id, policyId: row.policy_id)
            let tint: Color = currentVal == "force" ? p.red : (currentVal == "close" ? p.amber : p.blue)
            Picker(
                "",
                selection: Binding<String>(
                    get: { currentVal },
                    set: { next in
                        Task {
                            await store.setMatrixEnumCell(
                                agentId: agent.agent_id,
                                policyId: row.policy_id,
                                actionValue: next
                            )
                        }
                    }
                )
            ) {
                ForEach(allowed, id: \.self) { choice in
                    Text(tr(MatrixValue.text(choice).displayLabel)).tag(choice)
                }
            }
            .labelsHidden()
            .controlSize(.small)
            .frame(width: 118)
            .tint(tint)
            .disabled(allowed.count < 2 || store.busy)
        } else if row.domain_kind == "integer" {
            let minVal = row.int_min ?? 0
            let maxVal = row.int_max ?? Int64.max
            let curInt = store.matrixIntValue(
                agentId: agent.agent_id,
                policyId: row.policy_id,
                fallback: row.unset_fallback?.intValue ?? minVal
            )
            Stepper(
                value: Binding<Int64>(
                    get: { curInt },
                    set: { next in
                        let clamped = min(max(next, minVal), maxVal)
                        Task {
                            await store.setMatrixIntCell(
                                agentId: agent.agent_id,
                                policyId: row.policy_id,
                                intValue: clamped
                            )
                        }
                    }
                ),
                in: minVal...maxVal
            ) {
                Text("\(curInt)")
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.text)
            }
            .controlSize(.small)
            .frame(width: 124)
            .disabled(store.busy)
        } else if row.domain_kind == "text" {
            let curTxt = store.matrixStringValue(
                agentId: agent.agent_id,
                policyId: row.policy_id,
                fallback: row.unset_fallback?.stringValue ?? ""
            )
            MatrixBoundedTextCellEditor(
                currentValue: curTxt,
                maxLen: row.max_text_len ?? 256,
                disabled: store.busy
            ) { next in
                Task {
                    await store.setMatrixTextCell(
                        agentId: agent.agent_id,
                        policyId: row.policy_id,
                        textValue: next
                    )
                }
            }
            .frame(width: 146)
        } else {
            let isChecked = store.matrixBoolValue(agentId: agent.agent_id, policyId: row.policy_id)
            HStack(spacing: 5) {
                Toggle(
                    "",
                    isOn: Binding<Bool>(
                        get: { isChecked },
                        set: { next in
                            Task {
                                await store.setMatrixBoolCell(
                                    agentId: agent.agent_id,
                                    policyId: row.policy_id,
                                    enabled: next
                                )
                            }
                        }
                    )
                )
                .toggleStyle(.checkbox)
                .labelsHidden()
                .disabled(store.busy)

                Text(isChecked ? "✓" : tr("关"))
                    .font(WatchTypography.smallStrong)
                    .foregroundStyle(isChecked ? p.mint : p.secondary)

                if notExecutedInManagedMode {
                    Text(tr("当前模式不执行"))
                        .font(.system(size: 9.5))
                        .foregroundStyle(p.secondary)
                        .padding(.horizontal, 4)
                        .padding(.vertical, 1)
                        .background(p.elevated, in: RoundedRectangle(cornerRadius: 3))
                } else if app?.isPartial == true {
                    Image(systemName: "info.circle")
                        .font(.system(size: 10))
                        .foregroundStyle(p.amber)
                        .help(tr(app?.localizedReason ?? ""))
                }
            }
        }
    }
}

// MARK: - View 2: Single-Agent Column Policy Panel (Shared by Settings Page & Account Workspace Sheet)

struct AgentPrivilegeCheckboxPanel: View {
    let agentId: String
    let fallbackTitle: String?
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette
    var compact: Bool = false
    var includeRiskActions: Bool = false

    init(
        agentId: String,
        store: SwitcherStore,
        monitor: MonitorStore? = nil,
        p: Palette,
        compact: Bool = false,
        includeRiskActions: Bool = false
    ) {
        self.agentId = agentId
        self.fallbackTitle = nil
        self.store = store
        self.monitor = monitor
        self.p = p
        self.compact = compact
        self.includeRiskActions = includeRiskActions
    }

    init(
        product: MonitoredProduct,
        store: SwitcherStore,
        monitor: MonitorStore? = nil,
        p: Palette,
        compact: Bool = false,
        includeRiskActions: Bool = false
    ) {
        self.agentId = store.matrixAgentId(for: product)
        self.fallbackTitle = product.title
        self.store = store
        self.monitor = monitor
        self.p = p
        self.compact = compact
        self.includeRiskActions = includeRiskActions
    }

    private var agentTitle: String {
        store.policyMatrix.agents.first(where: { $0.agent_id == agentId })?.display_name
            ?? fallbackTitle
            ?? agentId
    }

    private var columns: [GridItem] {
        [
            GridItem(.flexible(), spacing: 9, alignment: .top),
            GridItem(.flexible(), spacing: 9, alignment: .top)
        ]
    }

    private func rows(inGroup group: String) -> [MatrixProjectedPolicyRowMeta] {
        store.policyMatrix.policies.filter { $0.group == group }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: compact ? 10 : 12) {
            presetProposalToolbar

            let privRows = rows(inGroup: "privilege")
            if !privRows.isEmpty {
                booleanGroupSection(
                    title: "\(agentTitle) 专属特权与切号隔离",
                    symbol: "lock.shield",
                    items: privRows
                )
            }

            let gateRows = rows(inGroup: "network_gate")
            if !gateRows.isEmpty {
                booleanGroupSection(
                    title: "\(agentTitle) 启动前网络与环境门禁",
                    symbol: "checkmark.shield",
                    items: gateRows
                )
            }

            let collabRows = rows(inGroup: "collaboration")
            if !collabRows.isEmpty {
                booleanGroupSection(
                    title: "\(agentTitle) 跨账号对话同步",
                    symbol: "arrow.left.arrow.right.square",
                    items: collabRows
                )
            }

            let knownGroups: Set<String> = ["privilege", "network_gate", "collaboration", "risk_action"]
            let dynamicGroups = Array(Set(store.policyMatrix.policies.map(\.group).filter { !knownGroups.contains($0) })).sorted()
            ForEach(dynamicGroups, id: \.self) { dynGroup in
                let dynRows = rows(inGroup: dynGroup)
                if !dynRows.isEmpty {
                    booleanGroupSection(
                        title: "\(agentTitle) · \(dynGroup)",
                        symbol: "square.grid.2x2",
                        items: dynRows
                    )
                }
            }

            if includeRiskActions {
                let riskRows = rows(inGroup: "risk_action")
                if !riskRows.isEmpty {
                    Divider()
                    riskActionSection(items: riskRows)
                }
            }
        }
        .sheet(item: $store.activeMatrixPreview) { proposal in
            PolicyEditPreviewSheet(proposal: proposal, store: store, p: p)
        }
    }

    private var presetProposalToolbar: some View {
        HStack(spacing: 8) {
            Text(tr("预设提案（确认差异后写入）："))
                .font(WatchTypography.small.weight(.semibold))
                .foregroundStyle(p.secondary)

            ForEach(store.policyMatrix.presets) { preset in
                Button {
                    Task {
                        await store.previewColumnPresetProposal(
                            agentId: agentId,
                            presetId: preset.preset_id
                        )
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: preset.symbol)
                            .font(.system(size: 11, weight: .semibold))
                        Text(tr(preset.title))
                            .font(WatchTypography.small.weight(.semibold))
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .foregroundStyle(p.text)
                    .background(p.elevated, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(p.border.opacity(0.6), lineWidth: 0.6)
                    )
                }
                .buttonStyle(WatchPressButtonStyle())
                .disabled(store.busy)
                .help(tr(preset.summary))
            }
            Spacer(minLength: 0)
        }
    }

    private func booleanGroupSection(
        title: String,
        symbol: String,
        items: [MatrixProjectedPolicyRowMeta]
    ) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(alignment: .firstTextBaseline) {
                Label(tr(title), systemImage: symbol)
                    .font(compact ? WatchTypography.captionStrong : WatchTypography.bodyStrong)
                    .foregroundStyle(p.text)
                Spacer()
                if !compact {
                    Text(tr("单格原子提交 · 不影响其他列运行许可"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
            }
            LazyVGrid(columns: columns, spacing: 8) {
                ForEach(items) { row in
                    booleanPolicyCard(row)
                }
            }
        }
    }

    private func booleanPolicyCard(_ row: MatrixProjectedPolicyRowMeta) -> some View {
        let cell = store.matrixCell(agentId: agentId, policyId: row.policy_id)
        let app = cell?.applicability
        let editable = app?.isEditable ?? false
        let isManagedVpn = monitor?.managedVpn.mode == .managed
        let notExecutedInManagedMode = isManagedVpn && row.policy_id == "require_routing"
        // Never mask user's saved selection when Managed VPN mode is active (§10.2)!
        let isChecked = store.matrixBoolValue(agentId: agentId, policyId: row.policy_id)

        return HStack(alignment: .top, spacing: 9) {
            if !editable {
                Text("—")
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.tertiary)
                    .frame(width: 16)
                    .padding(.top, 1)
            } else if row.domain_kind == "boolean" {
                Toggle(
                    tr(row.title),
                    isOn: Binding<Bool>(
                        get: { isChecked },
                        set: { next in
                            Task {
                                await store.setMatrixBoolCell(
                                    agentId: agentId,
                                    policyId: row.policy_id,
                                    enabled: next
                                )
                            }
                        }
                    )
                )
                .toggleStyle(.checkbox)
                .labelsHidden()
                .disabled(store.busy)
                .padding(.top, 2)
            }

            VStack(alignment: .leading, spacing: 2.5) {
                HStack(spacing: 5) {
                    Image(systemName: row.symbol)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(editable && (row.domain_kind != "boolean" || isChecked) ? p.blue : p.secondary)
                    Text(tr(row.title))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(editable ? p.text : p.secondary)
                        .lineLimit(1)
                    if !editable {
                        Text(tr(app?.nonEditableLabel ?? "不适用"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .padding(.horizontal, 4)
                            .padding(.vertical, 1)
                            .background(p.elevated, in: RoundedRectangle(cornerRadius: 4))
                    } else if notExecutedInManagedMode {
                        Text(tr("当前模式不执行"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .padding(.horizontal, 4)
                            .padding(.vertical, 1)
                            .background(p.elevated, in: RoundedRectangle(cornerRadius: 4))
                    } else if cell?.selection_state == "unset" {
                        Text(tr("未设置"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.tertiary)
                    }
                    Spacer(minLength: 0)
                    if editable && row.domain_kind == "integer" {
                        let minVal = row.int_min ?? 0
                        let maxVal = row.int_max ?? Int64.max
                        let curInt = store.matrixIntValue(
                            agentId: agentId,
                            policyId: row.policy_id,
                            fallback: row.unset_fallback?.intValue ?? minVal
                        )
                        Stepper(
                            value: Binding<Int64>(
                                get: { curInt },
                                set: { next in
                                    let clamped = min(max(next, minVal), maxVal)
                                    Task {
                                        await store.setMatrixIntCell(
                                            agentId: agentId,
                                            policyId: row.policy_id,
                                            intValue: clamped
                                        )
                                    }
                                }
                            ),
                            in: minVal...maxVal
                        ) {
                            Text("\(curInt)")
                                .font(WatchTypography.monoSmall)
                        }
                        .controlSize(.small)
                        .disabled(store.busy)
                    } else if editable && row.domain_kind == "text" {
                        let curTxt = store.matrixStringValue(
                            agentId: agentId,
                            policyId: row.policy_id,
                            fallback: row.unset_fallback?.stringValue ?? ""
                        )
                        MatrixBoundedTextCellEditor(
                            currentValue: curTxt,
                            maxLen: row.max_text_len ?? 256,
                            disabled: store.busy
                        ) { next in
                            Task {
                                await store.setMatrixTextCell(
                                    agentId: agentId,
                                    policyId: row.policy_id,
                                    textValue: next
                                )
                            }
                        }
                        .frame(width: 140)
                    } else if editable && row.domain_kind == "enum" {
                        let allowed = app?.allowed_values ?? row.enum_choices
                        let selected = store.matrixStringValue(agentId: agentId, policyId: row.policy_id)
                        Picker("", selection: Binding<String>(
                            get: { selected },
                            set: { next in
                                Task {
                                    await store.setMatrixEnumCell(
                                        agentId: agentId,
                                        policyId: row.policy_id,
                                        actionValue: next
                                    )
                                }
                            }
                        )) {
                            ForEach(allowed, id: \.self) { act in
                                Text(tr(MatrixValue.text(act).displayLabel)).tag(act)
                            }
                        }
                        .labelsHidden()
                        .controlSize(.small)
                        .frame(width: 118)
                        .disabled(allowed.count < 2 || store.busy)
                    }
                    if !compact {
                        Button {
                            store.activeRowBatchPolicyId = row.policy_id
                        } label: {
                            Image(systemName: "slider.horizontal.2.square")
                                .font(.system(size: 11))
                                .foregroundStyle(p.secondary)
                        }
                        .buttonStyle(WatchPressButtonStyle())
                        .help(tr("整行批量设置 \(row.title)"))
                    }
                }
                Text(tr(editable ? row.detail : (app?.localizedReason ?? row.detail)))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(2)
            }
        }
        .padding(9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.elevated.opacity(editable ? 0.48 : 0.25), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(editable && (row.domain_kind != "boolean" || isChecked) ? p.blue.opacity(0.35) : p.border.opacity(0.45), lineWidth: 0.6)
        )
    }

    private func riskActionSection(items: [MatrixProjectedPolicyRowMeta]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label(tr("\(agentTitle) 运行期异常响应档位"), systemImage: "bolt.shield")
                    .font(WatchTypography.bodyStrong)
                    .foregroundStyle(p.text)
                Spacer()
            }
            VStack(spacing: 0) {
                ForEach(Array(items.enumerated()), id: \.element.id) { idx, row in
                    if idx > 0 { Divider() }
                    let cell = store.matrixCell(agentId: agentId, policyId: row.policy_id)
                    let allowed = cell?.applicability.allowed_values ?? row.enum_choices
                    let selected = store.matrixStringValue(agentId: agentId, policyId: row.policy_id)
                    let tint: Color = selected == "force" ? p.red : (selected == "close" ? p.amber : p.blue)
                    HStack(spacing: 12) {
                        Image(systemName: row.symbol)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(tint)
                            .frame(width: 18)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(tr(row.title))
                                .font(WatchTypography.captionStrong)
                                .foregroundStyle(p.text)
                            Text(tr(row.detail))
                                .font(WatchTypography.small)
                                .foregroundStyle(p.secondary)
                        }
                        Spacer(minLength: 8)
                        Button {
                            store.activeRowBatchPolicyId = row.policy_id
                        } label: {
                            Text(tr("批量…"))
                                .font(WatchTypography.small)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)

                        Picker(
                            tr(row.title),
                            selection: Binding<String>(
                                get: { selected },
                                set: { next in
                                    Task {
                                        await store.setMatrixEnumCell(
                                            agentId: agentId,
                                            policyId: row.policy_id,
                                            actionValue: next
                                        )
                                    }
                                }
                            )
                        ) {
                            ForEach(allowed, id: \.self) { act in
                                Text(tr(MatrixValue.text(act).displayLabel)).tag(act)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 136)
                        .disabled(allowed.count < 2 || store.busy)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                }
            }
            .background(p.elevated.opacity(0.32), in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.5), lineWidth: 0.6))
        }
    }
}

// MARK: - View 3: Single-Row Batch Edit Sheet (`PolicyRowBatchEditSheet`)

struct PolicyRowBatchEditSheet: View {
    let row: MatrixProjectedPolicyRowMeta
    @ObservedObject var store: SwitcherStore
    let p: Palette

    @State private var selectedAgents: Set<String> = []
    @State private var targetBool: Bool = true
    @State private var targetEnum: String = "close"
    @State private var targetInt: Int64 = 0
    @State private var targetText: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label(tr("整行批量编辑 · \(row.title)"), systemImage: row.symbol)
                    .font(WatchTypography.title)
                    .foregroundStyle(p.text)
                Spacer()
                Button(tr("关闭")) {
                    store.activeRowBatchPolicyId = nil
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            Text(tr(row.detail))
                .font(WatchTypography.caption)
                .foregroundStyle(p.secondary)

            Divider()

            HStack(spacing: 12) {
                Text(tr("目标设定值："))
                    .font(WatchTypography.captionStrong)
                if row.domain_kind == "enum" {
                    Picker("", selection: $targetEnum) {
                        ForEach(row.enum_choices, id: \.self) { c in
                            Text(tr(MatrixValue.text(c).displayLabel)).tag(c)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 160)
                } else if row.domain_kind == "integer" {
                    let minVal = row.int_min ?? 0
                    let maxVal = row.int_max ?? Int64.max
                    Stepper(value: $targetInt, in: minVal...maxVal) {
                        Text("\(targetInt) (\(minVal) ~ \(maxVal))")
                            .font(WatchTypography.monoSmall)
                    }
                    .frame(width: 220)
                } else if row.domain_kind == "text" {
                    let limit = row.max_text_len ?? 256
                    TextField(tr("最多 \(limit) 字符"), text: $targetText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 240)
                } else {
                    Picker("", selection: $targetBool) {
                        Text(tr("✓ 开启")).tag(true)
                        Text(tr("关（明确关闭）")).tag(false)
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 220)
                }
                Spacer()
            }

            Text(tr("选择要纳入本次清单的产品列（仅锁定所选当前产品，不波及未来新增产品）："))
                .font(WatchTypography.smallStrong)
                .foregroundStyle(p.secondary)

            VStack(spacing: 6) {
                ForEach(store.policyMatrix.agents) { agent in
                    let cell = store.matrixCell(agentId: agent.agent_id, policyId: row.policy_id)
                    let editable = cell?.applicability.isEditable ?? false
                    let currentDesc = cell?.effective_value?.displayLabel ?? (cell?.applicability.nonEditableLabel ?? "—")
                    HStack(spacing: 10) {
                        Toggle(
                            "",
                            isOn: Binding<Bool>(
                                get: { selectedAgents.contains(agent.agent_id) },
                                set: { on in
                                    if on { selectedAgents.insert(agent.agent_id) }
                                    else { selectedAgents.remove(agent.agent_id) }
                                }
                            )
                        )
                        .toggleStyle(.checkbox)
                        .labelsHidden()

                        Text(agent.display_name)
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)

                        if !editable {
                            Badge(text: cell?.applicability.localizedReason ?? "不适用", color: p.amber)
                        }
                        Spacer()
                        Text(tr("当前: \(currentDesc)"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 7))
                }
            }

            HStack {
                Button(tr("全选产品")) {
                    selectedAgents = Set(store.policyMatrix.agents.map(\.agent_id))
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()

                Button {
                    let val: MatrixValue = {
                        switch row.domain_kind {
                        case "enum": return .text(targetEnum)
                        case "integer": return .int(targetInt)
                        case "text": return .text(String(targetText.prefix(row.max_text_len ?? 256)))
                        default: return .bool(targetBool)
                        }
                    }()
                    let ordered = store.policyMatrix.agents.map(\.agent_id).filter { selectedAgents.contains($0) }
                    Task {
                        await store.previewRowBatchProposal(
                            policyId: row.policy_id,
                            agentIds: ordered,
                            value: val
                        )
                    }
                } label: {
                    Text(tr("预览修改清单与排除项…"))
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.borderedProminent)
                .disabled(selectedAgents.isEmpty || store.busy)
            }
        }
        .padding(18)
        .frame(width: 540)
        .onAppear {
            selectedAgents = Set(store.policyMatrix.agents.map(\.agent_id))
            if let firstChoice = row.enum_choices.first(where: { $0 == "close" }) ?? row.enum_choices.first {
                targetEnum = firstChoice
            }
            targetInt = row.unset_fallback?.intValue ?? row.int_min ?? 0
            targetText = row.unset_fallback?.stringValue ?? ""
        }
    }
}

private struct MatrixBoundedTextCellEditor: View {
    let currentValue: String
    let maxLen: Int
    let disabled: Bool
    let onCommit: (String) -> Void

    @State private var draft: String = ""

    var body: some View {
        HStack(spacing: 4) {
            TextField("", text: $draft)
                .textFieldStyle(.roundedBorder)
                .controlSize(.small)
                .disabled(disabled)
                .onSubmit {
                    commitIfChanged()
                }
            if draft != currentValue {
                Button(tr("保存")) {
                    commitIfChanged()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.mini)
                .disabled(disabled || draft.count > maxLen)
            }
        }
        .onAppear {
            draft = currentValue
        }
        .onChange(of: currentValue) { _, next in
            draft = next
        }
    }

    private func commitIfChanged() {
        guard draft != currentValue, draft.count <= maxLen else { return }
        onCommit(draft)
    }
}

// MARK: - Unified Proposal Diff & Force Confirmation Sheet (`PolicyEditPreviewSheet`)

struct PolicyEditPreviewSheet: View {
    let proposal: MatrixPendingProposal
    @ObservedObject var store: SwitcherStore
    let p: Palette

    @State private var confirmedForceCells: Set<String> = []

    private var allForceConfirmed: Bool {
        Set(proposal.preview.required_force_confirmations).isSubset(of: confirmedForceCells)
    }

    private func policyTitle(_ pid: String) -> String {
        store.policyMatrix.policies.first(where: { $0.policy_id == pid })?.title ?? pid
    }

    private func agentTitle(_ aid: String) -> String {
        store.policyMatrix.agents.first(where: { $0.agent_id == aid })?.display_name ?? aid
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr(proposal.title))
                        .font(WatchTypography.title)
                        .foregroundStyle(p.text)
                    Text(tr(proposal.subtitle))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                Badge(text: "基线修订 #\(proposal.preview.base_revision)", color: p.secondary)
            }

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if !proposal.preview.closing_protections.isEmpty {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(p.amber)
                            Text(tr("注意：本次提案将关闭或放宽 \(proposal.preview.closing_protections.count) 项现有保护要求，请逐项核对。"))
                                .font(WatchTypography.smallStrong)
                                .foregroundStyle(p.amber)
                        }
                        .padding(9)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(p.amber.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                    }

                    if proposal.preview.changes.isEmpty {
                        Text(tr("所选范围内没有实际配置变化，无需写入。"))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.secondary)
                            .padding(.vertical, 8)
                    } else {
                        Text(tr("将写入的交叉点变更（共 \(proposal.preview.changes.count) 项）："))
                            .font(WatchTypography.captionStrong)

                        ForEach(proposal.preview.changes) { diff in
                            HStack(spacing: 10) {
                                Text("\(agentTitle(diff.agent_id)) · \(tr(policyTitle(diff.policy_id)))")
                                    .font(WatchTypography.captionStrong)
                                    .foregroundStyle(p.text)
                                if diff.closes_existing_protection {
                                    Badge(text: "放宽保护", color: p.amber)
                                }
                                Spacer()
                                Text("\(tr(diff.effective_old_value?.displayLabel ?? "未设置")) → \(tr(diff.new_value.displayLabel))")
                                    .font(WatchTypography.monoSmall)
                                    .foregroundStyle(diff.closes_existing_protection ? p.amber : p.mint)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(p.elevated.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }

                    if !proposal.preview.required_force_confirmations.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(tr("强退 (Force / SIGKILL) 逐项授权确认："))
                                .font(WatchTypography.captionStrong)
                                .foregroundStyle(p.red)
                            ForEach(proposal.preview.required_force_confirmations, id: \.self) { cellKey in
                                let parts = cellKey.split(separator: ":", maxSplits: 1).map(String.init)
                                let labelText = parts.count == 2
                                    ? "\(agentTitle(parts[0])) · \(tr(policyTitle(parts[1])))"
                                    : cellKey
                                Toggle(
                                    isOn: Binding<Bool>(
                                        get: { confirmedForceCells.contains(cellKey) },
                                        set: { on in
                                            if on { confirmedForceCells.insert(cellKey) }
                                            else { confirmedForceCells.remove(cellKey) }
                                        }
                                    )
                                ) {
                                    Text(tr("我确认在异常触发时对 \(labelText) 立即执行强制结束（可能丢失未保存内容）"))
                                        .font(WatchTypography.small)
                                }
                                .toggleStyle(.checkbox)
                            }
                        }
                        .padding(10)
                        .background(p.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    }

                    if !proposal.preview.excluded.isEmpty {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(tr("不适用或不支持的排除项（共 \(proposal.preview.excluded.count) 项，提交时保持原状）："))
                                .font(WatchTypography.smallStrong)
                                .foregroundStyle(p.secondary)
                            ForEach(proposal.preview.excluded) { ex in
                                HStack {
                                    Text("\(agentTitle(ex.agent_id)) · \(tr(policyTitle(ex.policy_id)))")
                                        .font(WatchTypography.small)
                                    Spacer()
                                    Text(ex.reason_code)
                                        .font(WatchTypography.monoSmall)
                                        .foregroundStyle(p.tertiary)
                                }
                            }
                        }
                    }

                    if !proposal.preview.uncovered_policies.isEmpty {
                        let names = proposal.preview.uncovered_policies.map { tr(policyTitle($0)) }.joined(separator: "、")
                        Text(tr("未覆盖并保留原值的独立权限行：\(names)"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.tertiary)
                    }
                }
            }
            .frame(maxHeight: 360)

            Divider()

            HStack {
                Button(tr("取消")) {
                    store.activeMatrixPreview = nil
                }
                .buttonStyle(.bordered)

                Spacer()

                Button {
                    Task {
                        await store.commitMatrixProposal(
                            proposal,
                            confirmedForceCells: confirmedForceCells
                        )
                    }
                } label: {
                    Text(tr(proposal.preview.changes.isEmpty ? "无变更关闭" : "确认原子提交 (\(proposal.preview.changes.count) 项)"))
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.busy || !allForceConfirmed)
            }
        }
        .padding(18)
        .frame(width: 580)
    }
}
