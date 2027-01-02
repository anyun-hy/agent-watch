import SwiftUI
import AppKit
import UniformTypeIdentifiers

// MARK: - Cross-Account Conversation Sync 4-Layer Authorization & Standalone Export/Import UI (§2, §10.2, §10.3, R31–R35)

struct RegisteredSyncSlotOption: Identifiable, Equatable {
    let slot: String
    let label: String

    var id: String { slot }
}

struct ConversationSyncWorkspaceSheet: View {
    let agentId: String
    let agentTitle: String
    @ObservedObject var store: SwitcherStore
    let p: Palette
    var onClose: () -> Void

    init(
        product: MonitoredProduct,
        store: SwitcherStore,
        p: Palette,
        onClose: @escaping () -> Void
    ) {
        self.agentId = product.accountProductArg
        self.agentTitle = product.title
        self.store = store
        self.p = p
        self.onClose = onClose
    }

    init(
        agentId: String,
        agentTitle: String,
        store: SwitcherStore,
        p: Palette,
        onClose: @escaping () -> Void
    ) {
        self.agentId = agentId
        self.agentTitle = agentTitle
        self.store = store
        self.p = p
        self.onClose = onClose
    }

    @State private var registeredSlots: [RegisteredSyncSlotOption] = []
    @State private var sourceSlot: String = ""
    @State private var targetSlot: String = ""
    @State private var loading: Bool = false
    @State private var syncInFlight: Bool = false
    @State private var revokeInFlight: Bool = false
    @State private var requestGeneration: UInt64 = 0
    @State private var activeSyncGeneration: UInt64 = 0

    // Rust-authoritative responses (zero Swift capability/conflict guessing!)
    @State private var listMeta: ConversationListResponseModel? = nil
    @State private var authMeta: ConversationAuthShowResponseModel? = nil
    @State private var previewDiffLines: [String] = []
    @State private var pendingOneShotGrantId: String? = nil
    @State private var pendingOneShotOperationId: String? = nil

    // 4-Layer user selections: manual, auto, and temporary export checkboxes are strictly independent (R31)!
    @State private var directionEnabled: Bool = false
    @State private var manualSelectedIds: Set<String> = []
    @State private var autoSelectedIds: Set<String> = []
    @State private var exportSelectedIds: Set<String> = []
    @State private var allowManualSync: Bool = true
    @State private var autoSyncAfterSwitch: Bool = false
    @State private var allowDegradedMode: Bool = false

    @State private var statusBanner: String = ""
    @State private var isErrorBanner: Bool = false

    private var syncPolicyEnabled: Bool {
        if let auth = authMeta {
            return auth.conversation_sync_policy_enabled
        }
        if let list = listMeta {
            return list.conversation_sync_policy_enabled
        }
        return store.matrixBoolValue(agentId: agentId, policyId: "conversation_sync")
    }

    private var continuationGrade: String {
        authMeta?.target_continuation_grade
            ?? listMeta?.target_continuation_grade
            ?? "pending_verification"
    }

    private var continuationLabel: String {
        authMeta?.target_continuation_label
            ?? listMeta?.target_continuation_label
            ?? "待核验（请先加载已保存的目标账号）"
    }

    private var targetAllowsNativeImport: Bool {
        continuationGrade == "verified_continuable"
            || continuationGrade == "pending_verification"
            || continuationGrade == "view_only"
    }

    private var selectionAuthorizedForManualSync: Bool {
        let effective = Set(authMeta?.effective_manual_conversation_ids ?? [])
        return !manualExecutionIds.isEmpty && manualExecutionIds.isSubset(of: effective)
    }

    private var manualExecutionIds: Set<String> {
        manualSelectedIds.intersection(Set(listMeta?.conversations.map(\.conversation_id) ?? []))
    }

    private var importTarget: (archive: String, revision: UInt64, domain: String, epoch: UInt64)? {
        if authMeta?.target_slot == targetSlot,
           let archive = authMeta?.target_archive_id, let revision = authMeta?.target_archive_revision,
           let domain = authMeta?.target_data_domain, let epoch = authMeta?.conversation_sync_policy_epoch,
           !archive.isEmpty, revision > 0, !domain.isEmpty {
            return (archive, revision, domain, epoch)
        }
        if listMeta?.slot == targetSlot,
           let archive = listMeta?.archive_id, let revision = listMeta?.archive_revision,
           let domain = listMeta?.data_domain, let epoch = listMeta?.conversation_sync_policy_epoch,
           !archive.isEmpty, revision > 0, !domain.isEmpty {
            return (archive, revision, domain, epoch)
        }
        return nil
    }

    private var authStatusDisplay: (text: String, color: Color) {
        switch authMeta?.authorization_status {
        case "saved":
            if authMeta?.auto_sync_paused_reconfirm_required == true {
                return ("已保存手动（自动同步待重新确认 · v\(authMeta?.revision ?? 0)）", p.amber)
            }
            return ("已保存（修订 v\(authMeta?.revision ?? 0)）", p.mint)
        case "reconfirmation_required":
            return ("旧版混合授权已暂停自动同步（请分别确认手动与自动范围）", p.amber)
        case "archive_identity_pending":
            return ("账号归档身份待确认（请先刷新账号页核验）", p.amber)
        case "frozen":
            return ("已冻结（涉及解绑或身份变更）", p.red)
        case "revoked":
            return ("已撤销", p.amber)
        case "unconfigured":
            return ("待配置持续授权（或预览确认单次同步）", p.secondary)
        default:
            return ("待读取核验", p.secondary)
        }
    }

    private var lastExecutionSummary: String {
        guard let last = authMeta?.last_execution else {
            return "暂无该方向的同步执行记录"
        }
        let date = Date(timeIntervalSince1970: TimeInterval(last.executed_at_ms) / 1000.0)
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm:ss"
        let ts = formatter.string(from: date)
        let forkText = last.forked_count > 0 ? " · 冲突分支 \(last.forked_count)" : ""
        let cancelCount = last.cancelled_count ?? 0
        let failCount = last.failed_count ?? 0
        let pendingCount = last.pending_verification_count ?? 0
        let extraCounts = (cancelCount + failCount + pendingCount) > 0
            ? " · 已取消 \(cancelCount) · 失败 \(failCount) · 待核验 \(pendingCount)"
            : ""
        return "\(ts) · 新建 \(last.created_count) · 追加 \(last.appended_count)\(forkText) · 跳过 \(last.unchanged_count)\(extraCounts)"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection

            featurePermissionBar

            Divider()

            if registeredSlots.isEmpty {
                emptyRegisteredAccountsPlaceholder
            } else {
                slotDirectionAndScopeSection
            }

            if !previewDiffLines.isEmpty {
                previewDiffCard
            }

            if !statusBanner.isEmpty {
                Text(statusBanner)
                    .font(WatchTypography.smallStrong)
                    .foregroundStyle(isErrorBanner ? p.red : p.mint)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background((isErrorBanner ? p.red : p.mint).opacity(0.09), in: RoundedRectangle(cornerRadius: 7))
            }

            Divider()

            footerActionRow
        }
        .padding(18)
        .frame(width: 720)
        .task {
            await resolveRegisteredSlotsFromAuthoritativeState()
            await reloadPairState()
        }
    }

    private var headerSection: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(tr("跨账号会话同步"))
                    .font(WatchTypography.title)
                    .foregroundStyle(p.text)
                Text(tr("当前产品：\(agentTitle) · 四层独立授权（功能权限 / 单向关系 / 手动与自动独立对话范围 / 触发方式）· 零凭据复制"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
            Spacer()
            Button(tr("关闭")) {
                onClose()
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
    }

    private var featurePermissionBar: some View {
        HStack(spacing: 10) {
            Text(tr("功能权限"))
                .font(WatchTypography.captionStrong)
                .foregroundStyle(p.text)
            Toggle(
                tr("允许跨账号会话同步"),
                isOn: Binding<Bool>(
                    get: { syncPolicyEnabled },
                    set: { next in
                        Task {
                            await store.setMatrixBoolCell(
                                agentId: agentId,
                                policyId: "conversation_sync",
                                enabled: next
                            )
                            await reloadPairState()
                        }
                    }
                )
            )
            .toggleStyle(.checkbox)
            .font(WatchTypography.caption)
            .disabled(loading)

            Spacer()

            Badge(
                text: syncPolicyEnabled ? "产品矩阵：已开启" : "产品矩阵：已关闭（仍可撤权或导出会话）",
                color: syncPolicyEnabled ? p.mint : p.amber
            )
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(p.elevated.opacity(0.65), in: RoundedRectangle(cornerRadius: 8))
    }

    private var emptyRegisteredAccountsPlaceholder: some View {
        VStack(spacing: 8) {
            Image(systemName: "person.crop.circle.badge.exclamationmark")
                .font(.system(size: 24))
                .foregroundStyle(p.amber)
            Text(tr("当前产品暂无已保存的归档账号"))
                .font(WatchTypography.captionStrong)
                .foregroundStyle(p.text)
            Text(tr("请先在账号与切号页面保存至少两个归档账号后再配置跨账号同步关系（系统不会生成虚拟槽位）。"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
        }
        .frame(maxWidth: .infinity, minHeight: 190)
    }

    private var slotDirectionAndScopeSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                HStack(spacing: 6) {
                    Text(tr("来源账号"))
                        .font(WatchTypography.captionStrong)
                    Picker("", selection: $sourceSlot) {
                        ForEach(registeredSlots) { opt in
                            Text(opt.label).tag(opt.slot)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 180)
                    .onChange(of: sourceSlot) {
                        handleSlotSelectionChanged(resetConversationChecks: true)
                    }
                }

                Image(systemName: "arrow.right")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundStyle(p.secondary)

                HStack(spacing: 6) {
                    Text(tr("目标账号"))
                        .font(WatchTypography.captionStrong)
                    Picker("", selection: $targetSlot) {
                        ForEach(registeredSlots) { opt in
                            Text(opt.label).tag(opt.slot)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 180)
                    .onChange(of: targetSlot) {
                        handleSlotSelectionChanged(resetConversationChecks: true)
                    }
                }

                Spacer()

                Button {
                    Task { await reloadPairState() }
                } label: {
                    Label(tr("刷新"), systemImage: "arrow.clockwise")
                        .font(WatchTypography.smallStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(loading)
            }

            if registeredSlots.count < 2 {
                Text(tr("当前仅保存 1 个归档账号：可在导出列勾选对话导出本地 JSON 会话包；保存第 2 个归档账号后即可配置单向同步授权。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.amber)
            } else if sourceSlot == targetSlot {
                Text(tr("来源账号与目标账号不能相同，请选择两个不同的已保存账号。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.amber)
            } else {
                Toggle(isOn: $directionEnabled) {
                    Text(tr("允许 \(sourceSlot) → \(targetSlot) 同步（单向绑定稳定归档身份，不反向或传递授权）"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                }
                .toggleStyle(.checkbox)
                .disabled(loading || (!syncPolicyEnabled && !directionEnabled))
            }

            conversationChecklistArea

            VStack(alignment: .leading, spacing: 6) {
                Text(tr("触发方式"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                HStack(spacing: 18) {
                    Toggle(isOn: $allowManualSync) {
                        Text(tr("允许手动同步"))
                            .font(WatchTypography.small)
                    }
                    .toggleStyle(.checkbox)
                    .disabled(loading || (!syncPolicyEnabled && !allowManualSync))

                    Toggle(isOn: $autoSyncAfterSwitch) {
                        Text(tr("切号后自动同步"))
                            .font(WatchTypography.small)
                    }
                    .toggleStyle(.checkbox)
                    .disabled(loading || !targetAllowsNativeImport || (!syncPolicyEnabled && !autoSyncAfterSwitch))
                }

                if continuationGrade == "view_only" {
                    Toggle(isOn: $allowDegradedMode) {
                        Text(tr("已知晓目标仅支持查看对话副本（不承诺原生续聊），确认允许查看模式写入"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.amber)
                    }
                    .toggleStyle(.checkbox)
                }
            }

            statusSummaryCard
        }
    }

    @ViewBuilder
    private var conversationChecklistArea: some View {
        let validPair = registeredSlots.count >= 2 && !sourceSlot.isEmpty && !targetSlot.isEmpty && sourceSlot != targetSlot
        if loading {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(tr("正在从 Rust 服务核验本地会话与授权状态…"))
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
            }
            .frame(maxWidth: .infinity, minHeight: 145)
        } else if let items = listMeta?.conversations, !items.isEmpty {
            HStack(spacing: 10) {
                Text(tr("对话授权与导出（手动 \(manualSelectedIds.count) · 自动 \(autoSelectedIds.count) · 导出 \(exportSelectedIds.count) / 共 \(items.count) 段）"))
                    .font(WatchTypography.captionStrong)
                Spacer()
                if validPair {
                    Button(tr(manualSelectedIds.isEmpty ? "全选手动" : "清空手动")) {
                        pendingOneShotGrantId = nil
                        if manualSelectedIds.isEmpty {
                            manualSelectedIds = Set(items.map(\.conversation_id))
                        } else {
                            manualSelectedIds.removeAll()
                        }
                    }
                    .buttonStyle(.borderless)
                    .font(WatchTypography.smallStrong)

                    Button(tr(autoSelectedIds.isEmpty ? "全选自动" : "清空自动")) {
                        if autoSelectedIds.isEmpty {
                            autoSelectedIds = Set(items.map(\.conversation_id))
                        } else {
                            autoSelectedIds.removeAll()
                        }
                    }
                    .buttonStyle(.borderless)
                    .font(WatchTypography.smallStrong)
                }
                Button(tr(exportSelectedIds.isEmpty ? "全选导出" : "清空导出")) {
                    if exportSelectedIds.isEmpty {
                        exportSelectedIds = Set(items.map(\.conversation_id))
                    } else {
                        exportSelectedIds.removeAll()
                    }
                }
                .buttonStyle(.borderless)
                .font(WatchTypography.smallStrong)
            }

            HStack(spacing: 8) {
                Text(tr("指定对话"))
                    .font(WatchTypography.smallStrong)
                    .foregroundStyle(p.secondary)
                Spacer()
                if validPair {
                    Text(tr("手动同步"))
                        .font(WatchTypography.smallStrong)
                        .foregroundStyle(p.secondary)
                        .frame(width: 64, alignment: .center)
                    Text(tr("切号自动"))
                        .font(WatchTypography.smallStrong)
                        .foregroundStyle(p.secondary)
                        .frame(width: 64, alignment: .center)
                }
                Text(tr("文件导出"))
                    .font(WatchTypography.smallStrong)
                    .foregroundStyle(p.secondary)
                    .frame(width: 64, alignment: .center)
            }
            .padding(.horizontal, 10)

            ScrollView {
                VStack(spacing: 5) {
                    ForEach(items) { conv in
                        let manualChecked = manualSelectedIds.contains(conv.conversation_id)
                        let autoChecked = autoSelectedIds.contains(conv.conversation_id)
                        let exportChecked = exportSelectedIds.contains(conv.conversation_id)
                        let rowHighlighted = manualChecked || autoChecked || exportChecked
                        HStack(alignment: .center, spacing: 8) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(conv.title)
                                        .font(WatchTypography.captionStrong)
                                        .foregroundStyle(p.text)
                                        .lineLimit(1)
                                    Spacer()
                                    Text(tr("\(conv.message_count) 条消息"))
                                        .font(WatchTypography.monoSmall)
                                        .foregroundStyle(p.secondary)
                                }
                                if !conv.preview_snippet.isEmpty {
                                    Text(conv.preview_snippet)
                                        .font(WatchTypography.small)
                                        .foregroundStyle(p.secondary)
                                        .lineLimit(1)
                                }
                            }

                            if validPair {
                                Toggle(
                                    "",
                                    isOn: Binding<Bool>(
                                        get: { manualChecked },
                                        set: { on in
                                            pendingOneShotGrantId = nil
                                            if on { manualSelectedIds.insert(conv.conversation_id) }
                                            else { manualSelectedIds.remove(conv.conversation_id) }
                                        }
                                    )
                                )
                                .toggleStyle(.checkbox)
                                .labelsHidden()
                                .frame(width: 64, alignment: .center)

                                Toggle(
                                    "",
                                    isOn: Binding<Bool>(
                                        get: { autoChecked },
                                        set: { on in
                                            if on { autoSelectedIds.insert(conv.conversation_id) }
                                            else { autoSelectedIds.remove(conv.conversation_id) }
                                        }
                                    )
                                )
                                .toggleStyle(.checkbox)
                                .labelsHidden()
                                .frame(width: 64, alignment: .center)
                                .disabled(!targetAllowsNativeImport)
                            }

                            Toggle(
                                "",
                                isOn: Binding<Bool>(
                                    get: { exportChecked },
                                    set: { on in
                                        if on { exportSelectedIds.insert(conv.conversation_id) }
                                        else { exportSelectedIds.remove(conv.conversation_id) }
                                    }
                                )
                            )
                            .toggleStyle(.checkbox)
                            .labelsHidden()
                            .frame(width: 64, alignment: .center)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(
                            rowHighlighted ? p.blue.opacity(0.08) : p.elevated.opacity(0.45),
                            in: RoundedRectangle(cornerRadius: 7)
                        )
                    }
                }
            }
            .frame(minHeight: 140, maxHeight: 210)
        } else {
            VStack(spacing: 5) {
                Image(systemName: "bubble.left.and.bubble.right")
                    .font(.system(size: 20))
                    .foregroundStyle(p.tertiary)
                Text(tr("来源槽位 \(sourceSlot) 暂无已验证归属的本地对话记录"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.secondary)
            }
            .frame(maxWidth: .infinity, minHeight: 120)
        }
    }

    private var statusSummaryCard: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Text(tr("目标能力："))
                    .font(WatchTypography.smallStrong)
                    .foregroundStyle(p.secondary)
                Text(tr(continuationLabel))
                    .font(WatchTypography.smallStrong)
                    .foregroundStyle(continuationGrade == "verified_continuable" ? p.mint : p.text)
            }
            HStack(spacing: 8) {
                Text(tr("授权状态："))
                    .font(WatchTypography.smallStrong)
                    .foregroundStyle(p.secondary)
                Text(tr(authStatusDisplay.text))
                    .font(WatchTypography.smallStrong)
                    .foregroundStyle(authStatusDisplay.color)
            }
            HStack(spacing: 8) {
                Text(tr("最近执行："))
                    .font(WatchTypography.smallStrong)
                    .foregroundStyle(p.secondary)
                Text(tr(lastExecutionSummary))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.elevated.opacity(0.55), in: RoundedRectangle(cornerRadius: 8))
    }

    private var previewDiffCard: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(tr("差异预览（只读核验，尚未写入目标账号）："))
                .font(WatchTypography.smallStrong)
                .foregroundStyle(p.blue)
            ForEach(previewDiffLines, id: \.self) { line in
                Text(line)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.blue.opacity(0.07), in: RoundedRectangle(cornerRadius: 7))
    }

    private var footerActionRow: some View {
        let validPair = registeredSlots.count >= 2 && !sourceSlot.isEmpty && !targetSlot.isEmpty && sourceSlot != targetSlot
        let savedAuthorized = selectionAuthorizedForManualSync
        let canPreviewOneShot = !savedAuthorized && authMeta?.can_preview_one_shot == true
        let busyNonRevoke = loading || syncInFlight || revokeInFlight
        let selectedRevokeScope = Array(manualSelectedIds.union(autoSelectedIds)).sorted()
        return HStack(spacing: 8) {
            Button {
                exportSelectedToFile()
            } label: {
                Label(tr("导出会话"), systemImage: "square.and.arrow.up")
                    .font(WatchTypography.captionStrong)
            }
            .buttonStyle(.bordered)
            .disabled(busyNonRevoke || sourceSlot.isEmpty || exportSelectedIds.isEmpty)

            if importTarget != nil && targetAllowsNativeImport {
                Button {
                    importFromFileIntoTarget()
                } label: {
                    Label(tr("导入文件"), systemImage: "square.and.arrow.down")
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.bordered)
                .disabled(busyNonRevoke || !syncPolicyEnabled)
            }

            Spacer()

            Button {
                Task { await previewSyncDiff(mintOneShot: canPreviewOneShot) }
            } label: {
                Text(tr(canPreviewOneShot ? "预览单次同步" : "预览差异"))
                    .font(WatchTypography.captionStrong)
            }
            .buttonStyle(.bordered)
            .disabled(busyNonRevoke || !validPair || (!savedAuthorized && !canPreviewOneShot)
                      || manualExecutionIds.isEmpty || !targetAllowsNativeImport)

            Button {
                Task { await saveAuthorizationOnly() }
            } label: {
                Text(tr("保存授权"))
                    .font(WatchTypography.captionStrong)
            }
            .buttonStyle(.bordered)
            .disabled(busyNonRevoke || !validPair || (!syncPolicyEnabled && authMeta?.relation == nil))

            // R78: Revoke controls remain enabled while `syncInFlight == true` so the user can stop
            // uncommitted items mid-batch, and partial vs full-direction revoke are explicitly separated!
            if !selectedRevokeScope.isEmpty {
                Button {
                    Task { await revokeSelectedConversations(selectedRevokeScope) }
                } label: {
                    Text(tr("撤销所选 (\(selectedRevokeScope.count))"))
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.bordered)
                .disabled(loading || revokeInFlight || !validPair || (authMeta?.relation == nil && pendingOneShotGrantId == nil))
            }

            Button {
                Task { await revokeAuthorization() }
            } label: {
                Text(tr("撤销整个方向"))
                    .font(WatchTypography.captionStrong)
            }
            .buttonStyle(.bordered)
            .disabled(loading || revokeInFlight || !validPair || (authMeta?.relation == nil && pendingOneShotGrantId == nil))

            Button {
                Task { await executeAuthorizedSyncNow() }
            } label: {
                Text(tr(syncInFlight ? "同步执行中…" : (pendingOneShotGrantId != nil && !savedAuthorized ? "确认单次同步" : "立即同步")))
                    .font(WatchTypography.captionStrong)
            }
            .buttonStyle(.borderedProminent)
            .disabled(
                busyNonRevoke
                    || !syncPolicyEnabled
                    || !validPair
                    || (!savedAuthorized && pendingOneShotGrantId == nil)
                    || manualExecutionIds.isEmpty
                    || !targetAllowsNativeImport
                    || (continuationGrade == "view_only" && !allowDegradedMode)
            )
        }
    }

    // MARK: - Authoritative Slot & Rust IPC Wiring (§10.3, R31–R35)

    private func resolveRegisteredSlotsFromAuthoritativeState() async {
        let selectedAgent = agentId
        let options: [RegisteredSyncSlotOption]
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(["account", "status", "--product", selectedAgent])
            }.value
            let receipt = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            let slots = receipt?["stored_slots"] as? [[String: Any]] ?? []
            options = slots.compactMap { row in
                guard let slot = row["slot_id"] as? String, row["stored"] as? Bool == true,
                      let archive = row["archive_id"] as? String, !archive.isEmpty else { return nil }
                return RegisteredSyncSlotOption(slot: slot, label: (row["email"] as? String).map { "\(slot) · \($0)" } ?? "槽位 \(slot)")
            }
        } catch {
            isErrorBanner = true
            statusBanner = error.localizedDescription
            return
        }
        registeredSlots = options
        if let first = options.first {
            sourceSlot = first.slot
        } else {
            sourceSlot = ""
        }
        if let second = options.dropFirst().first {
            targetSlot = second.slot
        } else {
            targetSlot = options.first?.slot ?? ""
        }
    }

    private func handleSlotSelectionChanged(resetConversationChecks: Bool) {
        if resetConversationChecks {
            manualSelectedIds.removeAll()
            autoSelectedIds.removeAll()
            exportSelectedIds.removeAll()
        }
        pendingOneShotGrantId = nil
        pendingOneShotOperationId = nil
        previewDiffLines.removeAll()
        statusBanner = ""
        authMeta = nil
        Task { await reloadPairState() }
    }

    private func nextGeneration() -> UInt64 {
        requestGeneration &+= 1
        return requestGeneration
    }

    private func reloadPairState() async {
        let gen = nextGeneration()
        guard !sourceSlot.isEmpty else {
            listMeta = nil
            authMeta = nil
            return
        }
        if store.isFixture {
            return
        }
        loading = true
        defer {
            if requestGeneration == gen {
                loading = false
            }
        }
        let prodArg = agentId
        let srcArg = sourceSlot
        let dstArg = targetSlot
        let queryPair = !dstArg.isEmpty && srcArg != dstArg

        do {
            let listData = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(["conversation", "list", "--product", prodArg, "--slot", srcArg])
            }.value
            guard requestGeneration == gen else { return }
            guard !listData.isEmpty,
                  let decodedList = try? JSONDecoder().decode(ConversationListResponseModel.self, from: listData),
                  decodedList.status == "ok" else {
                isErrorBanner = true
                statusBanner = extractErrorMessage(from: listData, fallback: "读取来源账号本地会话列表失败")
                return
            }
            listMeta = decodedList
            let validSourceIds = Set(decodedList.conversations.map(\.conversation_id))
            exportSelectedIds = exportSelectedIds.intersection(validSourceIds)

            if queryPair {
                let authData = try await Task.detached(priority: .userInitiated) {
                    try SwitcherCommandRunner.run(["conversation", "auth-show", "--product", prodArg, "--from", srcArg, "--to", dstArg])
                }.value
                guard requestGeneration == gen else { return }
                guard !authData.isEmpty,
                      let decodedAuth = try? JSONDecoder().decode(ConversationAuthShowResponseModel.self, from: authData),
                      decodedAuth.status == "ok" else {
                    isErrorBanner = true
                    statusBanner = extractErrorMessage(from: authData, fallback: "读取跨账号同步授权状态失败")
                    return
                }
                authMeta = decodedAuth
                // R31: Load `manualSelectedIds` and `autoSelectedIds` STRICTLY SEPARATELY — ZERO Set.union!
                if let rel = decodedAuth.relation {
                    directionEnabled = rel.enabled && !rel.frozen
                    allowManualSync = rel.allow_manual_sync ?? true
                    autoSyncAfterSwitch = rel.auto_sync_after_switch
                    manualSelectedIds = Set(decodedAuth.manual_authorized_conversation_ids ?? [])
                    autoSelectedIds = Set(decodedAuth.auto_authorized_conversation_ids ?? [])
                    let missingManual = manualSelectedIds.subtracting(validSourceIds).count
                    let missingAuto = autoSelectedIds.subtracting(validSourceIds).count
                    if missingManual + missingAuto > 0 {
                        isErrorBanner = false
                        statusBanner = "手动授权 \(missingManual) 段、自动授权 \(missingAuto) 段会话暂不可见，保存时会保留。"
                    }
                } else {
                    directionEnabled = false
                    allowManualSync = true
                    autoSyncAfterSwitch = false
                    manualSelectedIds.removeAll()
                    autoSelectedIds.removeAll()
                }
            } else {
                authMeta = nil
                manualSelectedIds.removeAll()
                autoSelectedIds.removeAll()
            }
        } catch {
            guard requestGeneration == gen else { return }
            isErrorBanner = true
            statusBanner = error.localizedDescription
        }
    }

    private func previewSyncDiff(mintOneShot: Bool) async {
        let gen = nextGeneration()
        loading = true
        defer {
            if requestGeneration == gen {
                loading = false
            }
        }
        let ids = Array(manualExecutionIds).sorted()
        let opId = "oneshot-\(UUID().uuidString.lowercased())"
        var payloadDict: [String: Any] = [
            "conversation_ids": ids,
            "allow_degraded": allowDegradedMode
        ]
        if mintOneShot {
            payloadDict["operation_id"] = opId
            for (k, v) in ConversationSyncRequestBuilder.buildIdentityExpectationFields(from: authMeta) {
                payloadDict[k] = v
            }
        }
        guard let payload = try? JSONSerialization.data(withJSONObject: payloadDict) else { return }
        let prodArg = agentId
        let fromArg = sourceSlot
        let toArg = targetSlot
        let subcmd = mintOneShot ? "preview-one-shot" : "preview-sync"
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(
                    ["conversation", subcmd, "--product", prodArg, "--from", fromArg, "--to", toArg],
                    input: payload
                )
            }.value
            guard requestGeneration == gen else { return }
            guard !data.isEmpty,
                  let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  raw["status"] as? String == "ok" else {
                isErrorBanner = true
                statusBanner = extractErrorMessage(from: data, fallback: "同步差异预览失败")
                return
            }
            let steps = raw["planned_steps"] as? [[String: Any]] ?? []
            previewDiffLines = steps.map { step in
                let action = step["action"] as? String ?? "unknown"
                let cid = step["source_conversation_id"] as? String ?? "--"
                return "• \(cid) → \(action)"
            }
            if mintOneShot, let gid = raw["one_shot_grant_id"] as? String {
                pendingOneShotGrantId = gid
                pendingOneShotOperationId = opId
                isErrorBanner = false
                statusBanner = "已生成绑定当前账号身份与 \(steps.count) 段对话范围的单次确认预览（点击「确认单次同步」执行一次，不保存持续授权）。"
            } else {
                isErrorBanner = false
                statusBanner = "已完成 \(steps.count) 段对话差异预览（由 Rust 统一规划，未执行任何写入）。"
            }
        } catch {
            guard requestGeneration == gen else { return }
            isErrorBanner = true
            statusBanner = error.localizedDescription
        }
    }

    /// Saves 4-layer authorization ONLY — NEVER triggers sync execution and NEVER merges manual/auto scopes (R31, R33)!
    private func saveAuthorizationOnly() async {
        let gen = nextGeneration()
        loading = true
        defer {
            if requestGeneration == gen {
                loading = false
            }
        }
        let payloadDict = ConversationSyncRequestBuilder.buildAuthSavePayload(
            directionEnabled: directionEnabled,
            allowManualSync: allowManualSync,
            autoSyncAfterSwitch: autoSyncAfterSwitch,
            manualSelectedIds: manualSelectedIds,
            autoSelectedIds: autoSelectedIds,
            authMeta: authMeta
        )
        guard let payload = try? JSONSerialization.data(withJSONObject: payloadDict) else { return }
        let prodArg = agentId
        let fromArg = sourceSlot
        let toArg = targetSlot
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(
                    ["conversation", "auth-save", "--product", prodArg, "--from", fromArg, "--to", toArg, "--apply"],
                    input: payload
                )
            }.value
            guard requestGeneration == gen else { return }
            guard !data.isEmpty,
                  let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  raw["status"] as? String == "ok" else {
                isErrorBanner = true
                statusBanner = extractErrorMessage(from: data, fallback: "保存同步授权失败")
                return
            }
            pendingOneShotGrantId = nil
            pendingOneShotOperationId = nil
            let newRev = (raw["revision"] as? NSNumber)?.uint64Value ?? 1
            await reloadPairState()
            isErrorBanner = false
            statusBanner = "已保存 \(fromArg) → \(toArg) 同步授权（修订 v\(newRev)，手动与自动范围独立保存，未自动执行同步）。"
        } catch {
            guard requestGeneration == gen else { return }
            isErrorBanner = true
            statusBanner = error.localizedDescription
        }
    }

    private func revokeSelectedConversations(_ selectedIds: [String]) async {
        guard !selectedIds.isEmpty else { return }
        let gen = nextGeneration()
        revokeInFlight = true
        defer {
            revokeInFlight = false
        }
        let payloadDict = ConversationSyncRequestBuilder.buildAuthRevokePayload(
            specificConversationIds: selectedIds,
            authMeta: authMeta
        )
        let payload = try? JSONSerialization.data(withJSONObject: payloadDict)
        let prodArg = agentId
        let fromArg = sourceSlot
        let toArg = targetSlot
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(
                    ["conversation", "auth-revoke", "--product", prodArg, "--from", fromArg, "--to", toArg, "--apply"],
                    input: payload
                )
            }.value
            guard requestGeneration >= gen else { return }
            guard !data.isEmpty,
                  let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  raw["status"] as? String == "ok" else {
                isErrorBanner = true
                statusBanner = extractErrorMessage(from: data, fallback: "局部撤销所选会话授权失败")
                return
            }
            await reloadPairState()
            isErrorBanner = false
            statusBanner = "已局部撤销 \(fromArg) → \(toArg) 所选的 \(selectedIds.count) 段会话授权（其余已授权会话与目标既有历史保留）。"
        } catch {
            isErrorBanner = true
            statusBanner = error.localizedDescription
        }
    }

    private func revokeAuthorization() async {
        let gen = nextGeneration()
        revokeInFlight = true
        defer {
            revokeInFlight = false
        }
        pendingOneShotGrantId = nil
        pendingOneShotOperationId = nil
        let payloadDict = ConversationSyncRequestBuilder.buildAuthRevokePayload(authMeta: authMeta)
        let payload = try? JSONSerialization.data(withJSONObject: payloadDict)
        let prodArg = agentId
        let fromArg = sourceSlot
        let toArg = targetSlot
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(
                    ["conversation", "auth-revoke", "--product", prodArg, "--from", fromArg, "--to", toArg, "--apply"],
                    input: payload
                )
            }.value
            guard requestGeneration >= gen else { return }
            guard !data.isEmpty,
                  let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  raw["status"] as? String == "ok" else {
                isErrorBanner = true
                statusBanner = extractErrorMessage(from: data, fallback: "撤销同步授权失败")
                return
            }
            await reloadPairState()
            isErrorBanner = false
            statusBanner = "已撤销 \(fromArg) → \(toArg) 整个方向同步授权（未提交写入已停止，目标账号既有历史对话完整保留）。"
        } catch {
            isErrorBanner = true
            statusBanner = error.localizedDescription
        }
    }

    /// Executes sync strictly within saved manual authorization (or previewed single-use `OneShotSyncGrant`)
    /// — NEVER alters saved manual or auto authorization, and does NOT block concurrent revoke buttons (R31, R32, R33, R35, R78)!
    private func executeAuthorizedSyncNow() async {
        let syncGen = nextGeneration()
        activeSyncGeneration = syncGen
        syncInFlight = true
        defer {
            if activeSyncGeneration == syncGen {
                syncInFlight = false
            }
        }
        let useOneShot = selectionAuthorizedForManualSync ? nil : pendingOneShotGrantId
        guard selectionAuthorizedForManualSync || useOneShot != nil else { return }
        let opId = (useOneShot != nil ? pendingOneShotOperationId : nil) ?? "sync-\(UUID().uuidString.lowercased())"
        let payloadDict = ConversationSyncRequestBuilder.buildManualSyncPayload(
            operationId: opId,
            manualSelectedIds: manualExecutionIds,
            allowDegradedMode: allowDegradedMode,
            oneShotGrantId: useOneShot,
            authMeta: authMeta
        )
        guard let payload = try? JSONSerialization.data(withJSONObject: payloadDict) else { return }
        let prodArg = agentId
        let fromArg = sourceSlot
        let toArg = targetSlot
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(
                    ["conversation", "sync", "--product", prodArg, "--from", fromArg, "--to", toArg, "--apply"],
                    input: payload
                )
            }.value
            // R78: If a newer revoke or slot switch happened while sync was running, reload authoritative
            // Rust state without letting the older sync response resurrect revoked UI toggles!
            if requestGeneration != syncGen {
                await reloadPairState()
                return
            }
            guard !data.isEmpty,
                  let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let statusStr = raw["status"] as? String,
                  (statusStr == "ok" || statusStr == "partially_cancelled" || statusStr == "partial_success") else {
                isErrorBanner = true
                statusBanner = extractErrorMessage(from: data, fallback: "执行跨账号对话同步未完成")
                return
            }
            pendingOneShotGrantId = nil
            pendingOneShotOperationId = nil
            let completed = raw["completed_count"] as? Int ?? 0
            let cancelled = raw["cancelled_count"] as? Int ?? 0
            let failed = raw["failed_count"] as? Int ?? 0
            let pending = raw["pending_verification_count"] as? Int ?? 0
            let created = raw["created_count"] as? Int ?? 0
            let appended = raw["appended_count"] as? Int ?? 0
            let forked = raw["forked_count"] as? Int ?? 0
            let unchanged = raw["unchanged_count"] as? Int ?? 0
            let forkNote = forked > 0 ? "、冲突分支保护 \(forked) 段" : ""
            await reloadPairState()
            isErrorBanner = (cancelled > 0 || failed > 0 || pending > 0)
            if isErrorBanner {
                statusBanner = "\(fromArg) → \(toArg) 同步状态（\(statusStr)）：已完成 \(completed)（新建 \(created) / 追加 \(appended)\(forkNote) / 跳过 \(unchanged)），已取消 \(cancelled)，失败 \(failed)，待核验 \(pending)。"
            } else {
                statusBanner = "已执行 \(fromArg) → \(toArg) 同步：已完成 \(completed) 段（新建 \(created)、增量追加 \(appended)\(forkNote)、去重跳过 \(unchanged)），持久授权未发生任何变动。"
            }
        } catch {
            guard requestGeneration == syncGen else { return }
            isErrorBanner = true
            statusBanner = error.localizedDescription
        }
    }

    /// Exports temporary `exportSelectedIds` to a user-chosen file — NEVER alters any sync authorization (R31-6, R81)!
    /// Captures user-observed `listMeta` BEFORE opening `NSSavePanel` and records overwrite target file
    /// identity ONLY inside `NSSavePanelDelegate.panel(_:userEnteredFilename:confirmed:)` when `confirmed == true`
    /// (never deducing overwrite permission from post-panel file existence!).
    private func exportSelectedToFile() {
        let capturedListMeta = listMeta
        let capturedIds = exportSelectedIds
        guard let arc = capturedListMeta?.archive_id, !arc.isEmpty,
              let rev = capturedListMeta?.archive_revision, rev > 0,
              let dom = capturedListMeta?.data_domain, !dom.isEmpty else {
            isErrorBanner = true
            statusBanner = "来源槽位归档身份尚未确认，请先刷新账号与对话列表后再导出。"
            return
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "\(agentId)-slot-\(sourceSlot)-conversations.json"
        panel.canCreateDirectories = true
        let overwriteTracker = SavePanelOverwriteConfirmationTracker()
        panel.delegate = overwriteTracker
        guard panel.runModal() == .OK, let url = panel.url else { return }
        if overwriteTracker.rejectedSymlink {
            isErrorBanner = true
            statusBanner = "拒绝向符号链接路径写入会话导出文件。"
            return
        }
        let filePath = url.path
        let confirmedTarget = overwriteTracker.confirmedPath == filePath
            ? overwriteTracker.confirmedOverwriteTarget
            : nil
        let payloadDict = ConversationSyncRequestBuilder.buildExportPayload(
            exportSelectedIds: capturedIds,
            listMeta: capturedListMeta,
            confirmedOverwriteTarget: confirmedTarget
        )
        guard let payload = try? JSONSerialization.data(withJSONObject: payloadDict) else { return }
        let prodArg = agentId
        let slotArg = sourceSlot
        let expectedCount = capturedIds.count
        Task {
            let gen = nextGeneration()
            loading = true
            defer {
                if requestGeneration == gen {
                    loading = false
                }
            }
            do {
                let data = try await Task.detached(priority: .userInitiated) {
                    try SwitcherCommandRunner.run(
                        ["conversation", "export", "--product", prodArg, "--slot", slotArg, "--file", filePath, "--apply"],
                        input: payload
                    )
                }.value
                guard requestGeneration == gen else { return }
                guard !data.isEmpty,
                      let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      raw["status"] as? String == "ok" else {
                    isErrorBanner = true
                    statusBanner = extractErrorMessage(from: data, fallback: "导出会话文件失败")
                    return
                }
                let count = raw["conversation_count"] as? Int ?? expectedCount
                isErrorBanner = false
                statusBanner = "已导出 \(count) 段对话至 \(url.lastPathComponent)（仅含对话正文与上下文，零凭据，不影响任何同步授权）。"
            } catch {
                guard requestGeneration == gen else { return }
                isErrorBanner = true
                statusBanner = error.localizedDescription
            }
        }
    }

    private func importFromFileIntoTarget() {
        guard let target = importTarget else { return }
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let opId = "import-\(UUID().uuidString.lowercased())"
        let allowDegraded = allowDegradedMode
        func makePayload(previewId: String? = nil) throws -> Data {
            try JSONSerialization.data(withJSONObject: ConversationSyncRequestBuilder.buildImportPayload(
                operationId: opId, allowDegradedMode: allowDegraded,
                targetArchiveId: target.archive, targetArchiveRevision: target.revision,
                targetDataDomain: target.domain, policyEpoch: target.epoch, previewId: previewId
            ))
        }
        let prodArg = agentId
        let slotArg = targetSlot
        let filePath = url.path
        Task {
            let gen = nextGeneration()
            loading = true
            defer {
                if requestGeneration == gen {
                    loading = false
                }
            }
            do {
                let previewPayload = try makePayload()
                let previewData = try await Task.detached(priority: .userInitiated) {
                    try SwitcherCommandRunner.run(
                        ["conversation", "preview-import", "--product", prodArg, "--slot", slotArg, "--file", filePath],
                        input: previewPayload
                    )
                }.value
                guard requestGeneration == gen else { return }
                guard let preview = try JSONSerialization.jsonObject(with: previewData) as? [String: Any],
                      let previewId = preview["preview_id"] as? String,
                      let steps = preview["planned_steps"] as? [[String: Any]] else {
                    isErrorBanner = true
                    statusBanner = extractErrorMessage(from: previewData, fallback: "会话文件预览失败")
                    return
                }
                let counts = Dictionary(grouping: steps) { $0["action"] as? String ?? "" }.mapValues(\.count)
                let alert = NSAlert()
                alert.messageText = "导入到槽位 \(slotArg)"
                let grade = preview["continuation_label"] as? String ?? "待核验"
                alert.informativeText = "新建 \(counts["create_new_in_target", default: 0]) 段、追加 \(counts["incremental_append_to_target", default: 0]) 段、冲突另存 \(counts["fork_new_branch_on_target_conflict", default: 0]) 段。\n\(grade)"
                alert.addButton(withTitle: "导入")
                alert.addButton(withTitle: "取消")
                guard alert.runModal() == .alertFirstButtonReturn, requestGeneration == gen else { return }
                let payload = try makePayload(previewId: previewId)
                let data = try await Task.detached(priority: .userInitiated) {
                    try SwitcherCommandRunner.run(
                        ["conversation", "import", "--product", prodArg, "--slot", slotArg, "--file", filePath, "--apply"],
                        input: payload
                    )
                }.value
                guard requestGeneration == gen else { return }
                guard !data.isEmpty,
                      let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let importStatus = raw["status"] as? String,
                      ["ok", "partial_success"].contains(importStatus) else {
                    isErrorBanner = true
                    statusBanner = extractErrorMessage(from: data, fallback: "导入会话文件失败")
                    return
                }
                let created = raw["created_count"] as? Int ?? 0
                let appended = raw["appended_count"] as? Int ?? 0
                let unchanged = raw["unchanged_count"] as? Int ?? 0
                let forked = raw["forked_count"] as? Int ?? 0
                let pending = raw["pending_count"] as? Int ?? 0
                await reloadPairState()
                isErrorBanner = importStatus == "partial_success"
                statusBanner = "槽位 \(slotArg) 导入结果：新建 \(created) 段、追加 \(appended) 段、另存 \(forked) 段、跳过 \(unchanged) 段、待处理 \(pending) 段。"
            } catch {
                guard requestGeneration == gen else { return }
                isErrorBanner = true
                statusBanner = error.localizedDescription
            }
        }
    }

    private func extractErrorMessage(from data: Data, fallback: String) -> String {
        if data.isEmpty {
            return "\(fallback)（后端返回空响应，未确认完成）"
        }
        if let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let msg = raw["message"] as? String,
           !msg.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return msg
        }
        return fallback
    }
}

private final class SavePanelOverwriteConfirmationTracker: NSObject, NSOpenSavePanelDelegate {
    private(set) var confirmedPath: String? = nil
    private(set) var confirmedOverwriteTarget: ExportOverwriteTargetIdentityModel? = nil
    private(set) var rejectedSymlink: Bool = false

    func panel(_ sender: Any, userEnteredFilename filename: String, confirmed okFlag: Bool) -> String? {
        rejectedSymlink = false
        confirmedPath = nil
        confirmedOverwriteTarget = nil
        guard okFlag, let savePanel = sender as? NSSavePanel, let dirURL = savePanel.directoryURL else {
            return filename
        }
        let candidateURL: URL
        if (filename as NSString).pathExtension.isEmpty {
            candidateURL = dirURL.appendingPathComponent(filename).appendingPathExtension("json")
        } else {
            candidateURL = dirURL.appendingPathComponent(filename)
        }
        let path = candidateURL.path
        var st = Darwin.stat()
        guard Darwin.lstat(path, &st) == 0 else {
            // File did not exist at the exact moment the user confirmed the save dialog;
            // NEVER grant overwrite permission if another process creates it later!
            return filename
        }
        if (st.st_mode & S_IFMT) == S_IFLNK {
            rejectedSymlink = true
            return nil
        }
        if let probed = ExportOverwriteTargetIdentityModel.probeRegularFile(atPath: path) {
            confirmedPath = path
            confirmedOverwriteTarget = probed
        }
        return filename
    }
}
