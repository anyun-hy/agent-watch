import Foundation

@main
struct SwitcherStoreTests {
    @MainActor
    static func main() async throws {
        var checks = 0
        func expect(_ value: @autoclosure () -> Bool, _ message: String) {
            checks += 1
            if !value() {
                FileHandle.standardError.write(Data(("FAIL: " + message + "\n").utf8))
                exit(1)
            }
        }
        let cachedRow = try JSONDecoder().decode(EnvironmentCheckRow.self, from: Data(#"{"id":"dns","name":"DNS","state":"cached","detail":"保留上次有效样本","scope":"Net.Coffee","required":true,"sampled_at":1000,"query_error":"本轮超时"}"#.utf8))
        expect(cachedRow.statusLabel == "上次有效" && cachedRow.sampled_at == 1000 && cachedRow.query_error == "本轮超时", "environment row preserves cached timing and query error")
        let infoRow = try JSONDecoder().decode(EnvironmentCheckRow.self, from: Data(#"{"id":"asn","name":"ASN 属性","state":"info","detail":"已读取资料","scope":"RIPEstat","required":false}"#.utf8))
        expect(infoRow.statusLabel == "已读取", "informational environment row uses neutral status")
        let reachableRow = try JSONDecoder().decode(EnvironmentCheckRow.self, from: Data(#"{"id":"reachability","name":"Claude 服务","state":"ok","detail":"网络可达","scope":"HTTPS","required":false}"#.utf8))
        expect(reachableRow.statusLabel == "网络可达", "service card green state names connectivity")
        expect(!SwitcherStore.isLoginHistorical(observedAt: 100, now: 190) &&
               SwitcherStore.isLoginHistorical(observedAt: 100, now: 191),
               "login status becomes historical after 90 seconds without inventing logout")
        do {
            let manager = SwitcherStore(isFixture: true)
            var current = DesktopAccountCapture(state: "logged_in", detail: "fixture", email: "first@example.test", source_token: "one")
            var requests = [[String]]()
            let gptStatus = Data(#"{"product":"chatgpt","selected":"B","current":"B","recovery_required":false,"detail":"test","accounts":[{"id":"A","stored":false,"current":false},{"id":"B","stored":true,"current":true,"account_label":"first@example.test"}]}"#.utf8)
            manager.accountReadFixture = { _ in current }
            manager.accountCommandFixture = { args, data in
                requests.append(args)
                if args[1] == "status" { return gptStatus }
                let input = try JSONDecoder().decode([String: String].self, from: data ?? Data())
                expect(input == ["source_token": "one"] && !args.contains("one"), "ChatGPT save sends only the bound token on stdin")
                return Data(#"{"saved":true,"account":"B","message":"已保存到 B"}"#.utf8)
            }
            await manager.saveManualAccount(.openAI, to: "B", expectedToken: "one")
            expect(requests.isEmpty, "save requires an explicit identity read")
            await manager.loadManualAccount(.openAI)
            expect(manager.manualAccounts[.openAI]?.label == "first@example.test" && manager.manualAccounts[.claude] == nil, "manual identities remain separate")
            await manager.saveManualAccount(.openAI, to: "B", expectedToken: "outdated")
            expect(requests.isEmpty, "a superseded confirmation cannot write a slot")
            await manager.saveManualAccount(.openAI, to: "B", expectedToken: "one")
            expect(requests == [["account", "save", "B", "--product", "chatgpt", "--apply"], ["account", "status", "--product", "chatgpt"]] &&
                   manager.chatGPTAccounts?.accounts.last?.account_label == "first@example.test" &&
                   manager.accountFeedback[.openAI] == "已保存到 B" && manager.manualAccounts[.openAI] == nil,
                   "validated save refreshes the slot label and consumes the reading")

            await manager.loadManualAccount(.claude)
            current.email = "second@example.test"
            let count = requests.count
            await manager.saveManualAccount(.claude, to: "A", expectedToken: "one")
            expect(requests.count == count && manager.manualAccounts[.claude] == nil, "changed Claude identity invalidates the pending save before writing")
            await manager.loadManualAccount(.claude)
            manager.accountCommandFixture = { args, data in
                let input = try JSONDecoder().decode([String: String].self, from: data ?? Data())
                expect(args == ["account", "save", "A", "--product", "claude", "--apply"] &&
                       input == ["source_token":"one", "account_label":"second@example.test"], "Claude sends the manually verified label on stdin")
                return Data(#"{"status":"error","message":"该槽已有账号"}"#.utf8)
            }
            await manager.saveManualAccount(.claude, to: "A", expectedToken: "one")
            expect(manager.accountFeedback[.claude] == "该槽已有账号" && manager.manualAccounts[.claude] == nil,
                   "occupied slot rejection is surfaced verbatim without success state")
            current.source_token = nil
            await manager.loadManualAccount(.openAI)
            expect(manager.manualAccounts[.openAI]?.canSave == false, "visible identity without verified process binding cannot enable save")

            let splitBrain = try JSONDecoder().decode(SwitcherAccountState.self, from: Data(#"{"current":"A","recovery_required":false,"detail":"test","accounts":[{"id":"A","stored":true,"current":true},{"id":"B","stored":true,"current":false}],"legacy_conflict":{"code":"external_switcher_conflict","watch_current":"A","legacy_current":"C","message":"原版切换器当前账号与 Agent Watch 不一致"}}"#.utf8))
            expect(splitBrain.legacy_conflict?.code == "external_switcher_conflict" &&
                   splitBrain.legacy_conflict?.watch_current == "A" &&
                   splitBrain.legacy_conflict?.legacy_current == "C" &&
                   splitBrain.legacy_conflict?.title == "检测到跨工具账号资料冲突" &&
                   splitBrain.legacy_conflict?.summaryDetail.contains("原版切换器记录：C") == true,
                   "Claude account state decodes split-brain legacy conflict details")
            let locked = try JSONDecoder().decode(SwitcherAccountState.self, from: Data(#"{"current":"A","recovery_required":false,"detail":"test","accounts":[{"id":"A","stored":true,"current":true},{"id":"B","stored":false,"current":false}],"legacy_conflict":{"code":"external_switcher_locked","message":"检测到原版切换器正在执行操作"}}"#.utf8))
            expect(locked.legacy_conflict?.code == "external_switcher_locked" &&
                   locked.legacy_conflict?.title == "原版切换器正在操作" &&
                   locked.legacy_conflict?.watch_current == nil &&
                   locked.legacy_conflict?.legacy_current == nil,
                   "Claude account state decodes external lock legacy conflict without slot fields")
            let clean = try JSONDecoder().decode(SwitcherAccountState.self, from: Data(#"{"current":"A","recovery_required":false,"detail":"test","accounts":[{"id":"A","stored":true,"current":true},{"id":"B","stored":false,"current":false}],"legacy_conflict":null}"#.utf8))
            expect(clean.legacy_conflict == nil, "null legacy_conflict decodes as nil")
        }
        var replaceable = try JSONDecoder().decode(CurrentEnvironmentReceipt.self, from: SwitcherStore.fixtureCurrentEnvironment())
        let grouped = AtlasSubject.allCases.flatMap(\.ids)
        expect(grouped.count == Set(grouped).count && Set(grouped) == Set(replaceable.rows.map(\.id)),
               "all current audit rows belong to exactly one atlas section")
        let blocked = EnvironmentCheckRow(id: "ip_history", name: "IP", state: "fail", detail: "baseline", scope: "fixture", required: true)
        let extra = EnvironmentCheckRow(id: "future_probe", name: "Other", state: "ok", detail: "raw detail", scope: "fixture", required: false)
        for historical in [false, true] {
            let rows = [cachedRow, blocked, extra]
            let checks = AtlasCheckGroups(rows: rows, historical: historical)
            let displayed = checks.attention + AtlasSubject.allCases.flatMap { checks.sections[$0] ?? [] }
            expect(displayed.map(\.id).sorted() == rows.map(\.id).sorted(), "each receipt row has exactly one evidence tile")
            expect(checks.attention.map(\.id) == (historical ? [] : ["ip_history"]), "only a current blocker moves to attention")
            expect(checks.sections[.other]?.first?.detail == extra.detail && checks.sections[.leaks]?.first?.query_error == cachedRow.query_error,
                   "future and cached rows retain their source details")
        }
        replaceable.source_notices = [.init(id: "metadata", title: "IPinfo", detail: "本轮元数据查询失败", severity: "warn")]
        let originalEgress = replaceable.rows.first { $0.id == "egress" }?.current
        replaceable.replaceDNSRow(cachedRow)
        expect(replaceable.rows.first { $0.id == "dns" }?.state == "cached", "DNS record response replaces only the DNS environment row")
        expect(replaceable.source_notices?.first?.id == "metadata" && replaceable.rows.first { $0.id == "egress" }?.current == originalEgress,
               "DNS success preserves metadata source notices and unrelated environment rows")
        let store = SwitcherStore(isFixture: true)
        let reference = EgressReference(ip: "222.10.87.169", country: "JP", timezone: nil, checked_at: nil, observed_at: 900, context_id: nil)
        var service = BackgroundServiceReceipt(observed_at: 1000, backend_healthy: true, update_source_ready: false,
            guard_backend_healthy: true, backend_sampling_state: "complete",
            services: [.init(id: "guard", title: "保护", state: "running", detail: "", source: "fixture", desired: true, last_checked: 1000)],
            policy_issues: [], session_guard: .init(state: "safe", phase: "active", baseline: reference, current: reference, sampled_at: 1000, valid_until: 1010))
        expect(SessionBaselinePresentation.make(service, now: 1005).tone == "success", "automatic session baseline drives overview without legacy file")
        expect(SessionBaselinePresentation.make(service, now: 1036).title == "上次会话基准", "old receipt cannot present current safety")
        expect(SessionBaselinePresentation.make(service, now: 1011).tone != "success", "active safety expires at guard deadline")
        expect(SessionBaselinePresentation.make(service, error: "read failed", now: 1005).tone == "warning" &&
               SessionBaselinePresentation.make(service, error: "read failed", now: 1005).title == "保护状态读取失败",
               "retained live baseline plus read error matches guard warning instead of stale info")
        expect(SessionBaselinePresentation.make(service, error: "read failed", now: 1100).tone == "warning",
               "stale baseline cannot downgrade an explicit read error to a neutral update")
        let lockedReadError = SessionProtectionEvidence(
            session: .init(state: "locked", phase: "locked",
                           reason: .init(code: "dns_risk", detail: "保留的 DNS 风险")),
            observedAt: 1000, backendReady: false, readError: "read failed")
        expect(lockedReadError.presentation(at: 1100).tone == "danger" &&
               SessionBaselinePresentation.make(evidence: lockedReadError, now: 1100).tone == "danger",
               "a latched danger remains danger even when the next background read fails")
        expect(SessionProtectionPresentation.unavailable(error: "read failed").tone == "warning" &&
               SessionBaselinePresentation.make(nil, error: "read failed", now: 1005).tone == "warning",
               "no session receipt plus a read failure agrees across the guard and baseline panels")
        expect(SessionProtectionPresentation.unavailable(error: "").tone == "info" &&
               SessionBaselinePresentation.make(nil, now: 1005).tone == "info",
               "missing receipt without a known read error is still a pending observation")
        service.session_guard = .init(state: "idle", phase: "active", baseline: reference, current: reference)
        expect(SessionBaselinePresentation.make(service, now: 1005).title == "后台保护待命", "closed app displays standby with session history")
        let idle = SessionProtectionEvidence(session: service.session_guard!, observedAt: 1000, backendReady: true)
        expect(idle.presentation(at: 1005).detail.contains("后台保护待命，无需操作") && idle.presentation(at: 1005).tone == "info", "normal closed app never prompts confirmation")
        expect(idle.presentation(at: 1040).title == "正在更新保护状态", "stale idle does not claim current standby")
        func backgroundReceipt(at time: Double, sampling: Bool, guardReady: Bool?, guardState: String = "running") -> BackgroundServiceReceipt {
            .init(observed_at: time, backend_healthy: sampling, update_source_ready: false,
                  guard_backend_healthy: guardReady, backend_sampling_state: sampling ? "complete" : "incomplete",
                  services: [.init(id: "guard", title: "保护", state: guardState, detail: "", source: "fixture", desired: true, last_checked: time)],
                  policy_issues: [], session_guard: .init(state: "idle"))
        }
        let partial = backgroundReceipt(at: 1000, sampling: false, guardReady: true)
        expect(SessionProtectionEvidence.fromBackground(partial)?.presentation(at: 1005).title == SessionProtectionPresentation.idleTitle &&
               SessionBaselinePresentation.make(partial, now: 1005).title == SessionProtectionPresentation.idleTitle &&
               partial.backend_sampling_state == "incomplete", "incomplete monitoring sampling does not contradict a healthy guard or conceal sampling status")
        let failedGuard = backgroundReceipt(at: 1000, sampling: true, guardReady: false)
        let failedService = backgroundReceipt(at: 1000, sampling: true, guardReady: true, guardState: "error")
        expect(SessionProtectionEvidence.fromBackground(failedGuard)?.presentation(at: 1005).title == "保护后台不可用" &&
               SessionProtectionEvidence.fromBackground(failedService)?.presentation(at: 1005).title == "保护后台不可用", "actual guard or service failures remain unavailable")
        let pendingDetail = "当前 VPN 状态与已保存预期不一致；恢复到预期状态后重新检查。Watch 不会修改 VPN。"
        let pendingService = BackgroundServiceReceipt(
            observed_at: 1000, backend_healthy: true, update_source_ready: false,
            guard_backend_healthy: true, backend_sampling_state: "complete",
            services: [.init(id: "guard", title: "保护", state: "pending", detail: pendingDetail, source: "fixture", desired: true, last_checked: 1000, backend_alive: true, protection_ready: false)],
            policy_issues: [], session_guard: .init(state: "idle"),
            backend_alive: true, protection_ready: false
        )
        let pendingPresentation = SessionProtectionEvidence.fromBackground(pendingService)?.presentation(at: 1005)
        expect(pendingPresentation?.title == "运行中 · 保护待核验" && pendingPresentation?.detail == pendingDetail,
               "live daemon with pending protection surfaces exact guard readiness detail")
        expect(SessionProtectionEvidence.fromBackground(backgroundReceipt(at: 1000, sampling: true, guardReady: nil))?.backendReady == true &&
               SessionProtectionEvidence.fromBackground(backgroundReceipt(at: 1000, sampling: false, guardReady: nil))?.backendReady == false,
               "older receipts without guard-specific health use the general health fallback")
        expect(SessionProtectionEvidence.fromBackground(partial, error: "read failed")?.presentation(at: 1005).title == "保护状态读取失败" &&
               idle.presentation(at: 999).title == "正在更新保护状态", "read errors and future-dated evidence are not shown as current")
        let received = SwitcherStore(isFixture: true)
        let sampleTime = Date().timeIntervalSince1970
        received.advanceLoginClock(Date(timeIntervalSince1970: sampleTime - 2))
        received.publishBackgroundForFixture(backgroundReceipt(at: sampleTime, sampling: false, guardReady: true))
        expect(received.sessionDisplay.title == SessionProtectionPresentation.idleTitle && received.loginClock.timeIntervalSince1970 >= sampleTime,
               "receipt arrival advances display clock to actual completion time")
        received.publishBackgroundForFixture(backgroundReceipt(at: sampleTime - 1, sampling: true, guardReady: false))
        expect(received.background?.observed_at == sampleTime && received.sessionDisplay.title == SessionProtectionPresentation.idleTitle,
               "late older background response cannot replace newer evidence")
        received.publishBackgroundForFixture(backgroundReceipt(at: sampleTime + 60, sampling: true, guardReady: true))
        expect(received.sessionDisplay.title == "正在更新保护状态", "future observation is never made current by the display clock")
        received.publishBackgroundForFixture(backgroundReceipt(at: sampleTime, sampling: false, guardReady: true))
        expect(received.sessionDisplay.title == SessionProtectionPresentation.idleTitle, "valid observation can recover after a future-dated receipt")
        expect(SessionProtectionPresentation.make(service.session_guard!, backendReady: false).tone == "warning", "disabled or failed backend is not mislabeled healthy idle")
        var closed = backgroundReceipt(at: 1010, sampling: true, guardReady: true)
        closed.session_guard = .init(state: "idle", sampled_at: 1)
        expect(SessionProtectionEvidence.fromBackground(closed)!.presentation(at: 1015).title == SessionProtectionPresentation.idleTitle, "fresh process observation keeps idle current despite old session sample")
        let locked = SessionGuardStatus(state: "locked", phase: "locked", reason: .init(code: "dns_risk", detail: "DNS 风险"))
        expect(SessionProtectionPresentation.make(locked, stale: true, backendReady: false).tone == "danger", "latched real risk wins over stale or missing backend state")
        let rechecking = SessionProtectionPresentation.make(.init(state: "pending", phase: "rechecking"))
        expect(rechecking.title == "正在复核新进程" && rechecking.tone == "info", "a replacement awaiting the full audit is never shown as protected")
        expect(SessionProtectionPresentation.make(.init(state: "risk"), stale: true, backendReady: false).tone == "danger", "explicit risk keeps danger priority")
        expect(SessionProtectionPresentation.make(.init(state: "unknown")).tone == "info", "unknown protection evidence uses neutral presentation")
        expect(SessionProtectionPresentation.make(.init(state: "safe", reason: .init(code: "egress_unconfirmed", detail: "unknown"))).tone == "info", "unconfirmed exit is not shown as a positive or error result")
        expect(SessionProtectionPresentation.make(.init(state: "idle"), stale: true).title != SessionProtectionPresentation.idleTitle, "expired idle cannot appear as current standby")
        expect(SessionProtectionPresentation.make(.init(state: "idle", phase: "locked")).tone == "danger", "contradictory idle cannot mask locked phase")
        for state in ["idle", "safe", "unknown", "missing", "pending"] {
            let display = SessionProtectionPresentation.make(.init(state: state))
            expect(!display.detail.contains("尚未确认"), "display names the state or next automatic step rather than an absent confirmation action")
        }
        let shared = SwitcherStore(isFixture: true)
        var sharedEnvironment = try JSONDecoder().decode(CurrentEnvironmentReceipt.self,
            from: SwitcherStore.fixtureCurrentEnvironment(settings: ["enabled": true, "guard_enabled": true]))
        sharedEnvironment.observed_at = 1010
        sharedEnvironment.session_guard = idle.session
        shared.loadReviewReceipts(sharedEnvironment, background: service)
        shared.advanceLoginClock(Date(timeIntervalSince1970: 1015))
        expect(shared.sessionDisplayEvidence?.session.state == "idle" && shared.sessionDisplay.title == SessionProtectionPresentation.idleTitle,
               "all pages select the latest shared session observation")
        expect(SessionBaselinePresentation.make(evidence: shared.sessionDisplayEvidence, now: 1015).title == shared.sessionDisplay.title,
               "overview and other pages agree on normal idle")
        sharedEnvironment.observed_at = 1020
        sharedEnvironment.session_guard = locked
        shared.loadReviewReceipts(sharedEnvironment, background: service)
        expect(shared.sessionDisplay.tone != "danger", "environment copy cannot override authoritative background session")
        service.session_guard = locked
        sharedEnvironment.session_guard = .init(state: "safe")
        sharedEnvironment.observed_at = 1030
        shared.loadReviewReceipts(sharedEnvironment, background: service)
        expect(shared.sessionDisplay.tone == "danger", "background locked session wins over environment copy")
        var oldActive = backgroundReceipt(at: 2000, sampling: true, guardReady: true)
        oldActive.session_guard = .init(state: "safe", sampled_at: 1000)
        expect(SessionProtectionEvidence.fromBackground(oldActive)!.presentation(at: 2001).tone != "success", "status read cannot renew old active evidence")
        expect(SessionProtectionEvidence.fromBackground(oldActive, error: "read failed")!.presentation(at: 2001).title == "保护状态读取失败", "read failure remains explicit")
        for (state, text) in [("failed", "退出失败"), ("confirmed", "已确认退出"), ("waiting", "等待退出确认")] {
            let value = SessionGuardStatus(state: "locked", phase: "locked", stop_state: state)
            let evidence = SessionProtectionEvidence(session: value, observedAt: 1000, backendReady: true)
            expect(evidence.presentation(at: 1005).detail.contains(text) && SessionBaselinePresentation.make(evidence: evidence, now: 1005).detail.contains(text), "stop result agrees in both presentations")
        }
        service.session_guard = .init(state: "locked", phase: "locked", baseline: reference, current: reference)
        expect(SessionBaselinePresentation.make(service, now: 5000).tone == "danger", "latched stop remains visible even with old receipt")
        service.session_guard = .init(state: "missing")
        expect(SessionBaselinePresentation.make(service, now: 1005).detail.contains("无需手动配置"), "new install explains automatic creation")
        expect(AccessibilityPermission.shouldPrompt(trusted: false, build: "296", previous: "295", bundle: "io.local.watchpanel", path: AccessibilityPermission.installedPath), "new installed build requests permission")
        expect(!AccessibilityPermission.shouldPrompt(trusted: true, build: "296", previous: nil, bundle: "io.local.watchpanel", path: AccessibilityPermission.installedPath), "existing valid access not prompted")
        expect(!AccessibilityPermission.shouldPrompt(trusted: false, build: "296", previous: "296", bundle: "io.local.watchpanel", path: AccessibilityPermission.installedPath), "no recurring prompt each refresh")
        expect(!AccessibilityPermission.shouldPrompt(trusted: false, build: "296", previous: nil, bundle: "io.local.watchpanel.review", path: AccessibilityPermission.installedPath), "isolated app cannot request production permission")
        let review = SwitcherStore(isFixture: true)
        for scenario in SwitcherReviewScenario.allCases {
            review.loadReviewScenario(scenario)
            expect(review.currentEnvironment?.purpose == "environment_detection" &&
                   review.background?.session_guard != nil,
                   "review scenario \(scenario.rawValue) stays entirely in fixture state")
        }
        review.loadReviewScenario(.ipChanged)
        expect(review.currentPolicyEvaluation?.blocked.contains("ip_history") == true &&
               review.background?.session_guard?.state == "locked",
               "IP-change review scenario links environment, preview, and session guard")
        await review.refreshBackground()
        expect(review.background?.session_guard?.state == "locked" &&
               review.background?.session_guard?.current?.ip == "8.8.4.4",
               "review background refresh preserves the selected locked session scenario")
        review.loadReviewScenario(.recovered)
        expect(review.currentPolicyEvaluation?.ready == true &&
               review.auditOperationMessage.contains("手动"),
               "recovery scenario remains manual-start only")
        let claudeLaunch = GraphLaunchTarget(product: .claude)
        let chatgptLaunch = GraphLaunchTarget(product: .openAI)
        var wireEnvironment = try JSONSerialization.jsonObject(with: SwitcherStore.fixtureCurrentEnvironment()) as! [String: Any]
        var wireChatGPT = wireEnvironment["policy_evaluation"] as! [String: Any]
        wireChatGPT["launch_target"] = "chatgpt-desktop"
        wireEnvironment["chatgpt_policy_evaluation"] = wireChatGPT
        let decodedEnvironment = try JSONDecoder().decode(CurrentEnvironmentReceipt.self,
            from: JSONSerialization.data(withJSONObject: wireEnvironment))
        expect(decodedEnvironment.chatgpt_policy_evaluation?.launch_target == "chatgpt-desktop" &&
               decodedEnvironment.chatgpt_policy_evaluation?.observation_id == decodedEnvironment.observation_id,
               "the shared environment receipt decodes the target-specific preview from the same round")
        expect(claudeLaunch.arguments == ["launch", "--apply"] &&
               chatgptLaunch.arguments == ["launch", "--target", "chatgpt-desktop", "--apply"],
               "graph starts the selected desktop using its own full launch entry")
        var presence = WorkspaceDesktopPresence()
        expect(presence.record(pid: 11, bundle: "com.openai.codex", launched: true) &&
               chatgptLaunch.hasRunningDesktop(in: presence) && !claudeLaunch.hasRunningDesktop(in: presence),
               "Codex.app (com.openai.codex) is recognized under the unified ChatGPT / Codex desktop presence without conflating Claude")
        expect(!presence.record(pid: 11, bundle: "com.openai.codex", launched: true), "duplicate launch does not publish a change")
        _ = presence.record(pid: 11, bundle: "com.openai.codex", launched: false)
        expect(!chatgptLaunch.hasRunningDesktop(in: presence), "terminating Codex.app clears OpenAI desktop presence when no other instance is open")
        _ = presence.record(pid: 12, bundle: "com.openai.chat", launched: true)
        _ = presence.record(pid: 13, bundle: "com.openai.chat", launched: true)
        _ = presence.record(pid: 12, bundle: "com.openai.chat", launched: false)
        expect(chatgptLaunch.hasRunningDesktop(in: presence) && !claudeLaunch.hasRunningDesktop(in: presence), "one remaining ChatGPT instance is still running")
        _ = presence.record(pid: 13, bundle: "com.openai.chat", launched: false)
        expect(!chatgptLaunch.hasRunningDesktop(in: presence), "last termination clears ChatGPT presence")
        expect(presence.record(pid: 14, bundle: "com.openai.codex", bundleName: "ChatGPT.app", launched: true) &&
               chatgptLaunch.hasRunningDesktop(in: presence),
               "unified ChatGPT.app (com.openai.codex) is recognized as running ChatGPT / Codex desktop")
        _ = presence.record(pid: 14, bundle: "com.openai.codex", bundleName: "ChatGPT.app", launched: false)
        expect(!chatgptLaunch.hasRunningDesktop(in: presence), "closing unified ChatGPT.app clears running state")
        let cliOnly = [WatchedProcess(id: "cli", pid: 1, started: "fixture", kind: "codex-cli", authorized: nil)]
        let chatgptMain = [WatchedProcess(id: "desktop", pid: 2, started: "fixture", kind: "chatgpt-desktop-main", authorized: nil)]
        let unifiedMain = [WatchedProcess(id: "unified", pid: 3, started: "fixture", kind: "openai-desktop-main", authorized: nil)]
        expect(!chatgptLaunch.hasRunningDesktop(in: cliOnly) && chatgptLaunch.hasRunningDesktop(in: chatgptMain) &&
               chatgptLaunch.hasRunningDesktop(in: unifiedMain) && !claudeLaunch.hasRunningDesktop(in: chatgptMain) &&
               !claudeLaunch.hasRunningDesktop(in: unifiedMain),
               "a running desktop blocks only its own launch, not another product or a CLI")
        let backendLaunchMsg = SwitcherStore.resolveOperationMessage(
            raw: ["status": "ok", "message": "启动检查通过并已启动 ChatGPT。"],
            args: ["launch", "--target", "chatgpt-desktop", "--apply"],
            status: "ok", failure: false)
        expect(backendLaunchMsg == "启动检查通过并已启动 ChatGPT。" && !backendLaunchMsg.hasPrefix("上次操作："),
               "launch result preserves backend message without misleading historical prefix")
        expect(SwitcherStore.formattedVersion("6.28899.2", build: "6.28899.2") == "6.28899.2" &&
               SwitcherStore.formattedVersion("26.1117.31558", build: "29513") == "26.1117.31558 (29513)",
               "version formatter omits duplicate build numbers while keeping distinct build numbers")
        review.publishBackgroundForFixture(backgroundReceipt(at: Date().timeIntervalSince1970, sampling: true, guardReady: true))
        expect(claudeLaunch.blockReason(store: review, at: Date()) == nil &&
               chatgptLaunch.blockReason(store: review, at: Date()) == nil,
               "both buttons use the matching current ready environment preview")
        var independentEnvironment = review.currentEnvironment!
        let basePreview = review.currentPolicyEvaluation!
        independentEnvironment.policy_evaluation = EnvironmentPolicyEvaluation(
            purpose: basePreview.purpose, grants_launch_permission: false,
            observed_at: basePreview.observed_at, expires_at: basePreview.expires_at,
            observation_id: basePreview.observation_id, context_id: basePreview.context_id,
            policy: basePreview.policy, rows: basePreview.rows, blocked: ["guard"],
            ready: false, message: "Claude guard unavailable")
        review.loadReviewReceipts(independentEnvironment, background: backgroundReceipt(
            at: Date().timeIntervalSince1970, sampling: true, guardReady: false))
        expect(claudeLaunch.blockReason(store: review, at: Date()) != nil &&
               chatgptLaunch.blockReason(store: review, at: Date()) == nil,
               "a blocked Claude-only preview does not block the same-round ChatGPT preview")
        independentEnvironment.chatgpt_policy_evaluation?.launch_target = "codex-desktop"
        review.loadReviewReceipts(independentEnvironment, background: backgroundReceipt(
            at: Date().timeIntervalSince1970, sampling: true, guardReady: true))
        expect(chatgptLaunch.blockReason(store: review, at: Date()) != nil,
               "a preview for a different target cannot enable ChatGPT")
        review.loadReviewScenario(.recovered)
        review.publishBackgroundForFixture(backgroundReceipt(at: Date().timeIntervalSince1970, sampling: true, guardReady: false))
        expect(claudeLaunch.blockReason(store: review, at: Date()) != nil &&
               chatgptLaunch.blockReason(store: review, at: Date()) == nil,
               "unconfirmed Claude protection blocks Claude without pretending it protects ChatGPT")
        review.publishBackgroundForFixture(backgroundReceipt(at: Date().timeIntervalSince1970 - 40, sampling: true, guardReady: true))
        expect(claudeLaunch.blockReason(store: review, at: Date()) != nil &&
               chatgptLaunch.blockReason(store: review, at: Date()) == nil,
               "stale Claude protection cannot leave its launch button green")
        var lockedBackground = backgroundReceipt(at: Date().timeIntervalSince1970, sampling: true, guardReady: true)
        lockedBackground.session_guard = .init(state: "locked", phase: "locked")
        review.publishBackgroundForFixture(lockedBackground)
        expect(claudeLaunch.blockReason(store: review, at: Date()) != nil,
               "a latched Claude session risk cannot enable launch")
        review.publishBackgroundForFixture(backgroundReceipt(at: Date().timeIntervalSince1970, sampling: true, guardReady: true))
        let expiry = review.currentPolicyEvaluation!.expires_at
        expect(claudeLaunch.blockReason(store: review, at: Date(timeIntervalSince1970: expiry)) != nil,
               "an expired environment preview never enables launch")
        let beforeSample = review.currentPolicyEvaluation!.observed_at - 1
        expect(claudeLaunch.blockReason(store: review, at: Date(timeIntervalSince1970: beforeSample)) != nil,
               "a future-dated environment preview never enables launch")
        review.loadReviewScenario(.ipChanged)
        expect(claudeLaunch.blockReason(store: review, at: Date()) != nil &&
               chatgptLaunch.blockReason(store: review, at: Date()) != nil,
               "a blocked environment preview never enables either button")
        review.loadReviewScenario(.normal)
        review.text(Setting.country).wrappedValue = "GB"
        expect(claudeLaunch.blockReason(store: review, at: Date()) != nil,
               "unsaved settings disable graph launch")
        review.loadReviewScenario(.normal)
        review.recordDetectionFailure("fixture unavailable")
        expect(claudeLaunch.blockReason(store: review, at: Date()) != nil,
               "a failed refresh cannot keep the previous green launch state")
        review.loadReviewScenario(.normal)
        review.acceptEvidenceFailure(.webrtc, detail: "后台检测不可用")
        expect(review.webRTCReceiptError == "后台检测不可用" && review.initializationWebRTCReceipt == nil,
               "unavailable daemon invalidates the initialization receipt and preserves its reason")
        await store.load()
        expect(store.chatgptVersion == "26.1117.31558" && store.chatgptBuild == "29513" &&
               store.aiVersions?.claude.embedded_cli.latest == "2.1.328" &&
               store.aiVersions?.chatgpt.embedded_cli.bundled_in_app == true &&
               store.aiVersions?.chatgpt.standalone_cli.selected_source_label == "Homebrew Cask" &&
               store.aiVersions?.chatgpt.desktop.sandbox_compat_mode == true,
               "status load populates ChatGPT version/build and symmetrical AI product version inspection receipt")
        let coordinated = SwitcherStore(isFixture: true)
        await coordinated.load()
        coordinated.fixtureEnvironmentReadDelayNanoseconds = 150_000_000
        let readTask = Task { await coordinated.detectCurrentEnvironment() }
        try await Task.sleep(nanoseconds: 20_000_000)
        let firstAction = Task { await coordinated.perform(["account", "switch", "B", "--product", "claude", "--apply", "--ack-unverified-version"]) }
        let secondAction = Task { await coordinated.perform(["account", "switch", "B", "--product", "claude", "--apply", "--ack-unverified-version"]) }
        _ = await firstAction.value
        _ = await secondAction.value
        _ = await readTask.value
        expect(coordinated.accounts?.current == "B" && !coordinated.busy,
               "user action cancels a read and blocks overlapping mutation; evidence collection belongs to Rust")
        let timeout = SwitcherStore(isFixture: true)
        await timeout.load()
        timeout.fixtureEnvironmentReadDelayNanoseconds = 300_000_000
        timeout.environmentReadWaitTimeout = 0.02
        let timeoutRead = Task { await timeout.detectCurrentEnvironment() }
        try await Task.sleep(nanoseconds: 10_000_000)
        await timeout.perform(["account", "switch", "B", "--product", "claude", "--apply", "--ack-unverified-version"])
        expect(timeout.accounts?.current == nil && timeout.message.contains("未执行此操作"),
               "read cancellation timeout does not execute an account mutation")
        _ = await timeoutRead.value
        let automatic = SwitcherStore(isFixture: true)
        await automatic.load(automaticCheck: true)
        expect(automatic.currentEnvironment?.rows.count == 17, "opening the page starts detection without an online-policy setting")
        expect(automatic.currentEnvironment?.context_transition?.state == "stable", "real-shaped context transition decodes while opaque summaries are ignored")
        expect(automatic.currentPolicyEvaluation?.grants_launch_permission == false &&
               automatic.currentPolicyEvaluation?.observed_at == automatic.currentEnvironment?.observed_at,
               "same observation supplies a display-only launch preview")
        if let environment = automatic.currentEnvironment, let preview = automatic.currentPolicyEvaluation {
            expect(SwitcherStore.acceptsDisplayPolicy(preview, for: environment, hasUnsavedSettings: false),
                   "matching observation/context preview is displayable")
            let mismatched = EnvironmentPolicyEvaluation(purpose: preview.purpose, grants_launch_permission: false,
                                                         observed_at: preview.observed_at, expires_at: preview.expires_at,
                                                         observation_id: "other-observation", context_id: preview.context_id,
                                                         policy: preview.policy, rows: preview.rows, blocked: preview.blocked,
                                                         ready: preview.ready, message: preview.message)
            expect(!SwitcherStore.acceptsDisplayPolicy(mismatched, for: environment, hasUnsavedSettings: false) &&
                   !SwitcherStore.acceptsDisplayPolicy(preview, for: environment, hasUnsavedSettings: true),
                   "mismatched or draft-bound preview is rejected")
            var unavailableEnvironment = environment
            unavailableEnvironment.context_transition = .init(state: "sampling_unavailable", unavailable: ["代理控制接口"])
            let unavailablePreview = EnvironmentPolicyEvaluation(purpose: preview.purpose, grants_launch_permission: false,
                                                                  observed_at: preview.observed_at, expires_at: preview.expires_at,
                                                                  observation_id: preview.observation_id, context_id: preview.context_id,
                                                                  policy: preview.policy, rows: preview.rows, blocked: ["dns"],
                                                                  ready: false, message: preview.message)
            expect(SwitcherStore.acceptsDisplayPolicy(unavailablePreview, for: unavailableEnvironment, hasUnsavedSettings: false),
                   "current unavailable observation still shows its blocked display preview")
            let unsafePreview = EnvironmentPolicyEvaluation(purpose: preview.purpose, grants_launch_permission: false,
                                                             observed_at: preview.observed_at, expires_at: preview.expires_at,
                                                             observation_id: preview.observation_id, context_id: preview.context_id,
                                                             policy: preview.policy, rows: preview.rows, blocked: [],
                                                             ready: true, message: preview.message)
            expect(!SwitcherStore.acceptsDisplayPolicy(unsafePreview, for: unavailableEnvironment, hasUnsavedSettings: false),
                   "nonstable observation cannot display a satisfied preview")
        } else { fatalError("fixture must contain policy preview") }
        automatic.invalidateCurrentEnvironmentRequest()
        expect(automatic.currentEnvironmentIsHistorical && automatic.currentPolicyEvaluation == nil,
               "real context invalidation marks prior environment historical and clears current preview")
        _ = await automatic.detectCurrentEnvironment()
        expect(!automatic.currentEnvironmentIsHistorical && automatic.currentPolicyEvaluation != nil,
               "new stable observation recovers the shared display-only preview")
        expect(automatic.candidate == nil, "automatic detection does not create a configuration candidate")
        expect(automatic.settings["country"] as? String == "", "automatic detection does not save a country target")
        expect(automatic.currentEnvironment?.rows.first { $0.name == "DNS" }?.state == "ok", "fixture DNS matches the same-run public egress country")
        expect(automatic.currentEnvironment?.rows.last?.state == "warn", "401/403 remain warnings in the rendered detection fixture")
        expect((try? JSONDecoder().decode(EnvironmentAuditReceipt.self, from: SwitcherStore.fixtureCurrentEnvironment())) == nil,
               "a direct-detection receipt cannot decode as a controlled-launch audit")
        expect(store.loaded, "fixture state loads")
        expect(store.accounts?.accounts.count == 4, "A/B/C/D slots are represented")
        expect(store.accounts?.current == nil, "no invented logged-in account")
        expect(!store.hasUnsavedSettings, "initial state is clean")
        expect(store.environment?.rows.count == 11, "first open performs isolated local discovery")
        expect(store.environment?.rows.first { $0.id == "country" }?.current == "未知", "offline discovery does not invent a country")
        expect(store.candidate == nil, "first open does not request online candidates")
        expect(store.environment?.rows.first { $0.id == "network_service" }?.current == "Ethernet", "active service is observed instead of assuming Wi-Fi")
        let initialSettings = store.settings["country"] as? String
        await store.detectEnvironment()
        expect(store.candidate != nil, "one explicit detection produces a candidate")
        expect(store.settings["country"] as? String == initialSettings, "candidate does not replace saved target")
        expect(store.candidate?.rows.first { $0.id == "country" }?.proposed_source.contains("IPinfo") == true, "candidate source reaches the UI")
        await store.previewEnvironment()
        expect(store.setupCanConfirm, "candidate requires a separate preview before confirmation")
        store.setupWatchdog.toggle()
        expect(store.setupPlan == nil && !store.setupCanConfirm, "changing selected services invalidates confirmation")
        await store.previewEnvironment()
        await store.refreshBackground()
        expect(store.background?.services.count == 4, "each background service has its own actual state")
        expect(store.background?.services.first { $0.id == "original" }?.state == "scheduled", "original bodyguard remains independently visible")
        expect(store.background?.services.first { $0.id == "updater" }?.state == "unavailable", "missing publication source is not shown as active updating")
        await store.detectEnvironment()
        store.text(Setting.locale).wrappedValue = "en_GB"
        await store.previewEnvironment()
        expect(store.setupPlan == nil, "unsaved manual settings cannot be overwritten by candidate confirmation")
        await store.inspectEnvironment()
        expect(store.hasUnsavedSettings, "local discovery does not overwrite a manual draft")
        expect(store.settings["locale"] as? String == "en_GB", "manual draft survives local discovery")
        await store.refreshBackground()
        expect(store.settings["locale"] as? String == "en_GB" && store.hasUnsavedSettings, "refreshing actual services preserves a draft")
        await store.load()
        expect(store.chatgptVersion == "26.1117.31558" && store.chatgptBuild == "29513" &&
               store.aiVersions?.claude.embedded_cli.latest == "2.1.328" &&
               store.aiVersions?.chatgpt.embedded_cli.bundled_in_app == true &&
               store.aiVersions?.chatgpt.standalone_cli.selected_source_label == "Homebrew Cask" &&
               store.aiVersions?.chatgpt.desktop.sandbox_compat_mode == true,
               "status load populates ChatGPT version/build and symmetrical AI product version inspection receipt")
        expect(store.settings["locale"] as? String == "en_GB" && store.hasUnsavedSettings, "reloading authoritative status cannot replace a draft")
        store.discardChanges()
        expect(store.settings["locale"] as? String == "" && !store.hasUnsavedSettings, "discard restores the saved settings without saving")
        store.text(Setting.locale).wrappedValue = "en_GB"
        expect(!store.updateSourceReady, "missing update manifest and key remain unavailable")
        _ = await store.detectCurrentEnvironment()
        expect(store.currentEnvironment?.rows.count == 17, "current-state detection always exposes every check, including the ChatGPT service card")
        expect(store.currentEnvironment?.grants_launch_permission == false, "live observation cannot grant launch permission")
        expect(store.hasUnsavedSettings, "direct live detection does not require saving a manual draft")
        expect(store.settings["locale"] as? String == "en_GB", "direct live detection cannot replace draft settings")
        expect(store.currentEnvironment?.rows.first?.source != nil, "live row source is available to the UI")
        await store.save()
        store.text(Setting.country).wrappedValue = "GB"
        expect(store.hasUnsavedSettings, "editing policy requires save")
        await store.save()
        expect(!store.hasUnsavedSettings, "fixture save stays in memory")
        await store.perform(["checkdetail", "--online"])
        expect(store.audit?.rows.count == 17, "every row reaches the UI")
        expect(store.audit?.ready == false, "unknown STUN is not ready")
        expect(store.audit?.rows.contains { $0.state == "unknown" } == true, "unknown remains visible")
        store.text(Setting.country).wrappedValue = "JP"
        expect(store.audit == nil, "editing policy invalidates the previous launch-check display")
        store.diagnosticProxy = "socks5h://fixture:private@127.0.0.1:1080"
        await store.diagnoseProxy()
        expect(store.diagnostic?.checks.count == 2, "both independent transport checks are displayed")
        expect(store.diagnostic?.checks.first?.accessLabel == "需要账号认证", "401 is not login success")
        expect(store.diagnostic?.checks.last?.accessLabel == "访问受限", "403 remains restricted")
        expect(store.audit == nil, "transport receipt cannot restore invalidated launch readiness")
        expect(store.accounts?.current == nil, "transport check cannot initialize an account")
        expect(store.hasUnsavedSettings, "independent check does not reload or overwrite draft settings")
        expect(store.settings["proxy_url"] == nil, "private diagnostic proxy is not persisted in settings")
        expect(!store.busy, "diagnostic returns to idle")
        await store.save()
        await store.preview("repair")
        expect(store.plan?.actions.count == 1, "repair preview is reviewable")
        await store.applyPreview()
        expect(store.plan == nil, "applied preview cleared")
        await store.perform(["account", "switch", "B", "--product", "claude", "--apply", "--ack-unverified-version"])
        expect(store.accounts?.current == "B", "fixture switching updates only fixture state")
        expect(store.chatGPTAccounts?.current == "A", "Claude switching leaves the ChatGPT selection alone")
        await store.switchChatGPTAccount(to: "B")
        expect(store.chatGPTAccounts?.current == "B" && store.accounts?.current == "B",
               "the ChatGPT B action addresses its own two slots")
        await store.switchChatGPTAccount(to: "A")
        expect(store.chatGPTAccounts?.current == "A" && store.accounts?.current == "B" &&
               store.chatGPTAccounts?.accounts.first { $0.id == "B" }?.stored == true, "return to A retains B and the Claude slot")
        await store.switchChatGPTAccount(to: "Z")
        expect(store.chatGPTAccounts?.current == "A", "unknown ChatGPT slot cannot dispatch a switch")
        do {
            let readback = SwitcherStore(isFixture: true)
            func receipt(selected: String? = nil, current: String?, checked: Bool? = nil,
                         login: [String: String] = [:]) -> [String: Any] {
                let slots: [[String: Any]] = ["A", "B"].map { id in
                    var slot: [String: Any] = ["id": id, "stored": true, "current": current == id]
                    if let value = login[id] { slot["login_state"] = value }
                    return slot
                }
                var reply: [String: Any] = ["product": "chatgpt", "accounts": slots,
                                            "recovery_required": false, "detail": "isolated receipt"]
                if let selected { reply["selected"] = selected }
                if let current { reply["current"] = current }
                if let checked { reply["login_checked"] = checked }
                return reply
            }
            func slot(_ id: String) -> SwitcherAccountSlot? {
                readback.chatGPTAccounts?.accounts.first { $0.id == id }
            }
            readback.consumeChatGPTAccounts(receipt(current: "A"))
            expect(slot("A")?.current == true && slot("A")?.login_state != "logged_in",
                   "legacy status identifies a running profile without asserting desktop login")

            readback.consumeChatGPTAccounts(receipt(selected: "A", current: "A", checked: true,
                                                   login: ["A": "logged_in", "B": "signed_out"]))
            readback.consumeChatGPTAccounts(receipt(selected: "A", current: "A", checked: false))
            expect(slot("A")?.login_state == "logged_in" && slot("B")?.login_state == "signed_out",
                   "a summary reread preserves the separate login observations for unchanged profiles")
            readback.consumeChatGPTAccounts(receipt(selected: "A", current: "A", checked: true,
                                                   login: ["A": "unknown", "B": "signed_out"]))
            expect(slot("A")?.current == true && slot("A")?.login_state != "logged_in" &&
                   slot("B")?.login_state == "signed_out",
                   "a new inconclusive login check supersedes a previous positive observation")

            readback.consumeChatGPTAccounts(receipt(selected: "B", current: nil))
            expect(readback.chatGPTAccounts?.selected == "B" && readback.chatGPTAccounts?.current == nil &&
                   slot("B")?.current == false, "selected B survives a missing current process")
            await readback.switchChatGPTAccount(to: "B")
            expect(readback.chatGPTAccounts?.current == "B" && slot("B")?.current == true &&
                   slot("B")?.login_state != "logged_in",
                   "a selected but stopped B opens again without claiming a successful login")
            await readback.switchChatGPTAccount(to: "A")
            expect(readback.chatGPTAccounts?.current == "A" && slot("A")?.stored == true &&
                   slot("B")?.stored == true && slot("A")?.login_state != "logged_in",
                   "switching back to A retains both profile slots without granting login evidence")
        }
        expect(store.message.contains("隔离预览"), "fixture boundary remains visible")
        expect(!store.busy, "operation state returns to idle")
        store.flag(Setting.requireDNS).wrappedValue = true
        expect(!store.policyWarnings.contains { $0.contains("DNS") }, "DNS has no manual trusted-resolver warning")
        store.discardChanges()
        let planJSON = Data(#"{"id":"clock","title":"设置时区","scope":"administrator","before":"Asia/Tokyo","after":"Asia/Seoul"}"#.utf8)
        let change = try JSONDecoder().decode(SwitcherRepairAction.self, from: planJSON)
        expect(change.detail == "Asia/Tokyo → Asia/Seoul", "raw backend before/after values reach the review UI")
        let booleanJSON = Data(#"{"id":"guard","title":"保护","scope":"watch","before":false,"after":true}"#.utf8)
        let booleanChange = try JSONDecoder().decode(SwitcherRepairAction.self, from: booleanJSON)
        expect(booleanChange.detail == "关闭 → 开启", "boolean changes are human-readable")
        await store.previewProtection("guard_enabled", enable: true)
        expect(store.plan != nil, "service actions first produce a concrete preview")
        expect(store.settings["guard_enabled"] as? Bool != true, "preview cannot enable a guard")
        await store.applyPreview()
        await store.refreshBackground()
        expect(store.settings["guard_enabled"] as? Bool == true, "explicit application commits only the fixture service change")
        expect(store.background?.services.first { $0.id == "original" }?.state == "scheduled", "own guard changes retain the original bodyguard")
        let cancelledRead = SwitcherReadCancellation()
        cancelledRead.cancel()
        let neverStarted = Process(); neverStarted.executableURL = URL(fileURLWithPath: "/bin/sleep"); neverStarted.arguments = ["1"]
        do { try cancelledRead.start(neverStarted); fatalError("cancelled read should not start") }
        catch is CancellationError { expect(!neverStarted.isRunning, "cancel before start cannot launch a late read process") }
        let runningRead = SwitcherReadCancellation()
        let readProcess = Process(); readProcess.executableURL = URL(fileURLWithPath: "/bin/sleep"); readProcess.arguments = ["2"]
        try runningRead.start(readProcess); runningRead.cancel(); readProcess.waitUntilExit()
        expect(runningRead.isCancelled && !readProcess.isRunning, "read cancellation terminates only its attached read process")
        if CommandLine.arguments.count > 1 {
            let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
            let audit = try JSONDecoder().decode(EnvironmentAuditReceipt.self, from: data)
            expect(audit.rows.count == 15, "Python-to-Swift JSON contract")
            expect(audit.rows.contains { $0.id == "language" }, "client language is not dropped")
            expect(audit.rows.contains { $0.id == "asn" }, "ASN is not dropped")
            expect(audit.rows.contains { $0.id == "reachability" }, "reachability is not dropped")
            expect(audit.ready == false, "offline receipt cannot become a pass")
        }
        if CommandLine.arguments.count > 2 {
            let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2]))
            let diagnostic = try JSONDecoder().decode(ProxyDiagnosticReceipt.self, from: data)
            expect(diagnostic.reached, "Python transport receipt reaches its own UI model")
            expect(diagnostic.checks.first?.http_status == 401, "API authentication status is preserved")
            expect(diagnostic.checks.last?.http_status == 403, "web access restriction is preserved")
        }
        if CommandLine.arguments.count > 3 {
            let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[3]))
            let candidate = try JSONDecoder().decode(EnvironmentCandidate.self, from: data)
            expect(candidate.rows.count == 10, "Python onboarding preserves every observation row")
            expect(candidate.rows.first { $0.id == "country" }?.target == "未配置", "first-time Python target remains unset")
            expect(candidate.rows.first { $0.id == "locale" }?.proposed == "ja_JP", "Japanese date formats remain independent from English interface language")
        }
        if CommandLine.arguments.count > 4 {
            let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[4]))
            let detection = try JSONDecoder().decode(CurrentEnvironmentReceipt.self, from: data)
            expect(detection.rows.count == 15, "Python-to-Swift direct detection contract")
            expect(!detection.grants_launch_permission, "Python detection remains separate from launch authority")
            expect(detection.rows.first { $0.id == "timezone" }?.reference == "Asia/Tokyo", "reference timezone comes from current egress")
        }
        if CommandLine.arguments.count > 5 {
            let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[5]))
            let service = try JSONDecoder().decode(BackgroundServiceReceipt.self, from: data)
            expect(service.services.count == 4, "Python actual-service contract preserves both guards, timezone and updater")
            expect(service.services.first { $0.id == "original" }?.state == "scheduled", "one-shot original guard is shown as loaded")
            expect(service.services.first { $0.id == "updater" }?.state == "unavailable", "source-less update intent cannot become an active updater")
        }
        if CommandLine.arguments.count > 6 {
            let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[6]))
            let plan = try JSONDecoder().decode(SwitcherRepairPlan.self, from: data)
            expect(plan.actions.first?.detail?.contains("开启 → 关闭") == true, "real service preview differences reach the review sheet")
        }
        let failedRoundStore = SwitcherStore(isFixture: true)
        await failedRoundStore.load()
        _ = await failedRoundStore.detectCurrentEnvironment()
        let priorTime = failedRoundStore.currentEnvironment?.observed_at
        failedRoundStore.recordDetectionFailure("fixture: entire observation reader failed")
        expect(failedRoundStore.currentPolicyEvaluation == nil, "whole-reader failure cannot retain a ready preview")
        expect(failedRoundStore.currentEnvironmentIsHistorical, "previous observation is explicitly historical after whole-reader failure")
        expect(failedRoundStore.currentEnvironment?.observed_at == priorTime, "failure does not renew previous evidence time")
        _ = await failedRoundStore.detectCurrentEnvironment()
        expect(!failedRoundStore.currentEnvironmentIsHistorical && failedRoundStore.currentPolicyEvaluation != nil, "fresh successful round restores the shared current preview")
        // Each AI service declares its own policy: no key is shared, and a
        // service can only offer actions it can perform.
        let keys = AIPolicyCatalog.services.flatMap { policy in policy.criteria.map { policy.setting($0).key } }
        expect(Set(keys).count == keys.count, "policy keys belong to exactly one service")
        expect(AIPolicyCatalog.services.allSatisfy { policy in
            policy.criteria.allSatisfy { policy.setting($0).key == "\(policy.keyPrefix)_close_\($0.id)" }
        }, "a criterion's key is derived from its own family")
        let claude = AIPolicyCatalog.services.first { $0.id == "claude" }
        let openAI = AIPolicyCatalog.services.first { $0.id == "openai" }
        expect(claude?.actions.count == 3 && claude?.criteria.filter { $0.id != "session" }.allSatisfy { policy in
            claude?.setting(policy).fallback == "force"
        } == true, "the supervised session keeps the full action set")
        expect(claude?.criteria.first { $0.id == "session" }?.fallback == "close",
               "an unestablished session keeps the historical normal exit for Claude")
        expect(openAI?.actions.map(\.id) == ["force", "close", "warn"]
                   && openAI?.criteria.filter { $0.id != "session" }.allSatisfy { policy in
                       openAI?.setting(policy).fallback == "close"
                   } == true,
               "the OpenAI service offers the full action set and assumes close")
        expect(openAI?.criteria.first { $0.id == "session" }?.fallback == "close",
               "an unestablished session keeps the historical normal exit for ChatGPT")
        expect(openAI?.actions.contains(.force) == true,
               "force is available for every supervised family")
        expect(openAI?.note == nil, "no reduced action set means no explanation note")
        // Service differences are declared, not compared against an id string.
        expect(BackgroundServiceCatalog.descriptor("guard").toggle == Setting.guardEnabled
                   && BackgroundServiceCatalog.descriptor("watchdog").toggle == Setting.timezoneWatchdog,
               "each service's switch is looked up, never derived by name")
        expect(BackgroundServiceCatalog.descriptor("original").toggle == nil,
               "a service with no switch of its own has no key to write")
        expect(BackgroundServiceCatalog.descriptor("unknown").toggle == nil,
               "an unknown service gets no switch instead of a guessed key")
        // The pre-launch check must stream its stages: a launch or a launch
        // requirements preview that reports nothing read as a frozen button.
        expect(SwitcherStore.streamsPhasesForTest(["launch", "--apply"]), "a launch streams its stages")
        expect(SwitcherStore.streamsPhasesForTest(["launch", "--target", "chatgpt-desktop", "--apply"]),
               "a ChatGPT launch streams its stages")
        expect(SwitcherStore.streamsPhasesForTest(["checkdetail", "--online"]),
               "a launch requirements preview streams its stages")
        expect(SwitcherStore.streamsPhasesForTest(["setup", "apply", "--apply"]),
               "the setup transaction keeps streaming")
        expect(!SwitcherStore.streamsPhasesForTest(["logs"]),
               "an instant command streams nothing")
        expect(!SwitcherStore.streamsPhasesForTest(["account", "import", "--product", "claude"]),
               "a read-only account command streams nothing")
        expect(SwitcherStore.streamsPhasesForTest(["account", "switch", "A", "--product", "claude", "--apply"]),
               "an applying account switch streams its stages")
        // Each announced stage maps to exactly one determinate step, so the
        // launch row can show 1/3, 2/3, 3/3 instead of an endless spinner.
        expect(SetupProgressPhase.collectEvidence.launchStage == 1
                   && SetupProgressPhase.verifyLaunchConditions.launchStage == 2
                   && SetupProgressPhase.bindSession.launchStage == 3
                   && SetupProgressPhase.openApplication.launchStage == 3,
               "every launch stage maps to one determinate step")
        expect(SetupProgressPhase.applySettings.launchStage == nil,
               "a setup phase is not a launch step")
        expect(SetupProgressPhase.launchStageCount == 3, "the launch check has three stages")
        expect(SetupProgressPhase(rawValue: "collect_evidence") == .collectEvidence
                   && SetupProgressPhase(rawValue: "verify_launch_conditions") == .verifyLaunchConditions
                   && SetupProgressPhase(rawValue: "bind_session") == .bindSession
                   && SetupProgressPhase(rawValue: "open_application") == .openApplication,
               "the interface decodes the stage codes the backend emits")
        let scheduledDefault = try JSONDecoder().decode(
            BackgroundServiceRow.self,
            from: Data(#"{"id":"guard","title":"保护","state":"scheduled","detail":"","source":"launchctl","desired":true,"last_checked":1000}"#.utf8)
        )
        expect(scheduledDefault.healthy && scheduledDefault.statusLabel == "已加载",
               "scheduled service without execution_verified keeps legacy healthy state")
        let scheduledUnverified = try JSONDecoder().decode(
            BackgroundServiceRow.self,
            from: Data(#"{"id":"guard","title":"保护","state":"scheduled","detail":"","source":"launchctl","desired":true,"last_checked":1000,"execution_verified":false,"health_basis":"launchd_loaded_only"}"#.utf8)
        )
        expect(!scheduledUnverified.healthy && scheduledUnverified.statusLabel == "已加载（执行待确认）",
               "scheduled service with execution_verified=false is not reported as healthy")

        // SwitcherCommandRunner bounded timeout categorization tests
        let queryCategory = SwitcherCommandRunner.CommandCategory.classify(args: ["status"])
        expect(queryCategory == .readOnlyQuery && queryCategory.timeoutSeconds == 20.0,
               "read-only query command is classified with 20.0s bounded timeout")

        let interactiveCategory = SwitcherCommandRunner.CommandCategory.classify(args: ["setup", "apply", "--mode", "auto"])
        expect(interactiveCategory == .longRunningInteractive && interactiveCategory.timeoutSeconds == 60.0,
               "setup/launch command is classified with 60.0s interactive timeout")

        let mutatingCategory = SwitcherCommandRunner.CommandCategory.classify(args: ["account", "switch", "--apply", "slot-b"])
        expect(mutatingCategory == .mutatingTransaction && mutatingCategory.timeoutSeconds == 120.0,
               "mutating transaction command has 120.0s journal protection timeout")
        expect(SwitcherCommandRunner.CommandCategory.timeoutSeconds(args: ["evidence", "refresh", "--apply"]) > 180,
               "evidence requests outlive the backend's two bounded native probes")
        for arguments in [["checkdetail", "--online"], ["launch", "--apply"], ["account", "switch", "--apply", "slot-b"]] {
            expect(SwitcherCommandRunner.CommandCategory.timeoutSeconds(args: arguments) > 190,
                   "preflight callers allow collection plus remaining audit work")
        }

        let state = SwitcherCommandRunner.SafeExecutionState()
        expect(!state.isTimedOut, "initial execution state is not timed out")
        expect(!state.isExceededMaxBytes, "initial execution state has not exceeded max bytes")
        state.markTimedOut()
        expect(state.isTimedOut, "thread-safe state correctly records timedOut under lock")
        state.markExceededMaxBytes()
        expect(state.isExceededMaxBytes, "thread-safe state correctly records exceededMaxBytes under lock")
        state.setExitCode(124)
        expect(state.terminationStatus == 124, "terminationStatus correctly returned")

        // Event-driven live_egress -> MonitorStore & IpIntelStore 0ms push tests
        do {
            let liveStore = MonitorStore(
                leakChecks: LeakCheckStore(isFixture: true),
                aiChecks: AIProbeStore(isFixture: true),
                switcher: SwitcherStore(isFixture: true)
            )
            let nowTs = Date().timeIntervalSince1970
            let pv = ChannelPolicyVersionModel(policy_digest: "p1", guard_policy_digest: "g1")
            func makeLiveSnapshot(seq: UInt64, ip: String, city: String, node: String, at ts: Double) -> MonitorSnapshot {
                let proxy = ProxySnapshot(
                    observedAt: ts, entryState: "verified", entryReason: "fixture", entrySource: "fixture",
                    endpoint: "127.0.0.1:7890", listenerPID: 88, listenerPath: "/fixture/tag", apiState: "available",
                    apiReason: "", mode: "rule", coversProxy: true, expectedGroup: "AI", expectedNode: node,
                    selectedNode: node, globalNode: node, pinned: true, selectionChanged: false, flows: []
                )
                let channel = ChannelMonitorSnapshot(
                    producer_boot_id: "boot-live",
                    snapshot_seq: seq,
                    captured_at: ts,
                    saved_policy_version: pv,
                    families: [:],
                    live_egress: LiveEgressModel(
                        ip: ip, country: "JP", city: city, asn: "AS2516 KDDI",
                        is_hosting: false, observed_at: ts, vpn_mode: "rule",
                        selected_node: node, proxy_chain: ["海外AI", node],
                        context_id: "ctx-\(seq)", vpn_epoch_id: "ep:\(seq)"
                    )
                )
                return MonitorSnapshot(
                    capturedAt: ts,
                    health: .init(state: "running", mode: "ACTIVE", pid: 7, heartbeatAge: 0,
                                  started: "fixture", detail: "ok", alerts: "on"),
                    installed: true, autoStart: true, keepAlive: true, hasBaseline: true, stderrBytes: 0,
                    processes: [], events: [], proxy: proxy, proxyError: nil,
                    channelSupervision: channel,
                    logPath: "/fixture/log", backendVersion: "fixture", monitoredApps: ["claude"]
                )
            }

            liveStore.acceptSnapshot(
                makeLiveSnapshot(seq: 1, ip: "106.178.135.114", city: "Tokyo", node: "JP-05", at: nowTs),
                receivedAt: Date(timeIntervalSince1970: nowTs)
            )
            expect(liveStore.liveEgress?.ip == "106.178.135.114", "liveEgress exposes initial real-time exit IP")
            expect(liveStore.ipIntel.currentExitIP == "106.178.135.114" &&
                   liveStore.ipIntel.currentReport?.ip == "106.178.135.114",
                   "MODULE 01 IpIntelStore immediately tracks initial live exit IP")

            liveStore.acceptSnapshot(
                makeLiveSnapshot(seq: 2, ip: "106.178.140.22", city: "Tokyo", node: "JP-11", at: nowTs + 1),
                receivedAt: Date(timeIntervalSince1970: nowTs + 1)
            )
            expect(liveStore.liveEgress?.ip == "106.178.140.22" &&
                   liveStore.liveEgress?.proxy_chain == ["海外AI", "JP-11"],
                   "liveEgress updates immediately on VPN sub-group or IP change")
            expect(liveStore.ipIntel.currentExitIP == "106.178.140.22" &&
                   liveStore.ipIntel.selectedIP == "106.178.140.22" &&
                   liveStore.ipIntel.currentReport?.ip == "106.178.140.22",
                   "MODULE 01 IpIntelStore never stays latched on the old exit IP")

            liveStore.ipIntel.focusAndQuery("8.8.8.8")
            expect(liveStore.ipIntel.selectedIP == "8.8.8.8" && liveStore.ipIntel.currentReport?.ip == "8.8.8.8",
                   "explicit custom IP lookup displays custom IP report")
            liveStore.acceptSnapshot(
                makeLiveSnapshot(seq: 3, ip: "106.178.145.66", city: "Tokyo", node: "JP-12", at: nowTs + 2),
                receivedAt: Date(timeIntervalSince1970: nowTs + 2)
            )
            expect(liveStore.ipIntel.currentExitIP == "106.178.145.66" && liveStore.ipIntel.selectedIP == "8.8.8.8",
                   "live exit updates in background while preserving explicit custom lookup")
            liveStore.ipIntel.focusAndQuery(liveStore.ipIntel.currentExitIP)
            expect(liveStore.ipIntel.customQueryIP == nil &&
                   liveStore.ipIntel.selectedIP == "106.178.145.66" &&
                   liveStore.ipIntel.currentReport?.ip == "106.178.145.66",
                   "switching back to current exit unlatches custom query and follows live exit")
        }

        // Controlled isolated browser launch & block_external_bypasses default-on contracts
        do {
            let browserStore = SwitcherStore(isFixture: true)
            expect(Setting.blockExternalBypasses.key == "block_external_bypasses",
                   "blockExternalBypasses uses exact config wire key")
            expect(browserStore.isOn(Setting.blockExternalBypasses) == true &&
                   browserStore.flag(Setting.blockExternalBypasses).wrappedValue == true,
                   "block_external_bypasses defaults to true when absent in settings")

            browserStore.flag(Setting.blockExternalBypasses).wrappedValue = false
            expect(browserStore.isOn(Setting.blockExternalBypasses) == false && browserStore.hasUnsavedSettings,
                   "explicitly disabling block_external_bypasses marks draft false")

            var browserCalls: [[String]] = []
            browserStore.accountCommandFixture = { args, _ in
                browserCalls.append(args)
                return Data(#"{"status":"ok","product":"claude","slot":"A","message":"已启动受控隔离浏览器（槽位 A）"}"#.utf8)
            }

            // Unsaved settings must block browser launch before invoking watch-engine
            await browserStore.launchControlledBrowser(product: .claude, slot: "A")
            expect(browserCalls.isEmpty && browserStore.failure,
                   "unsaved settings block controlled browser launch before invoking CLI")

            browserStore.discardChanges()
            expect(browserStore.isOn(Setting.blockExternalBypasses) == true && !browserStore.hasUnsavedSettings,
                   "discarding draft restores block_external_bypasses default true")

            let browserCategory = SwitcherCommandRunner.CommandCategory.classify(
                args: ["browser-launch", "--product", "claude", "--slot", "A", "--apply"]
            )
            expect(browserCategory == .mutatingTransaction &&
                   SwitcherCommandRunner.CommandCategory.timeoutSeconds(
                       args: ["browser-launch", "--product", "claude", "--slot", "A", "--apply"]
                   ) > 190,
                   "browser-launch --apply uses mutatingTransaction classification and preflight-grade timeout")

            await browserStore.launchControlledBrowser(product: .claude, slot: "A")
            expect(browserCalls == [["browser-launch", "--product", "claude", "--slot", "A", "--apply"]],
                   "Claude controlled browser launch passes exact CLI arguments")
            expect(!browserStore.failure &&
                   browserStore.launchingBrowserSlot == nil &&
                   browserStore.accountFeedback[.claude] == "已启动受控隔离浏览器（槽位 A）" &&
                   browserStore.background != nil,
                   "successful controlled browser launch updates feedback, clears slot busy marker, and refreshes background")

            browserStore.accountCommandFixture = { args, _ in
                browserCalls.append(args)
                return Data(#"{"status":"ok","product":"chatgpt","slot":"B","message":"已启动 ChatGPT 槽位 B 受控浏览器"}"#.utf8)
            }
            await browserStore.launchControlledBrowser(product: .openAI, slot: "B", url: "https://chatgpt.com/auth/login")
            expect(browserCalls.last == [
                "browser-launch", "--product", "chatgpt", "--slot", "B",
                "--url", "https://chatgpt.com/auth/login", "--apply"
            ], "ChatGPT controlled browser launch passes --product chatgpt, --slot B, and --url")
            expect(!browserStore.failure && browserStore.accountFeedback[.openAI] == "已启动 ChatGPT 槽位 B 受控浏览器",
                   "ChatGPT controlled browser launch records product feedback")

            let countBeforeInvalidSlot = browserCalls.count
            await browserStore.launchControlledBrowser(product: .claude, slot: "1")
            expect(browserCalls.count == countBeforeInvalidSlot && browserStore.failure,
                   "invalid slot identifier is rejected before invoking CLI")
        }

        // ManagedVpnStatusPayload.external_controller, VpnExpectation dirty tracking & SlotPassport authoritative city contracts
        do {
            let vpnJson = Data(#"""
            {
              "status": "ok",
              "mode": "external",
              "managed_config": {"relay_via_host_vpn": false},
              "active_physical_interface": "en0",
              "runtime": {"schema": 1, "mode": "external", "state": "inactive", "pid": null, "node_id": null, "node_name": null, "protocol_label": null, "outbound_interface": "en0", "upstream_endpoint": null, "started_at": null, "updated_at": null, "error_code": null, "error_message": null},
              "core": {"available": true, "source": "bundled", "sha256_prefix": "abcdef012345", "error_code": null, "message": null},
              "service": {"configured": false, "label": "", "host": "", "has_token": false, "last_synced_at": null, "last_error": null, "notice": null},
              "subscriptions": [],
              "selected_node": null,
              "node_count": 1,
              "nodes": [{
                "id": "jp-11",
                "name": "🇯🇵 日本家宽 11丨3x JP",
                "provider_kind": "subscription",
                "source_id": "sub-1",
                "protocol": "shadowsocks",
                "protocol_label": "Shadowsocks · Obfs",
                "server_masked": "222.10.*.*",
                "port": 443,
                "sni": null,
                "fingerprint": null,
                "flow": null,
                "reality": false,
                "protocol_note": null,
                "probe": {"latency_ms": 86, "egress_ip": "222.10.88.38", "country": "JP", "region": "Tokyo", "isp": "KDDI", "checked_at": 1700000000, "error": null}
              }],
              "external_controller": {
                "available": true,
                "client_label": "TAG (Mihomo)",
                "current_mode": "global",
                "tun_enabled": true,
                "active_group": "GLOBAL",
                "active_node": "🇯🇵 日本家宽 11丨3x JP",
                "groups": [
                  {
                    "name": "GLOBAL",
                    "kind": "Selector",
                    "now": "🇯🇵 日本家宽 11丨3x JP",
                    "resolved_leaf": "🇯🇵 日本家宽 11丨3x JP",
                    "nodes": ["🇯🇵 日本家宽 11丨3x JP", "🇺🇸 美国-家宽 01丨5x US"]
                  },
                  {
                    "name": "🧲 海外AI",
                    "kind": "Selector",
                    "now": "🙂 TAGSS",
                    "resolved_leaf": "🇯🇵 日本家宽 11丨3x JP",
                    "nodes": ["🇯🇵 日本家宽 11丨3x JP"]
                  }
                ]
              }
            }
            """#.utf8)
            let decodedVpn = try JSONDecoder().decode(ManagedVpnStatusPayload.self, from: vpnJson)
            expect(decodedVpn.external_controller?.available == true &&
                   decodedVpn.external_controller?.client_label == "TAG (Mihomo)" &&
                   decodedVpn.external_controller?.current_mode == "global" &&
                   decodedVpn.external_controller?.tun_enabled == true &&
                   decodedVpn.external_controller?.active_group == "GLOBAL" &&
                   decodedVpn.external_controller?.groups.count == 2 &&
                   decodedVpn.external_controller?.groups[1].resolved_leaf == "🇯🇵 日本家宽 11丨3x JP",
                   "ManagedVpnStatusPayload decodes external_controller groups and resolved_leaf")
            expect(decodedVpn.nodes.first?.compactProtocolLabel == "SS · Obfs",
                   "ManagedVpnNode.compactProtocolLabel shortens Shadowsocks · Obfs to SS · Obfs")

            let vpnStore = ManagedVpnStore(isFixture: true)
            expect(vpnStore.externalController?.available == true, "fixture ManagedVpnStore provides sample externalController")
            vpnStore.applyStatus(decodedVpn)
            expect(vpnStore.externalController == decodedVpn.external_controller && vpnStore.nodes.count == 1,
                   "ManagedVpnStore.applyStatus updates externalController and nodes")

            // VpnExpectation dirty state tracking
            let expStore = SwitcherStore(isFixture: true)
            await expStore.load()
            expect(!expStore.hasUnsavedVpnExpectationChanges, "initial VPN expectation draft matches saved baseline")
            expStore.text(Setting.country).wrappedValue = "JP"
            expect(!expStore.hasUnsavedVpnExpectationChanges && expStore.hasUnsavedSettings,
                   "unrelated ordinary draft does not mark VPN expectation dirty")
            expStore.updateVpnExpectationDraft(
                proxyGroup: "GLOBAL",
                runningMode: "global",
                expectedNode: "🇯🇵 日本家宽 11丨3x JP",
                requireTun: .some(true)
            )
            expect(expStore.hasUnsavedVpnExpectationChanges, "updating VPN expectation draft marks it dirty")
            await expStore.confirmAndSaveVpnExpectation()
            expect(!expStore.hasUnsavedVpnExpectationChanges && expStore.savedVpnExpectationModel.configured,
                   "saving VPN expectation clears dirty flag while keeping configured baseline")

            // SlotPassport authoritative city resolution & bind-env stdin contract
            let passportStore = SwitcherStore(isFixture: true)
            await passportStore.load()

            var envObj = try JSONSerialization.jsonObject(with: SwitcherStore.fixtureCurrentEnvironment()) as! [String: Any]
            envObj["egress_reference"] = [
                "ip": "222.10.88.38",
                "country": "JP",
                "timezone": "Asia/Tokyo",
                "checked_at": 1700000000.0,
                "context_id": "fixture-context-0001"
            ]
            envObj["display_facts"] = [
                "online": [
                    "trace": ["ip": "222.10.88.38", "loc": "JP"],
                    "geo": ["ip": "222.10.88.38", "country": "JP", "city": "Tokyo", "region": "Tokyo", "timezone": "Asia/Tokyo"]
                ]
            ]
            let envWithGeoCity = try JSONDecoder().decode(
                CurrentEnvironmentReceipt.self,
                from: JSONSerialization.data(withJSONObject: envObj)
            )
            let bg = try JSONDecoder().decode(BackgroundServiceReceipt.self, from: SwitcherStore.fixtureBackground())
            passportStore.loadReviewReceipts(envWithGeoCity, background: bg)
            expect(passportStore.currentEnvironment?.display_facts?.online?.geo?.city == "Tokyo" &&
                   passportStore.currentEnvironment?.display_facts?.online?.geo?.region == "Tokyo",
                   "EnvironmentGeoFacts decodes city and region")

            let wardReport = IpIntelReport(
                schema: 1,
                status: "complete",
                ip: "222.10.88.38",
                country: "Japan",
                countryCode: "JP",
                region: "Tokyo",
                city: "Hatsudai",
                asn: 2516,
                asOrganization: "KDDI CORPORATION",
                company_name: "KDDI CORPORATION",
                score: IpScoreSummary(value: 95, tier: "excellent", label: "极佳", factors: [])
            )
            expect(wardReport.isComplete, "fixture IpIntelReport with Hatsudai ward and Tokyo region is complete")

            let checkSlotWire = Data(#"""
            {
              "status": "ok",
              "product": "claude",
              "slot": "A",
              "configured": false,
              "passed": true,
              "slot_passport": null,
              "write_expectation": {
                "expected_archive_id": "arc-claude-a",
                "expected_archive_revision": 1,
                "expected_environment_revision": 0
              },
              "verdict": {
                "configured": false,
                "passed": true,
                "ip_policy": "none",
                "subnet_note": null,
                "blockers": [],
                "summary": "当前槽位未配置专属环境"
              },
              "observation": {
                "egress_ip": "222.10.88.38",
                "egress_country": "JP",
                "egress_city": "Tokyo",
                "egress_region": "Tokyo",
                "egress_asn": "AS2516",
                "is_hosting": false,
                "system_timezone": "Asia/Tokyo",
                "system_locale": "ja_JP",
                "vpn_mode": "external",
                "active_node_name": "🇯🇵 日本家宽 11丨3x JP",
                "active_managed_node_id": null
              }
            }
            """#.utf8)

            var recordedBindPayload: [String: Any]?
            var recordedCommands: [[String]] = []
            passportStore.accountCommandFixture = { args, input in
                recordedCommands.append(args)
                if args.starts(with: ["account", "check-slot"]) {
                    return checkSlotWire
                }
                if args.starts(with: ["account", "bind-env"]) {
                    recordedBindPayload = try JSONSerialization.jsonObject(with: input ?? Data()) as? [String: Any]
                    return Data(#"{"status":"ok","product":"claude","slot":"A","message":"已绑定槽位 A"}"#.utf8)
                }
                return SwitcherStore.fixtureStatus()
            }

            let checkedObs = await passportStore.checkSlotPassport(.claude, slot: "A")
            expect(checkedObs?.observation?.egress_city == "Tokyo" &&
                   checkedObs?.observation?.egress_region == "Tokyo" &&
                   checkedObs?.observation?.egress_asn == "AS2516" &&
                   recordedCommands.last == ["account", "check-slot", "A", "--product", "claude"],
                   "checkSlotPassport queries watch-engine account check-slot and decodes LiveSlotObservationModel")

            expect(SlotPassportBindSheet.resolveDisplayCity(
                liveObservation: checkedObs?.observation,
                environment: passportStore.currentEnvironment,
                liveReport: wardReport
            ) == "Tokyo", "SlotPassportBindSheet prefers Rust liveObservation.egress_city over IpIntel ward Hatsudai")
            expect(SlotPassportBindSheet.resolveDisplayCity(
                liveObservation: nil,
                environment: passportStore.currentEnvironment,
                liveReport: wardReport
            ) == "Tokyo", "SlotPassportBindSheet falls back to online.geo.city before IpIntel report")
            expect(SlotPassportBindSheet.resolveDisplayCity(
                liveObservation: nil,
                environment: nil,
                liveReport: wardReport
            ) == "Tokyo", "SlotPassportBindSheet prefers IpIntel region (Tokyo) over ward city (Hatsudai) when Rust geo is absent")

            let bindRes = await passportStore.bindSlotPassport(
                .claude,
                slot: "A",
                ipPolicy: "same_isp_city",
                ipIntelReport: wardReport,
                liveObservation: checkedObs?.observation,
                expectation: checkedObs?.write_expectation
            )
            if case .failure(let err) = bindRes {
                expect(false, "bindSlotPassport should succeed in fixture command test: \(err)")
            }
            expect(recordedBindPayload?["bound_city"] == nil &&
                   recordedBindPayload?["bound_region"] as? String == "Tokyo" &&
                   recordedBindPayload?["bound_asn"] as? String == "AS2516" &&
                   recordedBindPayload?["ip_policy"] as? String == "same_isp_city" &&
                   recordedBindPayload?["expected_archive_id"] as? String == "arc-claude-a" &&
                   recordedBindPayload?["expected_archive_revision"] as? UInt64 == 1 &&
                   recordedBindPayload?["expected_environment_revision"] as? UInt64 == 0,
                   "bindSlotPassport omits ipIntelReport.city (Hatsudai) when online.geo.city exists, while passing bound_region=Tokyo and write_expectation")

            // When online.geo.city and liveObservation.egress_city are both absent, fallback city & region are sent
            envObj["display_facts"] = [
                "online": [
                    "trace": ["ip": "222.10.88.38", "loc": "JP"],
                    "geo": ["ip": "222.10.88.38", "country": "JP", "timezone": "Asia/Tokyo"]
                ]
            ]
            let envWithoutGeoCity = try JSONDecoder().decode(
                CurrentEnvironmentReceipt.self,
                from: JSONSerialization.data(withJSONObject: envObj)
            )
            passportStore.loadReviewReceipts(envWithoutGeoCity, background: bg)
            recordedBindPayload = nil
            _ = await passportStore.bindSlotPassport(
                .claude,
                slot: "A",
                ipPolicy: "same_isp_city",
                ipIntelReport: wardReport,
                liveObservation: nil,
                expectation: checkedObs?.write_expectation
            )
            expect(recordedBindPayload?["bound_city"] as? String == "Hatsudai" &&
                   recordedBindPayload?["bound_region"] as? String == "Tokyo",
                   "bindSlotPassport forwards ipIntelReport city + region only when authoritative Rust geo city is absent")

            // R61: Explicit dialog cancellation revokes prepared destructive confirmation so subsequent calls fail closed
            var invokedUnbindEnvAfterCancel = false
            passportStore.accountCommandFixture = { args, _ in
                if args.starts(with: ["account", "prepare-confirm"]) {
                    return Data(#"""
                    {
                      "status": "ok",
                      "operation_id": "confirm-claude-cleanup-1",
                      "agent_id": "claude",
                      "expected_slot_id": "A",
                      "expected_archive_id": "arc-claude-a",
                      "expected_archive_revision": 1,
                      "expected_index_revision": 1,
                      "expected_environment_revision": 0,
                      "action": "cleanup_environment",
                      "cleanup_scope": "slot_environment_only"
                    }
                    """#.utf8)
                }
                if args.starts(with: ["account", "unbind-env"]) {
                    invokedUnbindEnvAfterCancel = true
                    return Data(#"{"status":"ok"}"#.utf8)
                }
                return SwitcherStore.fixtureStatus()
            }
            passportStore.beginDestructiveConfirmation(.claude, slot: "A", actions: [.cleanupEnvironment])
            passportStore.cancelDestructiveConfirmation(.claude, slot: "A", actions: [.cleanupEnvironment])
            let cancelledUnbindRes = await passportStore.unbindSlotPassport(.claude, slot: "A")
            if case .success = cancelledUnbindRes {
                expect(false, "cancelled destructive confirmation must not allow unbindSlotPassport to execute")
            }
            expect(!invokedUnbindEnvAfterCancel, "cancelDestructiveConfirmation prevents unbind-env execution without re-confirming")

            // Controlled launch fast-path: 30-minute unchanged network context reuse & invalidation checks
            let fastStore = SwitcherStore(isFixture: true)
            fastStore.loadReviewScenario(.normal)
            expect(fastStore.canFastPathControlledLaunch(product: .claude),
                   "fresh normal environment allows fast-path controlled launch")
            expect(fastStore.canFastPathControlledLaunch(product: .openAI),
                   "fresh normal environment allows fast-path ChatGPT controlled launch")

            let nowEpoch = Date().timeIntervalSince1970
            if var tenMinEnv = fastStore.currentEnvironment,
               let bgNow = fastStore.background {
                let tenMinAgo = nowEpoch - 600.0
                let displayExp = tenMinAgo + 300.0
                tenMinEnv.observed_at = tenMinAgo
                tenMinEnv.expires_at = displayExp
                if let p = tenMinEnv.policy_evaluation {
                    tenMinEnv.policy_evaluation = EnvironmentPolicyEvaluation(
                        purpose: p.purpose, grants_launch_permission: false,
                        observed_at: tenMinAgo, expires_at: displayExp,
                        observation_id: p.observation_id, context_id: p.context_id,
                        policy: p.policy, rows: p.rows, blocked: p.blocked,
                        ready: p.ready, message: p.message,
                        egress_reference: p.egress_reference, facts: p.facts,
                        session_guard: p.session_guard, launch_target: p.launch_target
                    )
                }
                fastStore.loadReviewReceipts(tenMinEnv, background: bgNow)
                expect(fastStore.canFastPathControlledLaunch(product: .claude),
                       "unchanged network context within 30 minutes (e.g. 10m) avoids redundant launch preflight modal")

                let fortyMinAgo = nowEpoch - 2400.0
                let oldExp = fortyMinAgo + 300.0
                tenMinEnv.observed_at = fortyMinAgo
                tenMinEnv.expires_at = oldExp
                if let p = tenMinEnv.policy_evaluation {
                    tenMinEnv.policy_evaluation = EnvironmentPolicyEvaluation(
                        purpose: p.purpose, grants_launch_permission: false,
                        observed_at: fortyMinAgo, expires_at: oldExp,
                        observation_id: p.observation_id, context_id: p.context_id,
                        policy: p.policy, rows: p.rows, blocked: p.blocked,
                        ready: p.ready, message: p.message,
                        egress_reference: p.egress_reference, facts: p.facts,
                        session_guard: p.session_guard, launch_target: p.launch_target
                    )
                }
                fastStore.loadReviewReceipts(tenMinEnv, background: bgNow)
                expect(!fastStore.canFastPathControlledLaunch(product: .claude),
                       "environment older than 30 minutes without live supervision falls back to preflight modal")
            }

            fastStore.loadReviewScenario(.ipChanged)
            expect(!fastStore.canFastPathControlledLaunch(product: .claude),
                   "locked or IP-changed scenario blocks fast-path controlled launch")

            // Staged update readiness must survive `running_ai_blocks_update` without reverting to re-download
            let stageTempRoot = FileManager.default.temporaryDirectory
                .appendingPathComponent("watch-stage-test-\(UUID().uuidString)")
            let stageDirURL = stageTempRoot.appendingPathComponent("update-stage-fixture01")
            let stagedAppURL = stageDirURL.appendingPathComponent("payload/app/Agent Watch.app")
            try FileManager.default.createDirectory(at: stagedAppURL, withIntermediateDirectories: true)
            try Data("{}".utf8).write(to: stageDirURL.appendingPathComponent("release-manifest.json"))
            defer { try? FileManager.default.removeItem(at: stageTempRoot) }

            let updateMonitor = MonitorStore(
                leakChecks: LeakCheckStore(isFixture: true),
                aiChecks: AIProbeStore(isFixture: true),
                switcher: SwitcherStore(isFixture: true)
            )
            updateMonitor.setUpdateProgressForFixture(UpdateProgressModel(
                phase: "ready_to_restart",
                percent: 100,
                downloaded_bytes: 52_000_000,
                total_bytes: 52_000_000,
                stage_dir: stageDirURL.path,
                updated_at: Date().timeIntervalSince1970,
                message: "更新包已下载并通过全部校验",
                error_code: nil
            ))
            expect(updateMonitor.isUpdateReadyToRestart && !updateMonitor.isUpdateBlockedByRunningClients,
                   "verified staged update directory sets isUpdateReadyToRestart=true")

            // Simulate Antigravity still running when user clicks "立即重启软件" (`phase: "failed"`, `stage_dir` retained)
            updateMonitor.setUpdateProgressForFixture(UpdateProgressModel(
                phase: "failed",
                percent: 100,
                downloaded_bytes: 52_000_000,
                total_bytes: 52_000_000,
                stage_dir: stageDirURL.path,
                updated_at: Date().timeIntervalSince1970,
                message: "检测到受控 AI 客户端仍在运行（Antigravity (PID 4242)）；请先退出相关客户端后再点击立即重启软件",
                error_code: "running_ai_blocks_update"
            ))
            expect(updateMonitor.isUpdateReadyToRestart && updateMonitor.isUpdateBlockedByRunningClients &&
                   updateMonitor.stagedUpdateDirectory == stageDirURL.path,
                   "running_ai_blocks_update keeps isUpdateReadyToRestart=true so closing agy and clicking restart never re-downloads")

            // Simulate invalid/deleted staged bundle (`clear_invalid_staged_dir` removes `Agent Watch.app`) -> falls back to re-download
            try FileManager.default.removeItem(at: stagedAppURL)
            updateMonitor.setUpdateProgressForFixture(UpdateProgressModel(
                phase: "failed",
                percent: 92,
                downloaded_bytes: nil,
                total_bytes: nil,
                stage_dir: stageDirURL.path,
                updated_at: Date().timeIntervalSince1970,
                message: "已校验的更新应用目录缺失",
                error_code: "release_incomplete"
            ))
            expect(!updateMonitor.isUpdateReadyToRestart && updateMonitor.stagedUpdateDirectory == nil,
                   "missing or cleared staged app bundle resets isUpdateReadyToRestart=false to expose manual re-download")
        }

        // R89 + R96: T31 SwitcherStore matrix UI workflows (full-table cell, single-column switch, row-batch proposal)
        //            & 4th Dynamic Agent ("nova") generic account workspace end-to-end state machine
        do {
            let t31CellStore = SwitcherStore(isFixture: true)
            await t31CellStore.load()
            await t31CellStore.setMatrixBoolCell(agentId: "chatgpt", policyId: "require_dns", enabled: false)
            let claudeBefore = t31CellStore.policyMatrix.cells["claude"]
            let agyBefore = t31CellStore.policyMatrix.cells["antigravity"]
            let gptRiskBefore = t31CellStore.policyMatrix.cells["chatgpt"]?["risk_action.dns"]?.effective_value

            // 1. Full-table / single-column cell toggle via real preview -> apply-cells wire contract
            var matrixWireCalls: [[String]] = []
            var capturedProposalDigest: String?
            let baseMatrixSnapshot = t31CellStore.policyMatrix
            t31CellStore.configurationCommandFixture = { args, input in
                matrixWireCalls.append(args)
                let reqObj = (try? JSONSerialization.jsonObject(with: input) as? [String: Any]) ?? [:]
                if args == ["config", "preview-cells"] {
                    let previewPayload: [String: Any] = [
                        "status": "ok",
                        "preview": [
                            "catalog_revision": baseMatrixSnapshot.catalog_revision,
                            "base_revision": baseMatrixSnapshot.saved_revision,
                            "next_revision": baseMatrixSnapshot.saved_revision + 1,
                            "proposal_digest": "prop-t31-dns-01",
                            "changes": [[
                                "agent_id": "chatgpt",
                                "policy_id": "require_dns",
                                "previous_effective": false,
                                "proposed_effective": true,
                                "requires_force_confirmation": false
                            ]],
                            "excluded": [],
                            "uncovered_policies": [],
                            "required_force_confirmations": [],
                            "impacted_agents": ["chatgpt"]
                        ]
                    ]
                    return try JSONSerialization.data(withJSONObject: previewPayload)
                }
                if args == ["config", "apply-cells", "--apply"] {
                    capturedProposalDigest = reqObj["expected_proposal_digest"] as? String
                    let nextRev = baseMatrixSnapshot.saved_revision + 1
                    var matrixObj = (try JSONSerialization.jsonObject(with: JSONEncoder().encode(baseMatrixSnapshot)) as? [String: Any]) ?? [:]
                    matrixObj["saved_revision"] = nextRev
                    var allCells = (matrixObj["cells"] as? [String: [String: Any]]) ?? [:]
                    var gptCells = allCells["chatgpt"] ?? [:]
                    var dnsCell = (gptCells["require_dns"] as? [String: Any]) ?? [:]
                    dnsCell["stored_value"] = true
                    dnsCell["effective_value"] = true
                    dnsCell["force_confirmed"] = false
                    gptCells["require_dns"] = dnsCell
                    allCells["chatgpt"] = gptCells
                    matrixObj["cells"] = allCells
                    return try JSONSerialization.data(withJSONObject: [
                        "status": "ok",
                        "config": ["schema": 4, "revision": nextRev],
                        "policy_matrix": matrixObj
                    ])
                }
                return Data(#"{"status":"ok"}"#.utf8)
            }

            await t31CellStore.setMatrixBoolCell(agentId: "chatgpt", policyId: "require_dns", enabled: true)
            expect(matrixWireCalls == [["config", "preview-cells"], ["config", "apply-cells", "--apply"]] &&
                   capturedProposalDigest == "prop-t31-dns-01",
                   "SwitcherStore.setMatrixBoolCell runs preview-cells then commits with exact proposal_digest")
            expect(t31CellStore.policyMatrix.cells["chatgpt"]?["require_dns"]?.effective_value == .bool(true) &&
                   t31CellStore.policyMatrix.cells["chatgpt"]?["risk_action.dns"]?.effective_value == gptRiskBefore &&
                   t31CellStore.policyMatrix.cells["claude"] == claudeBefore &&
                   t31CellStore.policyMatrix.cells["antigravity"] == agyBefore,
                   "T31 cell workflow updates only (chatgpt, require_dns) without touching sibling policies or agents")

            // 2. Row-batch preview sheet -> commit proposal workflow converges to the exact same cell state
            let t31RowStore = SwitcherStore(isFixture: true)
            await t31RowStore.load()
            await t31RowStore.setMatrixBoolCell(agentId: "chatgpt", policyId: "require_dns", enabled: false)
            await t31RowStore.previewRowBatchProposal(
                policyId: "require_dns",
                agentIds: ["chatgpt"],
                value: .bool(true)
            )
            expect(t31RowStore.activeMatrixPreview != nil &&
                   t31RowStore.activeMatrixPreview?.preview.changes.map(\.agent_id) == ["chatgpt"],
                   "previewRowBatchProposal stages MatrixPendingProposal targeting chatgpt")
            if let proposal = t31RowStore.activeMatrixPreview {
                await t31RowStore.commitMatrixProposal(proposal, confirmedForceCells: [])
            }
            expect(t31RowStore.activeMatrixPreview == nil &&
                   t31RowStore.policyMatrix.cells["chatgpt"]?["require_dns"]?.effective_value == .bool(true) &&
                   t31RowStore.policyMatrix.cells["chatgpt"]?["require_dns"]?.effective_value ==
                   t31CellStore.policyMatrix.cells["chatgpt"]?["require_dns"]?.effective_value,
                   "T31 row-batch workflow converges to identical effective cell value as single-cell workflow")

            // 3. 4th Dynamic Agent ("nova") full account workspace lifecycle:
            //    status -> save -> switch -> check-slot/bind-env -> cancel-confirm fail-closed -> unbind-env -> unbind -> recover
            let dynStore = SwitcherStore(isFixture: true)
            await dynStore.load()
            var novaSlots: [[String: Any]] = [
                [
                    "slot": "A",
                    "stored": true,
                    "archive_id": "arc-nova-a",
                    "revision": 1,
                    "account_uid": "nova-uid-a",
                    "email": "a@nova.invalid",
                    "plan_type": "Pro",
                    "data_domain": "/tmp/nova-slot-a"
                ]
            ]
            var novaSelected = "A"
            var novaIndexRev: UInt64 = 1
            var novaEnvRev: UInt64 = 0
            var novaEnvBound = false
            var novaRecoveryRequired = false
            var novaCommands: [[String]] = []

            dynStore.accountCommandFixture = { args, input in
                novaCommands.append(args)
                if args == ["account", "status", "--product", "nova"] {
                    return try JSONSerialization.data(withJSONObject: [
                        "status": "ok",
                        "agent_id": "nova",
                        "selected": novaSelected,
                        "index_revision": novaIndexRev,
                        "recovery_required": novaRecoveryRequired,
                        "live_identity": "nova-uid-\(novaSelected.lowercased())",
                        "matched_live_slot": novaSelected,
                        "accounts": novaSlots
                    ])
                }
                if args.starts(with: ["account", "check-slot"]) && args.contains("nova") {
                    let slot = args[2]
                    let row = novaSlots.first(where: { ($0["slot"] as? String) == slot })
                    let arcId = (row?["archive_id"] as? String) ?? "arc-nova-\(slot.lowercased())"
                    let arcRev = (row?["revision"] as? Int) ?? 1
                    let passportObj: Any = (novaEnvBound && slot == "A") ? [
                        "slot": "A",
                        "ip_policy": "exact_ip",
                        "bound_ip": "222.10.88.38",
                        "bound_country": "JP",
                        "environment_revision": novaEnvRev
                    ] : NSNull()
                    return try JSONSerialization.data(withJSONObject: [
                        "status": "ok",
                        "product": "nova",
                        "slot": slot,
                        "configured": novaEnvBound && slot == "A",
                        "passed": true,
                        "slot_passport": passportObj,
                        "write_expectation": [
                            "expected_archive_id": arcId,
                            "expected_archive_revision": arcRev,
                            "expected_environment_revision": (slot == "A") ? novaEnvRev : 0
                        ]
                    ])
                }
                if args == ["account", "save", "B", "--product", "nova", "--apply"] {
                    let body = (try? JSONSerialization.jsonObject(with: input ?? Data()) as? [String: Any]) ?? [:]
                    expect(body["token"] as? String == "nova-token-b", "saveDynamicAgentAccount forwards raw JSON payload")
                    novaIndexRev += 1
                    novaSlots.append([
                        "slot": "B",
                        "stored": true,
                        "archive_id": "arc-nova-b",
                        "revision": 1,
                        "account_uid": "nova-uid-b",
                        "email": "b@nova.invalid"
                    ])
                    return Data(#"{"status":"ok","slot":"B","message":"已保存 Nova 槽位 B"}"#.utf8)
                }
                if args == ["account", "switch", "B", "--product", "nova", "--client", "desktop", "--no-launch", "--apply", "--ack-unverified-version"] {
                    novaSelected = "B"
                    novaIndexRev += 1
                    return Data(#"{"status":"ok","selected":"B","message":"已切换 Nova 至槽位 B"}"#.utf8)
                }
                if args == ["account", "bind-env", "A", "--product", "nova", "--apply"] {
                    novaEnvBound = true
                    novaEnvRev += 1
                    return Data(#"{"status":"ok","slot":"A","message":"已绑定 Nova 槽位 A 环境"}"#.utf8)
                }
                if args.starts(with: ["account", "prepare-confirm"]) && args.contains("nova") {
                    let slot = args[2]
                    let actIdx = args.firstIndex(of: "--action").map { $0 + 1 } ?? 0
                    let scIdx = args.firstIndex(of: "--scope").map { $0 + 1 } ?? 0
                    let act = actIdx < args.count ? args[actIdx] : "unbind_archive"
                    let sc = scIdx < args.count ? args[scIdx] : "archive_only"
                    return try JSONSerialization.data(withJSONObject: [
                        "status": "ok",
                        "operation_id": "op-nova-confirm-\(act)",
                        "agent_id": "nova",
                        "expected_slot_id": slot,
                        "expected_archive_id": "arc-nova-\(slot.lowercased())",
                        "expected_archive_revision": 1,
                        "expected_index_revision": novaIndexRev,
                        "expected_environment_revision": (slot == "A") ? novaEnvRev : 0,
                        "action": act,
                        "cleanup_scope": sc
                    ])
                }
                if args == ["account", "unbind-env", "A", "--product", "nova", "--apply"] {
                    expect(input != nil && !(input?.isEmpty ?? true), "unbindDynamicAgentSlotPassport sends confirmation stdin")
                    novaEnvBound = false
                    novaEnvRev += 1
                    return Data(#"{"status":"ok","slot":"A","message":"已解绑 Nova 槽位 A 环境"}"#.utf8)
                }
                if args == ["account", "unbind", "A", "--product", "nova", "--apply"] {
                    expect(input != nil && !(input?.isEmpty ?? true), "unbindDynamicAgentSlot sends confirmation stdin")
                    novaSlots.removeAll(where: { ($0["slot"] as? String) == "A" })
                    novaIndexRev += 1
                    return Data(#"{"status":"ok","slot":"A","slot_released":true,"message":"已解绑 Nova 槽位 A"}"#.utf8)
                }
                if args == ["account", "recover", "--product", "nova", "--apply"] {
                    novaRecoveryRequired = false
                    return Data(#"{"status":"ok","recovered":true,"resolution":"target_confirmed_committed"}"#.utf8)
                }
                return Data(#"{"status":"ok"}"#.utf8)
            }

            await dynStore.refreshDynamicAgentAccounts(agentId: "nova")
            expect(dynStore.dynamicAgentAccounts["nova"]?.slots.count == 1 &&
                   dynStore.dynamicAgentAccounts["nova"]?.selected_slot == "A",
                   "refreshDynamicAgentAccounts loads dynamic agent slots and active slot")

            let saveRes = await dynStore.saveDynamicAgentAccount(
                agentId: "nova",
                slot: "B",
                rawPayloadJSON: #"{"token":"nova-token-b"}"#
            )
            if case .failure(let err) = saveRes { expect(false, "saveDynamicAgentAccount failed: \(err)") }
            expect(dynStore.dynamicAgentAccounts["nova"]?.slots.map(\.slot_id) == ["A", "B"],
                   "saveDynamicAgentAccount adds slot B and refreshes dynamic workspace")

            let swRes = await dynStore.switchDynamicAgentAccount(
                agentId: "nova",
                slot: "B",
                clientId: "desktop",
                launchAfter: false
            )
            if case .failure(let err) = swRes { expect(false, "switchDynamicAgentAccount failed: \(err)") }
            expect(dynStore.dynamicAgentAccounts["nova"]?.selected_slot == "B",
                   "switchDynamicAgentAccount updates active slot to B")

            let checkNovaA = await dynStore.checkDynamicAgentSlotPassport(agentId: "nova", slot: "A")
            let bindNovaRes = await dynStore.bindDynamicAgentSlotPassport(
                agentId: "nova",
                slot: "A",
                ipPolicy: "exact_ip",
                expectation: checkNovaA?.write_expectation
            )
            if case .failure(let err) = bindNovaRes { expect(false, "bindDynamicAgentSlotPassport failed: \(err)") }
            expect(dynStore.dynamicAgentAccounts["nova"]?.slots.first(where: { $0.slot_id == "A" })?.slot_passport != nil,
                   "bindDynamicAgentSlotPassport binds dedicated environment passport on dynamic agent slot A")

            // Cancel confirmation must fail closed without invoking `account unbind-env`
            dynStore.beginDynamicAgentDestructiveConfirmation(agentId: "nova", slot: "A", actions: [.cleanupEnvironment])
            dynStore.cancelDynamicAgentDestructiveConfirmation(agentId: "nova", slot: "A", actions: [.cleanupEnvironment])
            let cancelledNovaEnv = await dynStore.unbindDynamicAgentSlotPassport(agentId: "nova", slot: "A")
            if case .success = cancelledNovaEnv {
                expect(false, "cancelled dynamic destructive confirmation must fail closed")
            }

            // Re-open confirmation and execute `unbindDynamicAgentSlotPassport` + `unbindDynamicAgentSlot`
            dynStore.beginDynamicAgentDestructiveConfirmation(agentId: "nova", slot: "A", actions: [.cleanupEnvironment])
            let okUnbindEnv = await dynStore.unbindDynamicAgentSlotPassport(agentId: "nova", slot: "A")
            if case .failure(let err) = okUnbindEnv { expect(false, "unbindDynamicAgentSlotPassport failed: \(err)") }

            dynStore.beginDynamicAgentDestructiveConfirmation(agentId: "nova", slot: "A", actions: [.unbindArchive])
            let okUnbindSlot = await dynStore.unbindDynamicAgentSlot(agentId: "nova", slot: "A", purgeLiveLogin: false)
            if case .failure(let err) = okUnbindSlot { expect(false, "unbindDynamicAgentSlot failed: \(err)") }
            expect(dynStore.dynamicAgentAccounts["nova"]?.slots.map(\.slot_id) == ["B"],
                   "unbindDynamicAgentSlot removes slot A after verified destructive confirmation")

            novaRecoveryRequired = true
            await dynStore.refreshDynamicAgentAccounts(agentId: "nova")
            expect(dynStore.dynamicAgentAccounts["nova"]?.recovery_required == true,
                   "dynamic workspace reflects recovery_required state")
            let recRes = await dynStore.recoverDynamicAgentTransactions(agentId: "nova")
            if case .failure(let err) = recRes { expect(false, "recoverDynamicAgentTransactions failed: \(err)") }
            expect(dynStore.dynamicAgentAccounts["nova"]?.recovery_required == false &&
                   novaCommands.contains(["account", "recover", "--product", "nova", "--apply"]),
                   "recoverDynamicAgentTransactions invokes watch-engine account recover --product nova --apply")
        }

        print("SwitcherStore: \(checks) isolated assertions passed")
    }
}
