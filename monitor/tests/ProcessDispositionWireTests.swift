import Foundation

@main
struct ProcessDispositionWireTests {
    static func require(_ condition: @autoclosure () -> Bool, _ detail: String) {
        guard condition() else {
            FileHandle.standardError.write(Data(("FAIL: \(detail)\n").utf8))
            exit(1)
        }
    }

    static func main() throws {
        require(CommandLine.arguments.count >= 2, "expected Rust partial process disposition receipt path")
        let decoder = JSONDecoder()
        let partial = try decoder.decode(
            ProcessDispositionReceiptModel.self,
            from: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        )
        require(partial.process_execution_state == "partially_terminated", "real partial worker fact not preserved")
        require(partial.target_results.map(\.statusLabel) == ["已确认退出", "未发信号，处置已取消"], "partial targets collapsed")

        let now = 1_790_000_000.0
        let pv = ChannelPolicyVersionModel(policy_digest: "p-v5", guard_policy_digest: "g-v5")
        let oldPv = ChannelPolicyVersionModel(policy_digest: "p-v4", guard_policy_digest: "g-v4")
        let member = BoundProcessTokenModel(
            pid: 4101, uid: 501, start_seconds: 100, start_microseconds: 1,
            role: "desktop_main", audit_token: [501, 501, 20, 501, 20, 4101, 0, 9]
        )
        let pfScope = BackendCoverageScopeModel(
            backend: "pf_kernel", configured_entries: ["claude"],
            protected_pids: [4101], unprotected_pids: [], uncovered_boundaries: [],
            server_identity_verified: true, gateway_endpoint_protection_verified: true,
            gateway_endpoint_protection_method: "xnu_pf_dual_anchor_broker_verified"
        )
        let confirmedReceipt: [String: Any] = [
            "intent_id": "force-1", "family": "claude", "session_id": "sess-1",
            "action": "force", "process_execution_state": "confirmed", "observed_at": now,
            "target_results": [[
                "pid": 4101, "requested_action": "force", "terminated": true,
                "process_state": "confirmed_exit_after_request", "timestamp": now, "signal_sent_at": now - 0.1
            ]],
            "authority": [
                "intent_id": "force-1", "producer_boot_id": "boot-v5",
                "policy_version": ["policy_digest": "p-v5", "guard_policy_digest": "g-v5"],
                "command_seq": 5, "permit_generation": 2
            ]
        ]
        func makeFamily(_ extra: [String: Any] = [:]) throws -> FamilyChannelMonitorState {
            var base: [String: Any] = [
                "producer_boot_id": "boot-v5", "family": "claude", "session_id": "sess-1",
                "local_proxy_ready": true, "system_extension_active": false,
                "saved_policy_version": ["policy_digest": pv.policy_digest, "guard_policy_digest": pv.guard_policy_digest],
                "applied_policy_version": ["policy_digest": pv.policy_digest, "guard_policy_digest": pv.guard_policy_digest],
                "policy_sync_state": "applied", "policy_sync_label_zh": "执行器已应用",
                "permit_generation": 2, "command_seq": 5,
                "permit_state": "revoked", "display_state": "blocked", "display_label_zh": "已阻断",
                "reason_code": "vpn_node_mismatch", "process_preserved": true,
                "active_member_pids": [4101],
                "active_members": try JSONSerialization.jsonObject(with: JSONEncoder().encode([member])),
                "active_flows_count": 0, "terminated_flows_count": 2, "blocked_new_connections": 1,
                "updated_at": now, "backend": "pf_kernel",
                "coverage_scope": try JSONSerialization.jsonObject(with: JSONEncoder().encode(pfScope))
            ]
            for (k, v) in extra { base[k] = v }
            return try decoder.decode(FamilyChannelMonitorState.self, from: JSONSerialization.data(withJSONObject: base))
        }

        let awaiting = try makeFamily(["process_disposition_action": "force", "process_execution_state": "executing"])
        require(awaiting.processDispositionLabel(now: now) == "退出处置进行中", "intent was shown as exit")

        let settled = try makeFamily([
            "process_disposition_action": "force",
            "process_execution_state": "confirmed",
            "process_disposition_receipt": confirmedReceipt
        ])
        require(settled.processDispositionLabel(now: now).contains("已核验目标退出"), "exit label missing")
        require(!settled.processDispositionLabel(now: now + 16).contains("已核验目标退出"), "stale force result still confirmed")

        var mismatchedReceipt = confirmedReceipt
        var badAuth = mismatchedReceipt["authority"] as! [String: Any]
        badAuth["command_seq"] = 6
        mismatchedReceipt["authority"] = badAuth
        let outOfOrder = try makeFamily([
            "process_disposition_action": "force",
            "process_execution_state": "confirmed",
            "process_disposition_receipt": mismatchedReceipt
        ])
        require(!outOfOrder.processDispositionLabel(now: now).contains("已核验目标退出"), "mismatched sequence looked current")

        var subscription = ChannelMonitorSubscriptionStore()
        let snap = ChannelMonitorSnapshot(
            producer_boot_id: "boot-v5", snapshot_seq: 1, captured_at: now,
            saved_policy_version: pv, families: ["claude": settled]
        )
        require(subscription.applySnapshot(snap), "snapshot not accepted")
        let disconnected = subscription.effectiveState(for: "claude", now: now, live: false)!
        require(disconnected.process_disposition_receipt == nil && disconnected.display_state == .pendingVerification,
                "disconnected subscription reused a verified receipt")

        let failedNetwork = try makeFamily([
            "display_state": "failed",
            "process_disposition_action": "force",
            "process_execution_state": "confirmed",
            "process_disposition_receipt": confirmedReceipt
        ])
        require(failedNetwork.display_state == .failed && !failedNetwork.isConfirmedFlowBlocked,
                "process exit hid failed network enforcement")
        require(failedNetwork.processDispositionLabel(now: now).contains("已核验目标退出"),
                "network failure hid real exit")

        var previousPartial = try JSONSerialization.jsonObject(with: JSONEncoder().encode(partial)) as! [String: Any]
        previousPartial["family"] = "claude"
        previousPartial["action"] = "force"
        previousPartial["observed_at"] = now
        previousPartial["authority"] = [
            "intent_id": partial.intent_id, "producer_boot_id": "boot-v5",
            "policy_version": ["policy_digest": oldPv.policy_digest, "guard_policy_digest": oldPv.guard_policy_digest],
            "command_seq": 4, "permit_generation": 1
        ]
        let withHistory = try makeFamily(["previous_process_disposition_receipts": [previousPartial]])
        let histLabel = withHistory.previousProcessDispositionLabel(now: now)!
        require(histLabel.contains("先前批次") && histLabel.contains("已确认退出") && histLabel.contains("处置已取消"),
                "historical partial result was not explained")
        require(withHistory.previousProcessDispositionLabel(now: now + 16) == nil,
                "stale history was displayed as recent")

        let cutoffPreserved = try makeFamily()
        require(cutoffPreserved.isConfirmedFlowBlocked && cutoffPreserved.process_disposition_receipt == nil
                && cutoffPreserved.processDispositionLabel(now: now) == "进程保留",
                "PF cutoff must preserve native processes without claiming exit")

        print("ProcessDispositionWireTests: Rust partial receipt, authority binding, disconnect degradation, history expiry, and PF cutoff passed")
    }
}
