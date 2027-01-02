#!/usr/bin/env python3
"""Decode offline Rust-engine receipts with declarations extracted from Swift sources.

This is deliberately a compile-and-run boundary test: the Swift decoder uses
the production declarations verbatim, rather than shadow structs maintained by
the test.  It only invokes documented read commands against a private home.
"""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ENGINE = ROOT / "target" / "debug" / "agent-watch-engine"
SWITCHER = ROOT / "monitor" / "Sources" / "SwitcherStore.swift"
MODELS = ROOT / "monitor" / "Sources" / "MonitorModels.swift"
COFFEE = ROOT / "monitor" / "Sources" / "NetCoffeeModels.swift"
LEAK = ROOT / "monitor" / "Sources" / "LeakCheckModels.swift"
INIT_LOG = ROOT / "monitor" / "Sources" / "InitializationConnectionLog.swift"
RUST_ONLINE_LOOKUP = ROOT / "monitor" / "tests" / "fixtures" / "rust-netcoffee-lookup-receipt.json"


def declaration(path: Path, name: str) -> str:
    """Extract one complete production Swift declaration without rewriting it."""
    source = path.read_text(encoding="utf-8")
    starts = (f"struct {name}", f"enum {name}", f"indirect enum {name}", f"private extension {name}")
    start = next((source.find(token) for token in starts if source.find(token) >= 0), -1)
    if start < 0:
        raise AssertionError(f"Swift declaration {name} not found in {path}")
    brace = source.find("{", start)
    if brace < 0:
        raise AssertionError(f"Swift declaration {name} has no body")
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
    raise AssertionError(f"Swift declaration {name} is unterminated")


def production_models() -> str:
    # Keep this list narrow and ordered by declaration dependency.  Every item
    # is copied byte-for-byte from the app source by declaration(), not modeled
    # again in this test.
    requested = (
        (LEAK, "LeakIPAddress"),
        (COFFEE, "CoffeeJSON"),
        (COFFEE, "JSONEncoder"),
        (COFFEE, "CoffeeReceipt"),
        (SWITCHER, "HistoryEntry"),
        (SWITCHER, "EnvironmentCheckRow"),
        (SWITCHER, "EnvironmentSourceNotice"),
        (SWITCHER, "EgressReference"),
        (SWITCHER, "GuardRisk"),
        (SWITCHER, "ProtectionFacts"),
        (SWITCHER, "SessionGuardReason"),
        (SWITCHER, "SessionGuardStatus"),
        (SWITCHER, "EnvironmentAuditReceipt"),
        (SWITCHER, "EnvironmentContextTransition"),
        (SWITCHER, "EnvironmentPolicyEvaluation"),
        # The audit receipt carries the engine's display evidence, so the
        # declarations it decodes are part of the same production model.
        (SWITCHER, "EnvironmentTagAPI"),
        (SWITCHER, "EnvironmentTagEvidence"),
        (SWITCHER, "EnvironmentRulesEvidence"),
        (SWITCHER, "EnvironmentLocalFacts"),
        (SWITCHER, "EnvironmentAsnFacts"),
        (SWITCHER, "EnvironmentTraceFacts"),
        (SWITCHER, "EnvironmentGeoFacts"),
        (SWITCHER, "EnvironmentOnlineFacts"),
        (SWITCHER, "EnvironmentDisplayFacts"),
        (SWITCHER, "InitializationBackendReceipt"),
        (SWITCHER, "InitializationReceiptEvidence"),
        (INIT_LOG, "BackendInitializationDiagnostics"),
        (SWITCHER, "CurrentEnvironmentReceipt"),
        (SWITCHER, "BackgroundServiceRow"),
        (SWITCHER, "PolicyIssue"),
        (SWITCHER, "AdminHelperStatusReceipt"),
        (SWITCHER, "BackgroundServiceReceipt"),
        (SWITCHER, "SlotPassportModel"),
        (SWITCHER, "SwitcherAccountSlot"),
        (SWITCHER, "SwitcherAccountState"),
        (SWITCHER, "AIDesktopInstallInfo"),
        (SWITCHER, "AIDesktopVersionsInfo"),
        (SWITCHER, "AICliInstallInfo"),
        (SWITCHER, "AICliVersionsInfo"),
        (SWITCHER, "AIEmbeddedCLIVersionsInfo"),
        (SWITCHER, "AIProductVersionsInfo"),
        (SWITCHER, "AIVersionsReceipt"),
        (MODELS, "Health"),
        (MODELS, "WatchedProcess"),
        (MODELS, "ProcessIdentityRefModel"),
        (MODELS, "ProcessProtectionModel"),
        (MODELS, "ProcessSourceRole"),
        (MODELS, "MonitoredProduct"),
        (MODELS, "Event"),
        (MODELS, "Flow"),
        (MODELS, "ProxySnapshot"),
        (MODELS, "ConnectionObservation"),
        (MODELS, "ChannelPolicyVersionModel"),
        (MODELS, "ChannelMonitorDisplayState"),
        (MODELS, "PolicySyncState"),
        (MODELS, "BoundProcessTokenModel"),
        (MODELS, "VpnEpochModel"),
        (MODELS, "BackendCoverageScopeModel"),
        (MODELS, "ProcessDispositionTargetModel"),
        (MODELS, "ProcessDispositionReceiptModel"),
        (MODELS, "VpnMatchWire"),
        (MODELS, "ChannelReadinessTone"),
        (MODELS, "FamilyChannelMonitorState"),
        (MODELS, "LiveEgressModel"),
        (MODELS, "ChannelMonitorSnapshot"),
        (MODELS, "ChannelMonitorSubscriptionStore"),
        (MODELS, "VpnFieldDiffModel"),
        (MODELS, "VpnExpectationModel"),
        (MODELS, "VpnMatchModel"),
        (MODELS, "VpnSupervisionSnapshotModel"),
        (MODELS, "TargetDiscoveryStatusModel"),
        (MODELS, "PfKernelLiveStatusModel"),
        (MODELS, "MonitorSnapshot"),
    )
    return "\n\n".join(declaration(path, name) for path, name in requested)


HARNESS = r'''
import Foundation
import CryptoKit

func fail(_ message: String) -> Never { fputs("FAIL: \(message)\n", stderr); exit(1) }
func data(_ path: String) throws -> Data { try Data(contentsOf: URL(fileURLWithPath: path)) }
func object(_ path: String) throws -> [String: Any] {
    guard let value = try JSONSerialization.jsonObject(with: data(path)) as? [String: Any] else {
        fail("\(path): expected JSON object")
    }
    return value
}
func nested(_ value: [String: Any], _ key: String, _ path: String) throws -> Data {
    guard let item = value[key] else { fail("\(path): missing \(key)") }
    return try JSONSerialization.data(withJSONObject: item)
}
func require(_ condition: Bool, _ message: String) { if !condition { fail(message) } }

@main
struct RustSwiftReceiptContract {
    static func main() throws {
        let arguments = Array(CommandLine.arguments.dropFirst())
        guard arguments.count == 6 else { fail("expected status audit service environment snapshot lookup paths") }
        let decoder = JSONDecoder()
        let status = try object(arguments[0])
        let accounts = try decoder.decode(SwitcherAccountState.self, from: nested(status, "accounts", arguments[0]))
        let serviceFromStatus = try decoder.decode(BackgroundServiceReceipt.self, from: nested(status, "service_status", arguments[0]))
        let aiVersions = try decoder.decode(AIVersionsReceipt.self, from: nested(status, "ai_versions", arguments[0]))
        require(!accounts.detail.isEmpty, "status.accounts.detail is empty")
        require(!serviceFromStatus.services.isEmpty, "status.service_status.services is empty")
        require(aiVersions.claude.desktop.installs.count >= 0 && aiVersions.chatgpt.desktop.installs.count >= 0, "status.ai_versions did not decode")
        // SwitcherStore intentionally treats status.audit as optional.  A new
        // private --home has no persisted audit, while a populated receipt must
        // still decode with the same production EnvironmentAuditReceipt model.
        if let auditValue = status["audit"], !(auditValue is NSNull) {
            let auditFromStatus = try decoder.decode(EnvironmentAuditReceipt.self, from: nested(status, "audit", arguments[0]))
            require(!auditFromStatus.rows.isEmpty, "status.audit.rows is empty")
        } else {
            require(status["audit"] is NSNull, "status.audit missing or not JSON null")
        }

        let audit = try decoder.decode(EnvironmentAuditReceipt.self, from: data(arguments[1]))
        require(!audit.rows.isEmpty, "checkdetail rows is empty")
        let service = try decoder.decode(BackgroundServiceReceipt.self, from: data(arguments[2]))
        require(!service.services.isEmpty, "service-status services is empty")
        let environment = try decoder.decode(CurrentEnvironmentReceipt.self, from: data(arguments[3]))
        require(!environment.rows.isEmpty, "environment rows is empty")
        let snapshot = try decoder.decode(MonitorSnapshot.self, from: data(arguments[4]))
        require(!snapshot.health.state.isEmpty, "snapshot health state is empty")
        let lookupEnvelope = try object(arguments[5])
        let lookup = try decoder.decode(CoffeeReceipt.self, from: nested(lookupEnvelope, "netcoffee_lookup", arguments[5]))
        require(lookup.sourceURL.hasPrefix("https://"), "Rust online lookup sourceURL was not decoded")
        require(lookup.queriedAt > 0 && lookup.finishedAt >= lookup.queriedAt, "Rust online lookup timestamps were not decoded")
        require(lookup.httpStatus == 200, "Rust online lookup httpStatus was not decoded")

        // U01: Out-of-order/late receipts, unknown/disconnected state degradation,
        // snapshot resync, unmanaged member visibility, and saved vs applied policy version distinction.
        let pv1 = ChannelPolicyVersionModel(policy_digest: "p1", guard_policy_digest: "g1")
        let pv2 = ChannelPolicyVersionModel(policy_digest: "p2", guard_policy_digest: "g1")
        let famState1 = FamilyChannelMonitorState(
            producer_boot_id: "boot-1",
            family: "claude",
            session_id: "sess-1",
            saved_policy_version: pv2,
            applied_policy_version: pv1,
            policy_sync_state: .pendingApply,
            policy_sync_label_zh: "配置已保存（待执行器应用）",
            permit_generation: 2,
            command_seq: 5,
            permit_state: "permitted",
            display_state: .forwarding,
            display_label_zh: "获准转发",
            reason_code: "verified",
            process_preserved: true,
            active_member_pids: [1001],
            active_flows_count: 1,
            terminated_flows_count: 0,
            blocked_new_connections: 0,
            updated_at: 1000.0,
            backend: "pf_kernel",
            vpn_epoch: VpnEpochModel(observer_boot_id: "vpn-1", change_generation: 3),
            coverage_scope: BackendCoverageScopeModel(
                backend: "pf_kernel",
                configured_entries: ["claude"],
                protected_pids: [1001],
                unprotected_pids: [2002],
                uncovered_boundaries: ["unmanaged_existing_processes"],
                server_identity_verified: false,
                gateway_endpoint_protection_verified: true,
                gateway_endpoint_protection_method: "fixture"
            ),
            unmanaged_member_pids: [2002],
            sandbox_ready: true
        )
        var subStore = ChannelMonitorSubscriptionStore()
        func channelSnapshot(_ seq: UInt64, _ time: Double) -> ChannelMonitorSnapshot {
            ChannelMonitorSnapshot(producer_boot_id: "boot-1", snapshot_seq: seq, captured_at: time,
                                   saved_policy_version: pv2, families: ["claude": famState1])
        }
        let snap1 = channelSnapshot(10, 1000)
        require(subStore.applySnapshot(snap1), "U01: initial snapshot apply failed")
        let current = subStore.effectiveState(for: "claude", now: 1000, live: true)
        require(current?.saved_policy_version == pv2, "U01: saved_policy_version mismatch")
        require(current?.applied_policy_version == pv1, "U01: applied_policy_version mismatch")
        require(current?.hasUnmanagedMembers == true, "U01: unmanaged members must be visible")
        require(!subStore.applySnapshot(channelSnapshot(9, 1001)), "U01: lower snapshot sequence accepted")
        require(!subStore.applySnapshot(channelSnapshot(11, 999)), "U01: older snapshot time accepted")
        require(subStore.applySnapshot(channelSnapshot(12, 1002)), "U01: full snapshot after skipped sequence rejected")
        subStore.markReconnected()
        let degraded = subStore.effectiveState(for: "claude", now: 1005.0, live: true)
        require(degraded?.display_state == .pendingVerification, "U01: resync-required store must degrade to pendingVerification, never false success")
        require(degraded?.unmanaged_member_pids == [2002], "U01: degraded state must preserve unmanaged_member_pids visibility")
        require(!subStore.applySnapshot(snap1), "U01: reconnect accepted an older capture")
        require(subStore.applySnapshot(channelSnapshot(12, 1005)), "U01: reconnect rejected a fresh capture")
        require(subStore.effectiveState(for: "claude", now: 1005, live: true) == famState1, "U01: fresh snapshot did not restore the display")
        let restarted = ChannelMonitorSnapshot(producer_boot_id: "boot-2", snapshot_seq: 1, captured_at: 1006,
                                              saved_policy_version: pv2, families: [:])
        require(subStore.applySnapshot(restarted), "U01: new producer could not start a new sequence")
        require(subStore.effectiveState(for: "claude", now: 1006, live: true) == nil, "U01: producer restart retained obsolete family")
        let liveWire: [String: Any] = [
            "producer_boot_id": "boot-2",
            "snapshot_seq": 2,
            "captured_at": 1007.0,
            "saved_policy_version": ["policy_digest": "p2", "guard_policy_digest": "g1"],
            "families": [:],
            "live_egress": [
                "ip": "106.178.135.200",
                "country": "JP",
                "city": "Tokyo",
                "asn": "AS2516 KDDI",
                "is_hosting": false,
                "observed_at": 1007.0,
                "vpn_mode": "rule",
                "selected_node": "JP-11",
                "proxy_chain": ["AI", "JP-11"],
                "context_id": "ctx-live",
                "vpn_epoch_id": "vpn-2:4"
            ]
        ]
        let decodedLive = try decoder.decode(ChannelMonitorSnapshot.self, from: JSONSerialization.data(withJSONObject: liveWire))
        require(decodedLive.live_egress?.ip == "106.178.135.200" && decodedLive.live_egress?.city == "Tokyo",
                "U01: live_egress did not decode from ChannelMonitorSnapshot JSON")
        require(decodedLive.live_egress?.proxy_chain == ["AI", "JP-11"] && decodedLive.live_egress?.vpn_epoch_id == "vpn-2:4",
                "U01: live_egress chain and epoch did not decode")
        require(subStore.applySnapshot(decodedLive) && subStore.liveEgress?.ip == "106.178.135.200",
                "U01: ChannelMonitorSubscriptionStore did not retain live_egress")
        require(famState1.isConfirmedFlowBlocked == false, "U01: pendingApply / forwarding must never report isConfirmedFlowBlocked")

        // Verify isConfirmedFlowBlocked requires both display_state == .blocked and policy_sync_state == .applied with 0 active flows
        let blockedPending = FamilyChannelMonitorState(
            producer_boot_id: "boot-1",
            family: "claude",
            session_id: "sess-1",
            saved_policy_version: pv2,
            applied_policy_version: pv1,
            policy_sync_state: .pendingApply,
            policy_sync_label_zh: "配置已保存（待执行器应用）",
            permit_generation: 3,
            command_seq: 6,
            permit_state: "revoked",
            display_state: .blocked,
            display_label_zh: "已阻断",
            reason_code: "vpn_node_mismatch",
            process_preserved: true,
            active_member_pids: [1001],
            active_flows_count: 0,
            terminated_flows_count: 4,
            blocked_new_connections: 1,
            updated_at: 1006.0
        )
        require(blockedPending.isConfirmedFlowBlocked == false, "U01: pending_apply must not report confirmed flow blocked")
        let blockedConfirmed = FamilyChannelMonitorState(
            producer_boot_id: "boot-1",
            family: "claude",
            session_id: "sess-1",
            saved_policy_version: pv2,
            applied_policy_version: pv2,
            policy_sync_state: .applied,
            policy_sync_label_zh: "执行器已应用",
            permit_generation: 3,
            command_seq: 6,
            permit_state: "revoked",
            display_state: .blocked,
            display_label_zh: "已阻断",
            reason_code: "vpn_node_mismatch",
            process_preserved: true,
            active_member_pids: [1001],
            active_members: [BoundProcessTokenModel(pid:1001, uid:501, start_seconds:900, start_microseconds:1, role:"desktop_main", audit_token:[501,501,20,501,20,1001,0,9])],
            active_flows_count: 0,
            terminated_flows_count: 4,
            blocked_new_connections: 1,
            updated_at: 1007.0,
            backend: "pf_kernel",
            coverage_scope: BackendCoverageScopeModel(backend:"pf_kernel", configured_entries:["claude"], protected_pids:[1001], unprotected_pids:[], uncovered_boundaries:[], server_identity_verified:true, gateway_endpoint_protection_verified:true, gateway_endpoint_protection_method:"fixture")
        )
        require(blockedConfirmed.isConfirmedFlowBlocked == true, "U01: current identity and coverage with an applied blocking receipt must report isConfirmedFlowBlocked")

        // Verify VpnSupervisionSnapshotModel diffs & unknown/stale reasons
        let vpnSnap = VpnSupervisionSnapshotModel(
            captured_at: 1007.0,
            network_backend: "pf_kernel",
            requires_migration: false,
            expectation: VpnExpectationModel(configured: true, proxy_mode: "tag", proxy_url: "http://127.0.0.1:7890", proxy_group: "TAG", expected_node: "JP-01"),
            unavailable_reason: nil,
            vpn_match: VpnMatchModel(
                state: "mismatched",
                differences: [VpnFieldDiffModel(field: "selected_node", expected: "JP-01", observed: "SG-02")],
                reasons: ["system_proxy_not_sampled"]
            )
        )
        require(vpnSnap.differences.count == 1 && vpnSnap.differences[0].field == "selected_node", "U01: VpnSupervisionSnapshotModel differences mismatch")
        require(vpnSnap.unknownOrStaleReasons == ["system_proxy_not_sampled"], "U01: VpnSupervisionSnapshotModel unknownOrStaleReasons mismatch")

        // Verify headerGatewayBadge honors real vpn_match verdict and proxy readiness
        var standby = blockedPending
        standby.vpn_match = VpnMatchWire(verdict: "mismatched")
        require(standby.headerGatewayBadge.tone == .blocked, "mismatched vpn_match must project blocked badge")
        standby.vpn_match = VpnMatchWire(verdict: "unknown")
        require(standby.headerGatewayBadge.tone == .warning, "unknown vpn_match must project warning badge")
        standby.vpn_match = VpnMatchWire(verdict: "matched")
        standby.local_proxy_ready = true
        require(standby.headerGatewayBadge.tone == .ready, "matched vpn_match with ready proxy must project ready badge")

        print("RustSwiftReceiptContract: decoded status nested accounts/audit/service, checkdetail --no-report, service-status, environment, snapshot, and non-null Rust online lookup")
    }
}
'''


class RustSwiftReceiptContractTests(unittest.TestCase):
    maxDiff = None

    def test_offline_engine_receipts_decode_with_real_swift_models(self):
        self.assertTrue(ENGINE.is_file(), f"missing built engine: {ENGINE}; run cargo build -p agent-watch-engine first")
        self.assertTrue(RUST_ONLINE_LOOKUP.is_file(), f"missing Rust online lookup fixture: {RUST_ONLINE_LOOKUP}")
        swift_flags = ["-parse-as-library"]
        if platform.system() == "Darwin":
            xcrun = shutil.which("xcrun")
            self.assertIsNotNone(xcrun, "xcrun is required on macOS for the production-model decoder")
            swiftc = subprocess.check_output([xcrun, "--sdk", "macosx", "--find", "swiftc"], text=True).strip()
            sdk = subprocess.check_output([xcrun, "--sdk", "macosx", "--show-sdk-path"], text=True).strip()
            minimum = (ROOT / "monitor" / "macos-minimum.txt").read_text(encoding="utf-8").strip()
            arch = platform.machine()
            swift_flags.extend(["-sdk", sdk, "-target", f"{arch}-apple-macosx{minimum}"])
        else:
            swiftc = shutil.which("swiftc")
            self.assertIsNotNone(swiftc, "swiftc is required for the production-model decoder")
        commands = {
            "status": ["status"],
            "audit": ["checkdetail", "--no-report"],
            "service": ["service-status"],
            "environment": ["environment"],
            "snapshot": ["snapshot"],
        }
        with tempfile.TemporaryDirectory(prefix="cw-rust-swift-receipts-") as temp:
            work = Path(temp)
            home = work / "private-home"
            home.mkdir()
            module_cache = work / "module-cache"
            module_cache.mkdir()
            receipt_paths: dict[str, Path] = {}
            for name, command in commands.items():
                output = subprocess.run(
                    [str(ENGINE), *command, "--home", str(home)],
                    cwd=ROOT,
                    text=True,
                    capture_output=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(output.returncode, 0, f"{' '.join(command)} failed: {output.stderr}\n{output.stdout}")
                receipt_path = work / f"{name}.json"
                receipt_path.write_text(output.stdout, encoding="utf-8")
                # Give Python a clear diagnosis if the engine ever stops emitting JSON.
                self.assertIsInstance(json.loads(output.stdout), dict, f"{name} did not emit an object")
                receipt_paths[name] = receipt_path

            source = work / "RustSwiftReceiptContract.swift"
            source.write_text("import Darwin\n" + production_models() + "\n" + HARNESS, encoding="utf-8")
            executable = work / "RustSwiftReceiptContract"
            compiled = subprocess.run(
                [swiftc, *swift_flags, "-module-cache-path", str(module_cache), str(source), "-o", str(executable)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(compiled.returncode, 0, f"Swift production-model harness failed to compile:\n{compiled.stderr}")
            decoded = subprocess.run(
                [str(executable), *(str(receipt_paths[name]) for name in ("status", "audit", "service", "environment", "snapshot")), str(RUST_ONLINE_LOOKUP)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(decoded.returncode, 0, f"Swift decoder rejected engine receipt:\n{decoded.stderr}\n{decoded.stdout}")
            self.assertIn("non-null Rust online lookup", decoded.stdout)


if __name__ == "__main__":
    unittest.main()
