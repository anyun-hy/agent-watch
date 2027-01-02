"""No-execution architecture contracts for the bounded R04/C05 refactor."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
CONTROLLED = (ROOT / "crates/watch-runtime/src/controlled.rs").read_text(encoding="utf-8")
LAUNCH = (ROOT / "crates/watch-runtime/src/controlled/launch.rs").read_text(encoding="utf-8")
LEASES = (ROOT / "crates/watch-runtime/src/lease_store.rs").read_text(encoding="utf-8")
SESSIONS = (ROOT / "crates/watch-runtime/src/session_store.rs").read_text(encoding="utf-8")
MONITOR = (ROOT / "monitor/Sources/MonitorStore.swift").read_text(encoding="utf-8")
SNAPSHOT = (ROOT / "monitor/Sources/MonitorSnapshotReader.swift").read_text(encoding="utf-8")
CONTEXT = (ROOT / "monitor/Sources/DiagnosticContextTracker.swift").read_text(encoding="utf-8")
PAGE = (ROOT / "monitor/Sources/MonitorPage.swift").read_text(encoding="utf-8")
PROCESS = (ROOT / "monitor/Sources/AIProcessControl.swift").read_text(encoding="utf-8")
HELPER = (ROOT / "monitor/tools/ProcessHelper.swift").read_text(encoding="utf-8")


class ArchitectureBoundaries(unittest.TestCase):
    def test_engine_owns_pf_kernel_enforcer_without_retired_proxy_or_seatbelt(self):
        enforcer = (ROOT / "crates/watch-runtime/src/channel_enforcer.rs").read_text()
        engine = (ROOT / "crates/watch-engine/src/daemon_run.rs").read_text()
        self.assertNotIn("acquire_gateway_listener", enforcer + engine)
        self.assertNotIn("start_launchd_proxy_listener", enforcer + engine)
        self.assertNotIn("start_verified_proxy_listener", engine)
        self.assertIn("configure_pf_kernel_backend", engine)
        for retired in ["crates/watch-sandbox-launcher",
                        "crates/watch-engine/src/entry_dispatch.rs",
                        "crates/watch-runtime/src/sandbox_launch.rs",
                        "crates/watch-runtime/src/managed_entry.rs",
                        "monitor/ControlledEntry",
                        "monitor/ThirdParty/nono",
                        "monitor/Sources/ManagedEntryControl.swift"]:
            self.assertFalse((ROOT / retired).exists(), retired)

    def test_phase1_ui_only_requests_and_displays_backend_evidence(self):
        models = (ROOT / "monitor/Sources/LeakCheckModels.swift").read_text()
        store = (ROOT / "monitor/Sources/LeakCheckStore.swift").read_text()
        switcher = (ROOT / "monitor/Sources/SwitcherStore.swift").read_text()
        for retired in ["LeakPolicy", "refreshWebRTCIfNeeded", "awaitFreshDNSReceipt",
                        "recordDNSLeak", "recordWebRTCRisk", "runAccountSwitchWithDNSRefresh"]:
            self.assertNotIn(retired, models + store + switcher + MONITOR)
        for native_collector in ["IPLeakDNSRunner(", "IPLeakDNSRetryRunner(", "NetCoffeeLeakRunner("]:
            self.assertNotIn(native_collector, store + MONITOR)
        self.assertIn('SwitcherCommandRunner.run(["evidence", "refresh", "--apply"]', store)
        for retired in ["monitor/Sources/DNSRefreshBridge.swift",
                        "monitor/Sources/DNSLeakRecordReceipt.swift",
                        "monitor/Sources/NetCoffeeLeakRunner.swift",
                        "monitor/Sources/IPLeakDNSRunner.swift",
                        "monitor/Sources/IPLeakDNSRetryRunner.swift",
                        "monitor/tools/BackgroundLeakWorker.swift",
                        "monitor/Resources/ipleak_probe.html",
                        "monitor/Resources/ipleak_probe.js",
                        "monitor/Resources/netcoffee_probe.html",
                        "monitor/Resources/netcoffee_probe.js",
                        "crates/watch-runtime/src/leak_refresh.rs"]:
            self.assertFalse((ROOT / retired).exists(), retired)

    def test_guard_controller_only_projects_the_supervisor_frame(self):
        self.assertIn("mod launch;", CONTROLLED)
        self.assertIn("pub fn guard_tick<S: DesktopSystem>", CONTROLLED)
        self.assertIn("channel_policy_status::read_frame", CONTROLLED)
        for retired in ["FamilyChannelLedger", "guard_tick_family", "enforce_channel",
                        "guard-heartbeat.json", "read_process_real_uid", "atomic_json"]:
            self.assertNotIn(retired, CONTROLLED)

    def test_launch_and_lease_storage_have_one_owner(self):
        for key in ["pub fn launch<", "pub fn launch_cli", "fn observation_audit<"]:
            self.assertIn(key, LAUNCH)
        self.assertNotIn("begin_verified", LAUNCH)
        self.assertNotIn("desktop-pending", LAUNCH)
        self.assertNotIn("controlled::Controller", SESSIONS)
        self.assertIn("pub fn save_desktop(", LEASES)
        self.assertIn("LeaseStore", LAUNCH)

    def test_store_consumers_do_not_address_owned_state_files(self):
        runtime = ROOT / "crates/watch-runtime/src"
        consumers = {
            "background_evidence.rs": ["dns-leak-receipt.json", "webrtc-risk-receipt.json"],
            "session_store.rs": ["state/sessions/", "rust-{}.session"],
            "session_store/desktop_groups.rs": ["state/sessions/", "rust-{}.session"],
            "desktop_native.rs": ["state/target-discovery.json", "state/seatbelt-runtime.json"],
            "uninstall.rs": ["paths.accounts()", 'join("accounts.json")', 'join("ip-history.json")'],
        }
        for name, private_paths in consumers.items():
            source = (runtime / name).read_text().split("#[cfg(test)]")[0]
            for path in private_paths:
                self.assertNotIn(path, source, name)
        # Daemon test fixtures may still inspect persisted output directly.
        daemon = (ROOT / "crates/watch-engine/src/daemon_run.rs").read_text().split("mod tests {")[0]
        for path in ["state/target-discovery.json", "state/seatbelt-runtime.json",
                     "state/guard-service-heartbeat.json", "state/channel-protocol-coverage.json"]:
            self.assertNotIn(path, daemon)

    def test_monitor_presentation_is_not_its_snapshot_reader(self):
        self.assertIn("final class MonitorStore: ObservableObject", MONITOR)
        self.assertNotIn("enum SnapshotRunner", MONITOR)
        self.assertNotIn("enum Page:", MONITOR)
        self.assertNotIn("struct DiagnosticContextTracker", MONITOR)
        self.assertIn("enum SnapshotRunner", SNAPSHOT)
        self.assertIn("struct DiagnosticContextTracker", CONTEXT)
        self.assertIn("func tagReceiptContext(", CONTEXT)
        self.assertIn("enum Page: String, CaseIterable", PAGE)

    def test_process_policy_passes_bound_identity_not_bare_pid_to_effect(self):
        self.assertIn('["process-exit", "prepare", "--force", "--family"', PROCESS)
        self.assertIn('["process-exit", "apply", "--apply", "--force"]', PROCESS)
        for retired in ["AIProcessClosePolicy", "forceRemaining", "exitEvidence", "guard-close-desktop"]:
            self.assertNotIn(retired, PROCESS + HELPER)
        self.assertIn("static func applyToMatchingIdentity(", PROCESS)
        normal = (ROOT / "crates/watch-runtime/src/process_exit.rs").read_text().split("#[cfg(test)]")[0]
        self.assertIn("bound_lifetime_exited", normal)
        self.assertNotIn('.lock("operation"', normal)
        self.assertNotIn("ProcessDispositionDispatcher", normal)
        account = (ROOT / "crates/watch-runtime/src/account_native.rs").read_text()
        self.assertIn("self.desktop.quit(&self.storage.paths)?.confirm()", account)

    def test_all_production_signal_callbacks_revalidate_at_effect_boundary(self):
        self.assertIn("AIProcessNativeAction.applyToMatchingIdentity(expected", HELPER)
        self.assertNotIn("Darwin.kill", HELPER)
        self.assertNotIn("Darwin.kill($0", PROCESS)
        self.assertIn("NSRunningApplication(processIdentifier: $0)?.terminate()", HELPER)
        self.assertIn("TASK_AUDIT_TOKEN", PROCESS)
        self.assertIn("proc_pidpath_audittoken(&token, &path, UInt32(path.count))", PROCESS)
        self.assertIn("auditToken == other.auditToken", PROCESS)
        self.assertIn("expected.sameProcess(as: current)", PROCESS)

    def test_microkernel_two_axis_and_single_writer_boundaries(self):
        agent_reg = (ROOT / "crates/watch-core/src/agent_registry.rs").read_text(encoding="utf-8")
        for retired in ["default_tier", "default_profile", "AgentSecurityTier",
                        "ResolvedAgentProfile", "fn manifest_for_target("]:
            self.assertNotIn(retired, agent_reg, f"retired horizontal field/fn still present: {retired}")

        catalog_src = (ROOT / "crates/watch-core/src/microkernel_catalog.rs").read_text(encoding="utf-8")
        vertical_body = catalog_src.split("pub const POLICY_ROW_DECLARATIONS", 1)[1].split(
            "pub const PRESET_DECLARATIONS", 1
        )[0]
        for prod_id in ['"claude"', '"chatgpt"', '"openai"', '"antigravity"']:
            self.assertNotIn(
                prod_id,
                vertical_body,
                f"vertical feature/policy declaration must not reference product {prod_id}",
            )

        pf_src = (ROOT / "crates/watch-runtime/src/pf_enforcer.rs").read_text(encoding="utf-8")
        launch_fn = pf_src.split("pub fn ensure_pf_ready_for_native_launch(", 1)[1].split(
            "pub fn unfreeze_webcache_dir_if_frozen(", 1
        )[0]
        self.assertNotIn("sync_pf_anchors_via_broker_inner", launch_fn)
        self.assertNotIn("inspect_or_heal_pf_anchors_with_targets", launch_fn)
        self.assertIn("InspectAndRenew { renew_lease: false }", launch_fn)

        enforcer_src = (ROOT / "crates/watch-runtime/src/channel_enforcer.rs").read_text(encoding="utf-8")
        self.assertIn("agent_watch_core::policy::is_confirmed_pf_breach_reason(reason)", enforcer_src)

        conv_rt_raw = (ROOT / "crates/watch-runtime/src/conversation_sync.rs").read_text(encoding="utf-8")
        conv_rt = "\n".join(
            line for line in conv_rt_raw.splitlines() if not line.lstrip().startswith("//")
        )
        for forbidden in ["ureq", "UreqTransport", "online_probes", "network_client",
                          "SessionStore", "LeaseStore", "ChannelSupervisor", "bind_slot_passport"]:
            self.assertNotIn(forbidden, conv_rt, f"conversation_sync must not touch {forbidden}")

        swift_sources = "\n".join(
            p.read_text(encoding="utf-8") for p in sorted((ROOT / "monitor/Sources").glob("*.swift"))
        )
        for retired_swift in ["AgentSecurityPresetKind", "AgentCheckboxDescriptor",
                              "applyingGuardRowUpdate", 'settings["agent_flags"] =',
                              "fallbackEffectiveValue", "fallbackFromGeneratedCatalog",
                              "cat-v1-fixture"]:
            self.assertNotIn(retired_swift, swift_sources, f"retired Swift policy logic present: {retired_swift}")
        self.assertIn('["config", "preview-cells"]', swift_sources)
        self.assertIn('["config", "apply-cells", "--apply"]', swift_sources)
        self.assertIn("GeneratedPolicyCatalog.catalogRevision", swift_sources)

    def test_microkernel_scheduler_and_unified_slot_engine_own_production_paths(self):
        account_engine = (ROOT / "crates/watch-runtime/src/account_engine.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        phase_exec = (ROOT / "crates/watch-runtime/src/phase_executor.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        launch_prod = LAUNCH.split("#[cfg(test)]")[0]
        engine_main = (ROOT / "crates/watch-engine/src/main.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        engine_rt = (ROOT / "crates/watch-engine/src/runtime.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]

        self.assertIn("build_phase_execution_plan(", account_engine)
        self.assertIn("execute_scheduled_phase_plan(", account_engine)
        self.assertIn("ensure_archive_not_occupied_before_delete(", account_engine)
        self.assertIn("validate_concurrent_session_admission(", phase_exec)
        self.assertIn("execute_launch_via_microkernel_scheduler(", launch_prod)

        self.assertIn("UnifiedSlotEngine::save_slot_via_adapter(", engine_main)
        self.assertIn("UnifiedSlotEngine::unbind_slot_with_confirmation(", engine_main)
        self.assertIn("UnifiedSlotEngine::clear_unassigned_live_login_with_confirmation(", engine_main)
        self.assertIn("UnifiedSlotEngine::execute_switch_with_driver_in(", engine_rt)
        self.assertIn("UnifiedSlotEngine::recover_transactions(", engine_rt)
        self.assertIn("UnifiedSlotEngine::reset_cli_login_with_confirmation(", engine_rt)

        supervisor_prod = (ROOT / "crates/watch-runtime/src/channel_supervisor.rs").read_text(encoding="utf-8")
        eval_body = supervisor_prod.split("fn evaluate_family(", 1)[1]
        self.assertNotIn("list_bound_slot_passports", eval_body)
        self.assertIn("read_slot_passport_for_session(", eval_body)
        self.assertNotIn('unwrap_or("chatgpt")', eval_body)

        accounts_prod = (ROOT / "crates/watch-runtime/src/accounts.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        self.assertNotIn('scrub_active_claude_login_unlocked("A")', accounts_prod)
        self.assertIn("scrub_active_claude_login_unlocked(None)", accounts_prod)

        chatgpt_bundle_prod = (ROOT / "crates/watch-runtime/src/accounts/chatgpt_bundle.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        unbind_body = chatgpt_bundle_prod.split("pub fn unbind_chatgpt_slot_with_options(", 1)[1].split("pub(crate) fn retire_codex_slot_workspace_for_distinct_account(", 1)[0]
        self.assertNotIn("scrub_and_remove_tree(&slot_ws)", unbind_body)

        cli_prod = (ROOT / "crates/watch-core/src/cli.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        self.assertIn("require_agent_manifest(", cli_prod)
        self.assertNotIn("legacy_omitted_account_product_compat", cli_prod)
        self.assertNotIn('if product == "antigravity"', cli_prod)

    def test_final_remediation_redlines_sync_isolation_tx_integrity_and_swift_zero_guessing(self):
        # 1. Swift ConversationSyncViews.swift must have zero product-name capability guessing
        #    and zero virtual ["A", "B", "C", "D"] fallback slot synthesis (§10.3)
        conv_swift = (ROOT / "monitor/Sources/ConversationSyncViews.swift").read_text(encoding="utf-8")
        self.assertNotIn('agentId == "antigravity"', conv_swift)
        self.assertNotIn('["A", "B", "C", "D"]', conv_swift)
        for required_cmd in ['"auth-show"', '"auth-save"', '"auth-revoke"', '"preview-sync"']:
            self.assertIn(required_cmd, conv_swift)

        # 2. `conversation_sync.rs` must NEVER mirror synced conversations into shared `~/.claude/projects`
        #    and `execute_authorized_sync_internal` must NEVER mutate `rel.enabled` or `rel.auto_sync_after_switch`
        #    or remove `unsupported_session_schema.lock` hack (§2.6, §3.1, §9.1)
        conv_rt = (ROOT / "crates/watch-runtime/src/conversation_sync.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        self.assertNotIn('.claude/projects/agent-watch-synced', conv_rt)
        self.assertNotIn('unsupported_session_schema.lock', conv_rt)
        exec_body = conv_rt.split("fn execute_authorized_sync_internal", 1)[1].split(
            "pub fn capture_pre_switch_authorized_snapshot(", 1
        )[0]
        self.assertNotIn("rel.enabled =", exec_body)
        self.assertNotIn("rel.auto_sync_after_switch =", exec_body)
        self.assertNotIn("doc.relations.push(", exec_body)

        # 3. `account_engine.rs` must propagate `write_archive_meta_blob` / `advance_journal_stage` /
        #    `finalize_operation` errors in commit paths and keep `status_with_capacity_limit` read-only (§7.3, §7.4)
        acc_eng = (ROOT / "crates/watch-runtime/src/account_engine.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        self.assertNotIn("let _ = Self::finalize_operation(", acc_eng)
        self.assertNotIn("let _ = write_archive_meta_blob(", acc_eng)
        status_body = acc_eng.split("pub fn status_in(", 1)[1].split(
            "pub fn check_health(", 1
        )[0]
        self.assertRegex(
            status_body,
            r"project_or_commit_index_from_adapter_status_in\(\s*store,\s*catalog,\s*manifest\.id,\s*&raw,\s*false,\s*\)",
        )
        self.assertNotIn("save_index_v2(", status_body)

        # 4. `antigravity.rs` must NEVER fall back to `None => was_current` or ignore `clear_shared_credentials_for_fresh_login` (§4.3)
        agy_src = (ROOT / "crates/watch-runtime/src/accounts/antigravity.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        self.assertNotIn("None => was_current", agy_src)
        self.assertNotIn("let _ = clear_shared_credentials_for_fresh_login(", agy_src)
        self.assertNotIn("pub fn parse(raw: Option<&str>)", agy_src)

        # 5. Production runtime/engine files must not use `unwrap_or("claude")` / `unwrap_or("chatgpt")` (§5.2)
        for rel_file in [
            "crates/watch-engine/src/main.rs",
            "crates/watch-engine/src/runtime.rs",
            "crates/watch-engine/src/daemon_run.rs",
            "crates/watch-engine/src/diagnostic_queue.rs",
            "crates/watch-runtime/src/pf_enforcer.rs",
            "crates/watch-runtime/src/desktop_native.rs",
        ]:
            prod_txt = (ROOT / rel_file).read_text(encoding="utf-8").split("#[cfg(test)]")[0]
            self.assertNotIn('unwrap_or("claude")', prod_txt, rel_file)

    def test_round2_r31_r48_retired_paths_stay_retired(self):
        executor = (ROOT / "crates/watch-runtime/src/phase_executor.rs").read_text(encoding="utf-8")
        # R41/R42: no stub handlers, no re-stamped fact cache, no product-name branch in handlers.
        self.assertNotIn("impl_standard_rule_handler!", executor)
        self.assertNotIn("CachedPhaseFact", executor)
        self.assertNotIn("observed_at_secs: ctx.now_secs", executor)
        self.assertNotIn('agent.id == "claude"', executor)
        self.assertIn("ScopedFactEnvelope", executor)
        self.assertIn("verify_desktop_cli_same_account", executor)

        acc_eng = (ROOT / "crates/watch-runtime/src/account_engine.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        # Fabricated launch authority and unconfirmed destructive entry points are gone.
        self.assertNotIn("validate_launch_via_microkernel_scheduler", acc_eng)
        self.assertNotIn('json!({"grants_launch_permission": true})', acc_eng)
        self.assertNotIn("pub fn unbind_slot(", acc_eng)
        self.assertNotIn("pub fn clear_unassigned_live_login(", acc_eng)

        conv_core = (ROOT / "crates/watch-core/src/conversation_sync.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        self.assertNotIn("one_shot_confirmed: bool", conv_core)

        engine_main = (ROOT / "crates/watch-engine/src/main.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        self.assertNotIn("manifest_for_provider(", engine_main)
        for action in ['("account", Some("unbind"))', '("account", Some("clear-live"))', '("account", Some("unbind-env"))']:
            body = engine_main.split(action, 1)[1].split('(\"account\", Some(', 1)[0]
            self.assertIn("DestructiveAccountConfirmation", body, action)

        runtime = (ROOT / "crates/watch-engine/src/runtime.rs").read_text(encoding="utf-8")
        self.assertIn("execute_preflight_via_microkernel_scheduler", runtime)

    def test_round3_handoff_p0_p1_redlines_stay_enforced(self):
        # P0-1: account_engine never fabricates `"verified"` from a bare `actually_launched` flag
        acc_eng = (ROOT / "crates/watch-runtime/src/account_engine.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        self.assertNotIn('if actually_launched { "verified" }', acc_eng)
        self.assertIn("classify_switch_launch_outcome(", acc_eng)
        self.assertIn("process_started_binding_unconfirmed", acc_eng)
        self.assertIn("bound_protection_pending", acc_eng)

        # P0-2: Swift CockpitGracefulProcessTerminator never selects targets via NSWorkspace or sends direct SIGTERM
        sheets = (ROOT / "monitor/Sources/CockpitAccountSheets.swift").read_text(encoding="utf-8")
        terminator = sheets.split("enum CockpitGracefulProcessTerminator", 1)[1].split(
            "func cockpitHasUnmanagedProcesses", 1
        )[0]
        self.assertNotIn("NSWorkspace.shared.runningApplications", terminator)
        self.assertNotIn("Darwin.kill(", terminator)
        self.assertIn("prepareGraceful(", terminator)

        # P0-3: Unbound `export_conversations_to_file(` and `"slot-{src_slot}"` fallback are retired
        conv_rt = (ROOT / "crates/watch-runtime/src/conversation_sync.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        self.assertNotIn("pub fn export_conversations_to_file(", conv_rt)
        self.assertNotIn('format!("slot-{src_slot}")', conv_rt)
        self.assertIn("export_conversations_to_file_with_expectation(", conv_rt)
        self.assertIn("sync_target_domain_lock_name(", conv_rt)

        # P1-4: `build_dynamic_agents_snapshot` has zero product-name branches
        snap_src = (ROOT / "crates/watch-runtime/src/monitor_snapshot.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        dyn_body = snap_src.split("pub fn build_dynamic_agents_snapshot(", 1)[1].split(
            "fn has_session_reference(", 1
        )[0]
        self.assertNotIn('agent.id == "chatgpt"', dyn_body)
        self.assertNotIn('agent.id == "antigravity"', dyn_body)
        self.assertNotIn('agent.id == "claude"', dyn_body)


if __name__ == "__main__":
    unittest.main()
