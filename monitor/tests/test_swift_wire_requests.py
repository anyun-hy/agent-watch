"""Source checks and CI-only Swift serialization to production Rust CLI contracts."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
STORE = (ROOT / "monitor/Sources/SwitcherStore.swift").read_text(encoding="utf-8")
DESTRUCTIVE_WIRE = (ROOT / "monitor/Sources/AccountDestructiveWire.swift").read_text(encoding="utf-8")
SHEETS = (ROOT / "monitor/Sources/CockpitAccountSheets.swift").read_text(encoding="utf-8")
AGY_VIEWS = (ROOT / "monitor/Sources/AntigravityAccountViews.swift").read_text(encoding="utf-8")
CONV_VIEWS = (ROOT / "monitor/Sources/ConversationSyncViews.swift").read_text(encoding="utf-8")
ENGINE = (ROOT / "crates/watch-runtime/src/account_engine.rs").read_text(encoding="utf-8")


def rust_expected_pairs():
    """(action, scope) pairs the Rust engine verifies for each destructive entry point."""
    pairs = set()
    for match in re.finditer(
        r"verify_destructive_confirmation_locked\(\s*\w+,\s*manifest\.id,\s*[^,]+,\s*(\"[a-z_]+\"|expected_action),\s*(\"[a-z_]+\"|expected_scope),",
        ENGINE,
    ):
        action, scope = match.group(1), match.group(2)
        if action.startswith('"'):
            pairs.add((action.strip('"'), scope.strip('"')))
    pairs.add(("unbind_archive", "archive_only"))
    pairs.add(("unbind_and_purge_live", "archive_and_verified_live"))
    return pairs


def swift_pairs():
    enum = DESTRUCTIVE_WIRE.split("enum DestructiveAccountAction", 1)[1].split("struct DestructiveConfirmationSnapshot", 1)[0]
    raw = dict(re.findall(r"case (\w+) = \"([a-z_]+)\"", enum))
    scopes = dict(re.findall(r"case \.(\w+): return \"([a-z_]+)\"", enum))
    return {(raw[case], scopes[case]) for case in raw}


class SwiftWireRequests(unittest.TestCase):
    def test_destructive_actions_match_rust_verification(self):
        self.assertEqual(rust_expected_pairs() - swift_pairs(), set())

    def test_every_destructive_command_sends_a_confirmation(self):
        for command in ['"unbind"', '"clear-live"', '"reset-cli"', '"unbind-env"']:
            for call in re.finditer(r'\["account", ' + re.escape(command) + r"[^\]]*\]", STORE):
                tail = STORE[call.end(): call.end() + 80]
                head = STORE[max(0, call.start() - 400): call.start()]
                self.assertTrue(
                    "input: confirmation" in tail or "accountCommand(args, input: confirmation)" in STORE[call.end(): call.end() + 400],
                    f"{command} call sends no confirmation",
                )
                self.assertIn("destructiveConfirmationPayload(", head + STORE[call.end(): call.end() + 400])
        self.assertIn('args.append("--allow-overwrite")\n                confirmation = try await destructiveConfirmationPayload', STORE)

    def test_confirmation_is_captured_when_the_dialog_opens(self):
        for hook in [
            "onChange(of: confirmUnbindSlotID)",
            "onChange(of: confirmOverwriteSlotID)",
            "onChange(of: confirmUnbindPassportSlotID)",
            "onChange(of: confirmResetCLISlotID)",
            "onChange(of: confirmClearUnassignedLive)",
        ]:
            self.assertIn(hook, SHEETS)
        for hook in [
            "onChange(of: confirmUnbindSlot?.slot)",
            "onChange(of: confirmUnbindPassportSlotID)",
            "onChange(of: confirmClearUnassignedLive)",
        ]:
            self.assertIn(hook, AGY_VIEWS)
        self.assertIn("cancelDestructiveConfirmation(", STORE)
        self.assertIn("cancelDestructiveConfirmation(", SHEETS)
        self.assertIn("cancelDestructiveConfirmation(", AGY_VIEWS)
        self.assertNotIn("func unbindAntigravityAccount(", STORE)
        self.assertIn("beginDestructiveConfirmation(", SHEETS + AGY_VIEWS)
        self.assertIn('"prepare-confirm"', DESTRUCTIVE_WIRE)

    def test_sync_scopes_stay_separate(self):
        for name in ["manualSelectedIds", "autoSelectedIds", "exportSelectedIds", "ConversationSyncRequestBuilder"]:
            self.assertIn(name, CONV_VIEWS)
        self.assertNotIn("one_shot_confirmed", CONV_VIEWS)
        import_fn = CONV_VIEWS.split("private func importFromFileIntoTarget()", 1)[1]
        self.assertIn("await reloadPairState()", import_fn)

    def test_quit_delegates_to_rust_process_exit_and_checks_outcome(self):
        terminator = SHEETS.split("enum CockpitGracefulProcessTerminator", 1)[1].split(
            "func cockpitHasUnmanagedProcesses", 1
        )[0]
        self.assertNotIn("NSWorkspace.shared.runningApplications", terminator)
        self.assertNotIn("Darwin.kill(", terminator)
        self.assertIn("control.prepareGraceful(", terminator)
        self.assertIn("control.executeGraceful(", terminator)
        self.assertIn("guard outcome.isConfirmed else", SHEETS)
        self.assertIn("guard outcome.isConfirmed else", AGY_VIEWS)

    def test_single_column_matrix_tracks_exact_agent_id_without_reusing_previous_product(self):
        matrix_views = (ROOT / "monitor/Sources/PolicyMatrixViews.swift").read_text(encoding="utf-8")
        self.assertIn("selectedColumnAgentId = agentMeta.agent_id", matrix_views)
        self.assertIn("AgentPrivilegeCheckboxPanel(\n                        agentId: activeAgentId,", matrix_views)


@unittest.skipUnless(os.environ.get("WATCH_SWIFT_WIRE_FIXTURE"), "Requires the CI wire executables")
class SwiftToRustService(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="watch-swift-wire-")
        self.addCleanup(self.temp.cleanup)
        self.home = str(Path(self.temp.name).resolve())

    def engine(self, args, payload=None, code=None):
        data = json.dumps(payload).encode() if isinstance(payload, dict) else payload
        command = [os.environ["WATCH_ENGINE_FIXTURE_BINARY"], "--home", self.home, *args]
        result = subprocess.run(command, input=data or b"", capture_output=True, timeout=25)
        receipt = json.loads(result.stdout)
        if code:
            self.assertNotEqual(result.returncode, 0, receipt)
            self.assertEqual(receipt.get("code"), code, receipt)
        else:
            self.assertEqual(result.returncode, 0, receipt)
        return receipt

    def swift(self, action, payload):
        return subprocess.run([os.environ["WATCH_SWIFT_WIRE_FIXTURE"], action],
                              input=json.dumps(payload).encode(), capture_output=True,
                              check=True, timeout=15).stdout

    def save_slot(self, slot):
        def encode(value):
            return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()
        email = f"{slot.lower()}@wire-fixture.test"
        token = encode({"alg": "none"}) + "." + encode({"sub": f"wire-{slot}", "email": email,
                                                         "exp": 4102444800}) + ".fixture"
        return self.engine(["account", "save", slot, "--product", "chatgpt", "--apply"],
                           {"raw_auth_json": json.dumps({"access_token": token, "id_token": token,
                                                        "refresh_token": f"fixture_refresh_{slot}"})})

    def test_direction_round_trip_and_stale_or_missing_zero_write(self):
        self.save_slot("A")
        self.save_slot("B")
        matrix = self.engine(["config", "matrix"])["matrix"]
        self.engine(["config", "apply-cells", "--apply"], {
            "expected_catalog_revision": matrix["catalog_revision"], "expected_revision": matrix["saved_revision"],
            "scope": {"kind": "cells", "patches": [{"agent_id": "chatgpt", "policy_id": "conversation_sync", "value": True}]},
            "confirmed_force_cells": [],
        })
        pair = ["--product", "chatgpt", "--from", "A", "--to", "B"]
        show = lambda: self.engine(["conversation", "auth-show", *pair])
        apply = ["conversation", "auth-save", *pair, "--apply"]
        initial = show()
        missing = self.swift("auth-save-missing-identity", initial)
        self.engine(apply, missing, code="missing_sync_identity")
        self.assertEqual(show()["revision"], 0)
        request = self.swift("auth-save", initial)
        self.assertEqual(json.loads(request)["expected_revision"], 0)
        saved = self.engine(apply, request)
        self.assertEqual(saved["relation"]["manual_authorized_conversation_ids"], ["manual-fixture"])
        self.assertEqual(saved["relation"]["auto_authorized_conversation_ids"], ["auto-fixture"])
        self.engine(apply, request, code="sync_authorization_revision_conflict")
        self.assertEqual(show()["revision"], 1)
        self.engine(["conversation", "auth-revoke", *pair, "--apply"], self.swift("auth-revoke", show()))
        self.assertEqual(show()["authorization_status"], "revoked")

    def test_confirmation_round_trip_preserves_snapshot(self):
        self.save_slot("A")
        check_env = self.engine(["account", "check-slot", "A", "--product", "chatgpt"])
        exp = check_env["write_expectation"]
        self.engine(
            ["account", "bind-env", "A", "--product", "chatgpt", "--apply"],
            {
                "ip_policy": "exact",
                "bound_ip": "106.154.12.45",
                "bound_country": "JP",
                "expected_archive_id": exp["expected_archive_id"],
                "expected_archive_revision": exp["expected_archive_revision"],
                "expected_environment_revision": exp["expected_environment_revision"],
            },
        )
        prep_env = ["account", "prepare-confirm", "A", "--product", "chatgpt",
                    "--action", "cleanup_environment", "--scope", "slot_environment_only"]
        env_snap = self.engine(prep_env)
        self.assertEqual(env_snap["expected_environment_revision"], 1)
        self.engine(
            ["account", "unbind-env", "A", "--product", "chatgpt", "--apply"],
            self.swift("confirmation", env_snap),
        )
        self.engine(
            ["account", "unbind-env", "A", "--product", "chatgpt", "--apply"],
            self.swift("confirmation", env_snap),
            code="stale_destructive_confirmation",
        )

        prepare = ["account", "prepare-confirm", "A", "--product", "chatgpt",
                   "--action", "unbind_archive", "--scope", "archive_only"]
        apply = ["account", "unbind", "A", "--product", "chatgpt", "--apply"]
        snapshot = self.engine(prepare)
        self.engine(apply, self.swift("confirmation-missing-revision", snapshot), code="missing_destructive_confirmation")
        self.save_slot("B")
        self.engine(apply, self.swift("confirmation", snapshot), code="stale_destructive_confirmation")
        self.assertTrue(self.engine(apply, self.swift("confirmation", self.engine(prepare)))["slot_released"])

    def test_export_binds_source_archive_digest_and_overwrite_confirmation(self):
        self.save_slot("A")
        sessions = Path(self.home) / ".cache/io.darwin.prefetch/codex-ws/a/sessions"
        sessions.mkdir(parents=True, exist_ok=True)
        (sessions / "wire-export.jsonl").write_text(
            '{"id":"m1","role":"user","content":"Standalone export wire test"}\n',
            encoding="utf-8",
        )
        listed = self.engine(["conversation", "list", "--product", "chatgpt", "--slot", "A"])
        export_path = str(Path(self.home) / "wire-exported.json")
        cmd = ["conversation", "export", "--product", "chatgpt", "--slot", "A", "--file", export_path, "--apply"]

        self.engine(cmd, self.swift("export-missing-source", listed), code="missing_export_source_expectation")
        self.assertFalse(Path(export_path).exists())

        ok = self.engine(cmd, self.swift("export", listed))
        self.assertEqual(ok["conversation_count"], 1)
        self.assertTrue(Path(export_path).is_file())

        self.engine(cmd, self.swift("export", listed), code="export_destination_exists_unconfirmed")
        overwritten = self.engine(cmd, self.swift("export-overwrite", listed))
        self.assertEqual(overwritten["conversation_count"], 1)


if __name__ == "__main__":
    unittest.main()
