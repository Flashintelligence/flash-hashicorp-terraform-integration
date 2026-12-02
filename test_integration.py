"""Automated verification suite for FLASH Intelligence x HashiCorp Terraform.

Covers both Mode A (On-Demand Read-Only Tech Due Diligence Snapshot) and
Mode B (Continuous Advisory HCP Terraform Run Task), deep sensitive-key
sanitization, drift detection, provider dependency mapping, non-synthetic MTTR
handling, Dual-MCP config validation, HTTP server routes, and live production
calls against https://api.flash.zone/mcp.

Runs with standard-library `python3 -m unittest -v test_integration.py`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import HTTPServer
from pathlib import Path

from connector import (
    FlashMcpClient,
    analyze_terraform_plan_structure,
    build_technical_due_diligence_evidence,
    extract_provider_dependencies,
    generate_tech_dd_snapshot,
    handle_hcp_run_task,
    verify_hcp_signature,
)
from server import TechDueDiligenceHandler


REPO_ROOT = Path(__file__).parent
RUN_TASK_FIXTURE = REPO_ROOT / "examples" / "sample_hcp_post_plan_payload.json"
SNAPSHOT_FIXTURE = REPO_ROOT / "examples" / "sample_tech_dd_snapshot_request.json"
DUAL_MCP_CONFIG = REPO_ROOT / "mcp" / "dual-mcp-config.json"


def _sign(raw: bytes, key: str) -> str:
    return hmac.new(key.encode("utf-8"), raw, hashlib.sha512).hexdigest()


class _RecordingMcpClient:
    """Offline test double that records exact MCP arguments sent by connector."""

    def __init__(self) -> None:
        self.last_arguments: dict = {}

    def score_company_readiness(self, arguments: dict) -> dict:
        self.last_arguments = dict(arguments)
        return {
            "camp_overall_score": 75.1,
            "diligence_readiness_band": "DATA_ROOM_NEAR_READY",
            "camp_aliases": {"capital": 94.2, "advantage": 61.4, "market": 68.4, "people": 70.1},
            "provenance_summary": {
                "counts": {"measured": 1 if "release_mttr_hours" in arguments else 0, "stated": 9, "open": 1}
            },
        }


class TestFlashHashiCorpTerraformIntegration(unittest.TestCase):
    def test_hcp_hmac_sha512_signature_verification(self) -> None:
        body = b'{"stage":"post_plan","workspace_name":"prod-core"}'
        key = "unit-test-hmac-key"
        sig = _sign(body, key)
        self.assertTrue(verify_hcp_signature(body, sig, key))
        self.assertFalse(verify_hcp_signature(body, "bad-signature", key))
        self.assertFalse(verify_hcp_signature(body, None, key))

    def test_hcp_run_task_validation_handshake(self) -> None:
        payload = {"payload_version": 1, "is_test": True, "access_token": "test-token"}
        raw = json.dumps(payload).encode("utf-8")
        key = "handshake-secret"
        res = handle_hcp_run_task(
            payload,
            raw_body=raw,
            signature_header=_sign(raw, key),
            hmac_key=key,
        )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["mode"], "handshake")

    def test_deep_sanitization_strips_nested_sensitive_keys(self) -> None:
        fixture = json.loads(RUN_TASK_FIXTURE.read_text())
        evidence = analyze_terraform_plan_structure(
            workspace_name=fixture["workspace_name"],
            organization_name=fixture["organization_name"],
            plan_metadata=fixture["flash_plan_metadata"],
        )
        serialized = json.dumps(evidence.to_dict())
        self.assertNotIn("must-never-be-retained", serialized)
        self.assertNotIn("nested-secret-must-never-leak", serialized)
        self.assertNotIn("sk-dummy-must-never-leak", serialized)
        self.assertEqual(evidence.reproducibility_and_drift.managed_resource_count, 34)
        self.assertEqual(evidence.reproducibility_and_drift.drift_status, "clean")
        self.assertTrue(evidence.resilience_and_blast_radius.multi_env_isolated)
        self.assertTrue(evidence.resilience_and_blast_radius.ha_or_multi_az_detected)
        self.assertTrue(evidence.resilience_and_blast_radius.backup_or_failover_detected)
        self.assertEqual(evidence.governance_and_policy.policy_pass_rate_pct, 100.0)
        self.assertEqual(evidence.posture_score_100, 100)

    def test_provider_dependency_inventory_extraction_and_categorization(self) -> None:
        inv = extract_provider_dependencies(
            explicit_providers=[
                "registry.terraform.io/hashicorp/aws",
                "registry.terraform.io/snowflake-labs/snowflake",
                "openai",
            ],
            resource_types=[
                "aws_eks_cluster",
                "datadog_monitor",
                "pinecone_index",
                "vault_mount",
                "null_resource",
            ],
        )
        self.assertEqual(
            inv.unique_providers,
            ["aws", "datadog", "openai", "pinecone", "snowflake", "vault"],
        )
        self.assertEqual(inv.provider_count, 6)
        self.assertEqual(inv.cloud_concentration, "single_cloud")
        self.assertEqual(inv.ai_and_data_dependencies, ["openai", "pinecone", "snowflake"])
        self.assertIn("vault", inv.categories["security_and_identity"])
        self.assertIn("datadog", inv.categories["observability_and_delivery"])
        self.assertNotIn("null", inv.unique_providers)

    def test_drift_detection_clean_vs_drifted_scoring_and_findings(self) -> None:
        base_ws = {
            "workspace_name": "prod-core-infra",
            "workspace_environments": ["staging", "production"],
            "managed_resource_count": 25,
            "module_count": 4,
            "remote_state_managed": True,
            "drift_detection_enabled": True,
            "multi_az_enabled": True,
            "backup_or_failover_enabled": True,
            "policy_checks_enabled": True,
            "policy_checks_passed": 10,
            "policy_checks_total": 10,
            "resource_types": ["aws_eks_cluster", "aws_backup_plan", "datadog_monitor"],
        }
        clean_ev = build_technical_due_diligence_evidence(
            organization_name="demo-org",
            workspaces=[{**base_ws, "drift_status": "clean", "drifted_resource_count": 0}],
        )
        drifted_ev = build_technical_due_diligence_evidence(
            organization_name="demo-org",
            workspaces=[{**base_ws, "drift_status": "drifted", "drifted_resource_count": 3}],
        )
        self.assertEqual(clean_ev.reproducibility_and_drift.drift_status, "clean")
        self.assertEqual(drifted_ev.reproducibility_and_drift.drift_status, "drifted")
        self.assertEqual(drifted_ev.reproducibility_and_drift.drifted_resource_count, 3)
        self.assertEqual(drifted_ev.reproducibility_and_drift.drifted_workspaces, ["prod-core-infra"])
        self.assertLess(drifted_ev.posture_score_100, clean_ev.posture_score_100)
        self.assertTrue(any("drift detected" in g.lower() for g in drifted_ev.open_gaps))

    def test_no_synthetic_mttr_injected_unless_genuinely_observed(self) -> None:
        fixture = json.loads(SNAPSHOT_FIXTURE.read_text())
        recorder = _RecordingMcpClient()
        snap = generate_tech_dd_snapshot(
            organization_name=fixture["organization_name"],
            workspaces=fixture["workspaces"],
            company_context=fixture["flash_company_context"],
            mcp_client=recorder,
        )
        # No synthetic MTTR fabricated when absent
        self.assertIsNone(snap["technical_due_diligence_evidence"]["observed_release_mttr_hours"])
        self.assertNotIn("release_mttr_hours", recorder.last_arguments)
        self.assertNotIn("release_mttr_hours", recorder.last_arguments["provenance"])
        self.assertFalse(snap["provenance_upgrade_summary"]["synthetic_mttr_used"])

        # When genuinely observed MTTR is supplied, it IS forwarded and marked measured
        ws_with_obs = [dict(ws) for ws in fixture["workspaces"]]
        ws_with_obs[1]["observed_release_mttr_hours"] = 0.75
        recorder_obs = _RecordingMcpClient()
        snap_obs = generate_tech_dd_snapshot(
            organization_name=fixture["organization_name"],
            workspaces=ws_with_obs,
            company_context=fixture["flash_company_context"],
            mcp_client=recorder_obs,
        )
        self.assertEqual(snap_obs["technical_due_diligence_evidence"]["observed_release_mttr_hours"], 0.75)
        self.assertEqual(recorder_obs.last_arguments["release_mttr_hours"], 0.75)
        self.assertEqual(recorder_obs.last_arguments["provenance"]["release_mttr_hours"], "measured")

    def test_mode_a_on_demand_tech_dd_snapshot_live_mcp(self) -> None:
        fixture = json.loads(SNAPSHOT_FIXTURE.read_text())
        client = FlashMcpClient()
        tools = client.list_tools()
        self.assertIn("score_company_readiness", tools)

        result = generate_tech_dd_snapshot(
            organization_name=fixture["organization_name"],
            workspaces=fixture["workspaces"],
            company_context=fixture["flash_company_context"],
            purpose=fixture["purpose"],
            mcp_client=client,
        )

        self.assertEqual(result["status"], "snapshot_generated")
        self.assertEqual(result["mode"], "on_demand_snapshot")
        self.assertEqual(
            result["workspaces_inspected"],
            ["staging-core-infra", "prod-core-infra", "prod-ai-data-plane"],
        )
        self.assertEqual(result["terraform_posture_score"], 100)

        ev = result["technical_due_diligence_evidence"]
        self.assertEqual(ev["reproducibility_and_drift"]["managed_resource_count"], 74)
        self.assertEqual(ev["reproducibility_and_drift"]["module_count"], 12)
        self.assertEqual(ev["reproducibility_and_drift"]["drift_status"], "clean")
        self.assertTrue(ev["resilience_and_blast_radius"]["multi_env_isolated"])
        self.assertTrue(ev["resilience_and_blast_radius"]["backup_or_failover_detected"])
        self.assertEqual(ev["governance_and_policy"]["policy_pass_rate_pct"], 100.0)
        self.assertEqual(ev["governance_and_policy"]["policy_framework"], "OPA / Sentinel")
        self.assertEqual(
            ev["provider_dependencies"]["unique_providers"],
            ["aws", "cloudflare", "datadog", "openai", "pinecone", "snowflake"],
        )
        self.assertNotIn("must-never-appear-in-snapshot", json.dumps(result))

        # Provenance transitions upgraded stated -> measured across all 4 dimensions
        self.assertEqual(result["provenance_upgrade_summary"]["tech_dd_measured_count"], 4)
        for dim in (
            "reproducibility_and_drift",
            "resilience_and_blast_radius",
            "policy_as_code_governance",
            "provider_dependency_inventory",
        ):
            self.assertEqual(ev["provenance_transitions"][dim]["from"], "stated")
            self.assertEqual(ev["provenance_transitions"][dim]["to"], "measured")

        # Live production FLASH MCP readiness paired cleanly alongside Tech DD Evidence
        mcp = result["flash_mcp_readiness"]
        self.assertIn("camp_overall_score", mcp)
        self.assertIn("advantage", mcp.get("camp_aliases", {}))
        self.assertEqual(result["roadmap_context"]["phase_2_extension"], "HashiCorp Vault (Secrets & Security Posture Diligence)")

    def test_mode_b_continuous_run_task_live_mcp(self) -> None:
        fixture = json.loads(RUN_TASK_FIXTURE.read_text())
        raw = json.dumps(fixture).encode("utf-8")
        key = "live-e2e-hmac-secret"
        client = FlashMcpClient()

        result = handle_hcp_run_task(
            fixture,
            raw_body=raw,
            signature_header=_sign(raw, key),
            hmac_key=key,
            plan_metadata=fixture["flash_plan_metadata"],
            company_context=fixture["flash_company_context"],
            mcp_client=client,
        )

        self.assertEqual(result["status"], "evaluated")
        self.assertEqual(result["mode"], "continuous_run_task")
        self.assertEqual(result["terraform_posture_score"], 100)
        self.assertEqual(result["provenance_upgraded"]["reproducibility_and_drift"], "measured")
        self.assertEqual(result["provenance_upgraded"]["provider_dependency_inventory"], "measured")
        self.assertIn("camp_overall_score", result["flash_mcp_result"])
        self.assertEqual(
            result["technical_due_diligence_evidence"]["provider_dependencies"]["unique_providers"],
            ["aws", "datadog", "openai", "pinecone", "snowflake"],
        )

        cb = result["hcp_callback_payload"]
        self.assertEqual(cb["data"]["type"], "task-results")
        self.assertEqual(cb["data"]["attributes"]["status"], "passed")
        self.assertIn("CAMP ", cb["data"]["attributes"]["message"])
        self.assertIn("Advantage ", cb["data"]["attributes"]["message"])
        self.assertIn("drift=CLEAN", cb["data"]["attributes"]["message"])
        self.assertIn("5 providers", cb["data"]["attributes"]["message"])
        self.assertEqual(len(cb["data"]["relationships"]["outcomes"]["data"]), 4)

    def test_tampered_signature_rejected(self) -> None:
        fixture = json.loads(RUN_TASK_FIXTURE.read_text())
        raw = json.dumps(fixture).encode("utf-8")
        with self.assertRaises(PermissionError):
            handle_hcp_run_task(
                fixture,
                raw_body=raw,
                signature_header="0" * 128,
                hmac_key="expected-key",
            )

    def test_dual_mcp_config_valid_json_and_endpoints(self) -> None:
        cfg = json.loads(DUAL_MCP_CONFIG.read_text())
        servers = cfg["mcpServers"]
        self.assertIn("terraform", servers)
        self.assertIn("flash-venture-intelligence", servers)
        self.assertTrue(
            any("hashicorp/terraform-mcp-server" in arg for arg in servers["terraform"]["args"])
        )
        self.assertEqual(servers["flash-venture-intelligence"]["url"], "https://api.flash.zone/mcp")

    def test_http_server_health_and_mode_a_mode_b_endpoints(self) -> None:
        httpd = HTTPServer(("127.0.0.1", 0), TechDueDiligenceHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            # GET /health
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                health = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(health["status"], "ok")
            self.assertIn("mode_a", health["modes"])
            self.assertIn("mode_b", health["modes"])

            # POST /hcp-terraform/run-task (handshake)
            hs_body = json.dumps({"payload_version": 1, "is_test": True, "access_token": "test-token"}).encode("utf-8")
            req_hs = urllib.request.Request(
                f"http://127.0.0.1:{port}/hcp-terraform/run-task",
                data=hs_body,
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req_hs, timeout=5) as resp:
                hs_res = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(hs_res["mode"], "handshake")

            # POST /tech-dd/snapshot (live Mode A via HTTP)
            snap_body = SNAPSHOT_FIXTURE.read_bytes()
            req_snap = urllib.request.Request(
                f"http://127.0.0.1:{port}/tech-dd/snapshot",
                data=snap_body,
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req_snap, timeout=20) as resp:
                snap_res = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(snap_res["status"], "snapshot_generated")
            self.assertIn("camp_overall_score", snap_res["flash_mcp_readiness"])
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
