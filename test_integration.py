"""Automated verification suite for FLASH Intelligence x HashiCorp Terraform.

Runs cleanly with either standard-library `python3 -m unittest -v` or `pytest -v`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import unittest
from pathlib import Path

from connector import (
    FlashMcpClient,
    analyze_terraform_plan_structure,
    handle_hcp_run_task,
    verify_hcp_signature,
)


FIXTURE_PATH = Path(__file__).parent / "examples" / "sample_hcp_post_plan_payload.json"


def _sign(raw: bytes, key: str) -> str:
    return hmac.new(key.encode("utf-8"), raw, hashlib.sha512).hexdigest()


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

    def test_read_only_plan_structure_analysis_ignores_sensitive_keys(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text())
        report = analyze_terraform_plan_structure(
            workspace_name=fixture["workspace_name"],
            organization_name=fixture["organization_name"],
            plan_metadata=fixture["flash_plan_metadata"],
        )
        self.assertEqual(report.managed_resource_count, 28)
        self.assertTrue(report.multi_env_isolated)
        self.assertTrue(report.ha_or_multi_az_detected)
        self.assertTrue(report.policy_checks_present)
        self.assertEqual(report.posture_score_100, 100)
        self.assertEqual(report.to_provenance_updates()["release_mttr_hours"], "measured")
        self.assertNotIn("must-never-be-retained", " ".join(report.findings))

    def test_live_end_to_end_run_task_against_production_flash_mcp(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text())
        raw = json.dumps(fixture).encode("utf-8")
        key = "live-e2e-hmac-secret"

        client = FlashMcpClient()
        tools = client.list_tools()
        self.assertIn("score_company_readiness", tools)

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
        self.assertEqual(result["terraform_posture_score"], 100)
        self.assertEqual(result["provenance_upgraded"]["release_mttr_hours"], "measured")
        self.assertIn("camp_overall_score", result["flash_mcp_result"])
        self.assertGreaterEqual(
            result["flash_mcp_result"]["provenance_summary"]["counts"]["measured"], 1
        )

        cb = result["hcp_callback_payload"]
        self.assertEqual(cb["data"]["type"], "task-results")
        self.assertEqual(cb["data"]["attributes"]["status"], "passed")
        self.assertIn("CAMP ", cb["data"]["attributes"]["message"])
        self.assertIn("Advantage ", cb["data"]["attributes"]["message"])
        self.assertEqual(len(cb["data"]["relationships"]["outcomes"]["data"]), 4)

    def test_tampered_signature_rejected(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text())
        raw = json.dumps(fixture).encode("utf-8")
        with self.assertRaises(PermissionError):
            handle_hcp_run_task(
                fixture,
                raw_body=raw,
                signature_header="0" * 128,
                hmac_key="expected-key",
            )


if __name__ == "__main__":
    unittest.main()
