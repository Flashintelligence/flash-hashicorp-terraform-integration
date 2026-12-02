"""Lightweight HTTP service for FLASH Intelligence x HashiCorp Terraform.

Exposes both operating modes with zero external runtime dependencies:
- GET  /health                   -> service & mode readiness check
- POST /tech-dd/snapshot         -> Mode A: On-Demand Read-Only Technical Due Diligence Snapshot
- POST /hcp-terraform/run-task   -> Mode B: Continuous Advisory HCP Terraform Run Task webhook

Usage:
    HCP_RUN_TASK_HMAC_KEY="your-secret" python3 server.py
"""

from __future__ import annotations

import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from connector import generate_tech_dd_snapshot, handle_hcp_run_task


class TechDueDiligenceHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, body: dict) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "flash-hashicorp-terraform-tech-dd",
                    "modes": {
                        "mode_a": "POST /tech-dd/snapshot",
                        "mode_b": "POST /hcp-terraform/run-task",
                    },
                },
            )
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length)

        if self.path == "/tech-dd/snapshot":
            self._handle_mode_a_snapshot(raw_body)
            return

        if self.path == "/hcp-terraform/run-task":
            self._handle_mode_b_run_task(raw_body)
            return

        self._send_json(404, {"error": "not_found"})

    def _handle_mode_a_snapshot(self, raw_body: bytes) -> None:
        try:
            payload = json.loads(raw_body.decode("utf-8"))
            result = generate_tech_dd_snapshot(
                organization_name=str(payload.get("organization_name") or "default-org"),
                workspaces=payload.get("workspaces"),
                workspace_names=payload.get("workspace_names"),
                company_context=payload.get("flash_company_context") or payload.get("company_context") or {},
                purpose=str(payload.get("purpose") or "fundraising_due_diligence"),
                hcp_api_token=os.environ.get("HCP_TERRAFORM_READONLY_TOKEN"),
            )
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, result)

    def _handle_mode_b_run_task(self, raw_body: bytes) -> None:
        sig = self.headers.get("X-TFC-Task-Signature")
        hmac_key = os.environ.get("HCP_RUN_TASK_HMAC_KEY")

        try:
            payload = json.loads(raw_body.decode("utf-8"))
            result = handle_hcp_run_task(
                payload,
                raw_body=raw_body,
                signature_header=sig,
                hmac_key=hmac_key,
                plan_metadata=payload.get("flash_plan_metadata") or {},
                company_context=payload.get("flash_company_context") or {},
            )
        except PermissionError as exc:
            self._send_json(401, {"error": str(exc)})
            return
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})
            return

        # Optional live callback dispatch to HCP Terraform when explicitly enabled
        callback_url = payload.get("task_result_callback_url")
        access_token = payload.get("access_token")
        if (
            result.get("status") == "evaluated"
            and callback_url
            and access_token
            and os.environ.get("FLASH_DISPATCH_HCP_CALLBACK", "false").lower() == "true"
        ):
            cb_req = urllib.request.Request(
                callback_url,
                data=json.dumps(result["hcp_callback_payload"]).encode("utf-8"),
                method="PATCH",
                headers={
                    "Content-Type": "application/vnd.api+json",
                    "Authorization": f"Bearer {access_token}",
                },
            )
            with urllib.request.urlopen(cb_req, timeout=15) as resp:
                result["hcp_callback_http_status"] = resp.status

        self._send_json(200, result)


# Backwards-compatible alias
RunTaskHandler = TechDueDiligenceHandler


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8085"))
    server = HTTPServer(("127.0.0.1", port), TechDueDiligenceHandler)
    print(f"FLASH x HashiCorp Terraform Tech DD listener running on http://127.0.0.1:{port}")
    server.serve_forever()
