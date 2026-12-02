# FLASH Intelligence × HashiCorp Terraform — Technical Due Diligence Layer

Thin, read-only public reference integration connecting **HashiCorp HCP Terraform** and the **Terraform MCP Server** with **FLASH Intelligence** (`https://flash.zone`, `https://api.flash.zone/mcp`).

This repository contains **zero proprietary backend code, zero ML models, and zero credential inspection**. It acts as a transparent client wrapper turning read-only HCP Terraform infrastructure metadata into structured **`TechnicalDueDiligenceEvidence`** inside FLASH Intelligence's **CAMP Advantage** pillar.

---

## Positioning: FLASH Technical Due Diligence Layer (CAMP Advantage Pillar)

Startups pitching investors, venture-debt lenders, accelerators, and enterprise buyers routinely claim *"resilient, governed, scalable cloud architecture"* in slide decks. Today, verifying those claims either takes weeks of manual engineering review or stays stuck at founder self-reporting (`stated`).

**FLASH Intelligence** maintains a versioned **Living Evidence Record** across **Capital · Advantage · Market · People (CAMP)**, separating `stated` claims from `measured` proof. Inside the **CAMP Advantage** pillar, FLASH's Technical Due Diligence layer anchors on three complementary systems of proof:

| Anchor | System of Record | What It Proves for Diligence | Status |
| :--- | :--- | :--- | :--- |
| **Anchor #1 (This Repo)** | **HashiCorp Terraform (HCP Terraform)** | Infrastructure & Architecture Proof — reproducibility, drift posture, environment isolation, policy-as-code, cloud/AI dependency map | **Implemented (Modes A & B + Dual-MCP)** |
| **Peer Anchor** | **GitHub** | Codebase & Engineering Velocity — repo health, release cadence, review discipline | **Companion Layer** |
| **Phase-2 Extension** | **HashiCorp Vault** | Secrets & Security Posture Diligence — dynamic secret coverage, lease rotation, audit posture (metadata-only, zero secret reads) | **Phase-2 Roadmap** |

### Why This Complements IBM / HashiCorp (Zero Overlap with Apptio)

- **Zero overlap with IBM Apptio / Cloudability:** This integration is strictly **not** cloud-bill FinOps or cloud cost tracking. Apptio governs cloud spend; FLASH × Terraform turns HCP Terraform into the **system of proof for technical due diligence and architectural resilience**.
- **Upstream HCP Terraform (and Phase-2 Vault) adoption pull:** Startups evaluated on FLASH directly upgrade their verified `CAMP:Advantage` provenance from `stated` to `measured` when production infrastructure is governed through HCP Terraform — driving organic adoption earlier in the startup lifecycle.

---

## Structured `TechnicalDueDiligenceEvidence` Dimensions

Every Mode A snapshot and Mode B Run Task produces an explicit, read-only `TechnicalDueDiligenceEvidence` block covering four structural diligence dimensions plus provenance upgrades:

1. **Reproducibility & Drift** — remote state hygiene, managed resource count, module reuse, and HCP Terraform drift detection status (`clean` vs `drifted`, with drifted workspace & resource counts).
2. **Resilience & Blast Radius** — staging vs. production workspace separation, blast-radius tiering, and verified HA / multi-AZ / backup / failover primitives (`aws_eks_cluster`, `aws_rds_cluster`, `aws_backup_plan`, `aws_autoscaling_group`, etc.).
3. **Governance & Policy-as-Code** — Sentinel / OPA enforcement mode (`advisory`, `soft-mandatory`, `hard-mandatory`) and observed check pass rate.
4. **Provider & Third-Party Dependency Inventory** — extracts unique Terraform providers (e.g., `aws`, `cloudflare`, `datadog`, `snowflake`, `openai`, `pinecone`) and categorizes cloud concentration vs. external AI/data vendor lock-in.
5. **Provenance Upgrade (`stated` → `measured`)** — records explicit dimension-level provenance upgrades cleanly paired alongside FLASH's live `https://api.flash.zone/mcp` `score_company_readiness` diagnostic. Release MTTR (`observed_release_mttr_hours`) is strictly **optional and explicit** — passed only when genuinely observed, never fabricated via a synthetic proxy.

---

## Two Operating Modes + Dual-MCP Bridge

### Mode A — On-Demand Read-Only Technical Due Diligence Snapshot (`generate_tech_dd_snapshot`)
- Designed for **fundraising data rooms**, **venture-debt credit underwriting**, and **accelerator technical diligence**.
- Accepts a read-only multi-workspace metadata bundle (or pulls read-only HCP Terraform workspace attributes via `fetch_hcp_workspace_snapshot` using a scoped read-only token — never touching state variable values or sensitive outputs).
- Outputs structured `TechnicalDueDiligenceEvidence` paired directly alongside the live `https://api.flash.zone/mcp` `score_company_readiness` call.
- Exposed over HTTP at `POST /tech-dd/snapshot` (see [`examples/sample_tech_dd_snapshot_request.json`](examples/sample_tech_dd_snapshot_request.json)).

### Mode B — Continuous Advisory HCP Terraform Run Task (`handle_hcp_run_task`)
- Keeps a startup's Living Evidence Record continuously refreshed on HCP Terraform `post_plan` runs.
- Verifies HashiCorp's official **`X-TFC-Task-Signature`** (`HMAC-SHA512`) header and handles the `is_test: true` validation handshake.
- Emits an official JSON:API **HCP Terraform Run Task callback payload** (`advisory` by default so routine engineering deploys are never blocked) with 4 dimension-tagged `task-result-outcomes`.
- Exposed over HTTP at `POST /hcp-terraform/run-task` (see [`examples/sample_hcp_post_plan_payload.json`](examples/sample_hcp_post_plan_payload.json)).

### Dual-MCP Bridge (`mcp/dual-mcp-config.json`)
- Pairs HashiCorp's official **`hashicorp/terraform-mcp-server`** alongside FLASH's live read-only Streamable HTTP MCP server (**`https://api.flash.zone/mcp`**, Official MCP Registry: `io.github.Flashintelligence/flash-venture-intelligence`).
- Enables institutional diligence agents, accelerators, and platform teams to inspect live Terraform posture and FLASH `CAMP` readiness side by side.

---

## Live Verification & Quickstart

Zero external runtime dependencies (Python 3.10+ standard library).

Run the complete verification suite (including live calls to `https://api.flash.zone/mcp`):

```bash
python3 -m unittest -v test_integration.py
```

Run the local dual-mode HTTP listener (`GET /health`, `POST /tech-dd/snapshot`, `POST /hcp-terraform/run-task`):

```bash
HCP_RUN_TASK_HMAC_KEY="replace-with-hcp-task-hmac-key" python3 server.py
```

Trigger a local Mode A Technical Due Diligence Snapshot:

```bash
curl -sS -X POST http://127.0.0.1:8085/tech-dd/snapshot \
  -H "Content-Type: application/json" \
  -d @examples/sample_tech_dd_snapshot_request.json
```

---

## Security, Trust & Governance

- **Read-only structural metadata only:** Recursive sanitization (`sanitize_metadata`) strips any top-level or nested keys matching `secret`, `password`, `token`, `private_key`, `access_key`, `credential`, `api_key`, `kubeconfig`, `connection_string`, or `authorization` before evaluation.
- **Public Trust & Security Center:** https://flash.zone/trust
- **Public Methodology Charter:** https://flash.zone/methodology
- **Live Read-Only MCP Endpoint:** https://api.flash.zone/mcp
- **Contact:** contact@flash.zone | security@flash.zone
