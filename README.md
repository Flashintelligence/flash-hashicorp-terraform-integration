# FLASH Intelligence × HashiCorp Terraform Integration

Reference integration connecting **HashiCorp HCP Terraform** and the **Terraform MCP Server** with **FLASH Intelligence** (`https://flash.zone`, `https://api.flash.zone/mcp`) to turn infrastructure-as-code posture into verified technical due diligence evidence.

---

## Why This Integration Exists

Early-stage startups routinely claim *"enterprise-grade, multi-region, scalable cloud architecture"* when pitching investors, venture-debt lenders, accelerators, and enterprise buyers. Today, technical due diligence either takes weeks of manual review or relies on founder self-reporting (`stated`).

**FLASH Intelligence** maintains a versioned **Living Evidence Record** for each startup across the **CAMP** framework (**Capital · Advantage · Market · People**), explicitly separating `stated` claims from `measured` evidence.

Connecting **HCP Terraform** to FLASH upgrades technical diligence inside the **`Advantage`** pillar from self-reported slide claims to **measured infrastructure proof** — without ever inspecting cloud secrets, credentials, or application source code:

1. **IaC Coverage & Reproducibility** — managed resource counts, module structure, and remote state hygiene.
2. **Environment Separation & Resilience** — `staging` vs. `production` workspace isolation and high-availability / multi-AZ primitives.
3. **Policy & Change Governance** — active Sentinel / OPA policy checks and deterministic release recovery posture (`release_mttr_hours`).

### Why This Complements IBM / HashiCorp (Zero Overlap with Apptio)

- **Not cloud-bill FinOps:** IBM Apptio and Cloudability already own cloud cost tracking. This integration does not duplicate cloud billing tools.
- **System of proof for technical due diligence:** Turns HCP Terraform workspaces into a verifiable technical-maturity signal inside investor, lender, and accelerator diligence workflows.
- **Upstream HCP Terraform adoption pull:** Startups evaluated on FLASH (`flash.zone`) directly strengthen their verified `Advantage` evidence score when their infrastructure is governed in HCP Terraform, pulling growing engineering teams onto Terraform earlier in their lifecycle.

---

## Two Clean Integration Patterns Included Here

### 1. HCP Terraform Run Task (`connector.py` + `server.py`)
- Verifies incoming HashiCorp **`X-TFC-Task-Signature`** (`HMAC-SHA512`) headers and handles HCP Terraform's `is_test: true` validation handshake.
- Performs read-only structural analysis over Terraform plan/workspace metadata (actively stripping any keys containing `secret`, `password`, `token`, `private_key`, or `credential`).
- Calls FLASH's live production MCP server (`https://api.flash.zone/mcp` → `score_company_readiness`) with upgraded `measured` provenance tags.
- Emits an official JSON:API **HCP Terraform Run Task callback payload** (`advisory` by default, non-blocking to routine deploys) with structured outcomes.

### 2. Dual-MCP Bridge (`mcp/dual-mcp-config.json`)
- Pairs HashiCorp's official **`hashicorp/terraform-mcp-server`** alongside FLASH's live read-only Streamable HTTP MCP server (**`https://api.flash.zone/mcp`**, listed in the Official MCP Registry as `io.github.Flashintelligence/flash-venture-intelligence`).
- Lets technical diligence teams, accelerators, and enterprise platform engineering agents inspect live Terraform workspace posture and FLASH `CAMP` operational readiness in a single governed workflow.

---

## Live Verification & Quickstart

Zero external runtime dependencies (Python 3.10+ standard library).

```bash
python3 -m unittest -v test_integration.py
```

Run the local Run Task webhook receiver:

```bash
HCP_RUN_TASK_HMAC_KEY="replace-with-hcp-task-hmac-key" python3 server.py
```

---

## Security, Trust & Governance

- **Read-only structural metadata only:** Zero cloud credentials, zero Terraform sensitive outputs, and zero proprietary source code are read or stored.
- **Public Trust & Security Center:** https://flash.zone/trust
- **Public Methodology Charter:** https://flash.zone/methodology
- **Live MCP Endpoint:** https://api.flash.zone/mcp
- **Contact:** contact@flash.zone | security@flash.zone
