"""FLASH Intelligence x HashiCorp Terraform — Technical Due Diligence Layer.

Thin public client & reference integration (zero proprietary backend code, zero
ML models, zero secrets read) connecting HashiCorp HCP Terraform and the
Terraform MCP Server with FLASH Intelligence's live public MCP server
(`https://api.flash.zone/mcp`).

Positioning inside FLASH Intelligence's CAMP Advantage Pillar:
- Anchor #1 (This Repo): HashiCorp Terraform — Infrastructure & Architecture Proof
- Peer Anchor: GitHub — Codebase & Engineering Velocity
- Phase-2 Extension: HashiCorp Vault — Secrets & Security Posture Diligence

Implements both operating modes:
- Mode A — On-Demand Read-Only Technical Due Diligence Snapshot
  (`generate_tech_dd_snapshot`): Pulls or analyzes read-only HCP Terraform
  workspace state & plan metadata during fundraising or credit underwriting,
  producing a structured `TechnicalDueDiligenceEvidence` block covering:
    1. Reproducibility & Drift (remote state, module reuse, drift status)
    2. Resilience & Blast Radius (staging/prod separation, multi-AZ/failover/backups)
    3. Governance & Policy-as-Code (Sentinel / OPA enforcement & pass rate)
    4. Provider & Third-Party Dependency Inventory (cloud & AI vendor lock-in)
    5. Provenance Upgrade (`stated` -> `measured`) paired alongside the live
       `https://api.flash.zone/mcp` `score_company_readiness` call (with MTTR
       kept strictly optional and explicit — never synthesized).
- Mode B — Continuous Advisory HCP Terraform Run Task (`handle_hcp_run_task`):
  Keeps a startup's Living Evidence Record updated on `post_plan` runs with
  official `X-TFC-Task-Signature` (HMAC-SHA512) verification and `is_test`
  validation handshake.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple


DEFAULT_MCP_URL = "https://api.flash.zone/mcp"
DEFAULT_HCP_API_URL = "https://app.terraform.io/api/v2"
DEFAULT_TRUST_URL = "https://flash.zone/trust"
DEFAULT_METHODOLOGY_URL = "https://flash.zone/methodology"

SENSITIVE_KEY_FRAGMENTS = (
    "secret",
    "password",
    "passwd",
    "token",
    "private_key",
    "access_key",
    "credential",
    "api_key",
    "kubeconfig",
    "connection_string",
    "dsn",
    "cookie",
    "authorization",
)

MCP_SCORE_ALLOWED_KEYS = frozenset(
    {
        "stage",
        "sector",
        "corridor",
        "cash_usd",
        "monthly_burn_usd",
        "monthly_revenue_usd",
        "monthly_growth_pct",
        "gross_margin_pct",
        "nrr_pct",
        "burn_multiple",
        "headcount_fte",
        "release_mttr_hours",
        "founder_domain_years",
        "has_audited_financials",
        "has_board_reporting",
        "reference_date",
        "provenance",
    }
)

HA_MARKERS = (
    "autoscaling",
    "eks",
    "gke",
    "aks",
    "alb",
    "nlb",
    "_lb",
    "load_balancer",
    "rds_cluster",
    "aurora",
    "multi_az",
    "cloudfront",
    "global_accelerator",
    "route53_health",
    "nat_gateway",
)

BACKUP_FAILOVER_MARKERS = (
    "backup",
    "failover",
    "replica",
    "replication",
    "snapshot",
    "point_in_time",
    "dr_",
    "disaster_recovery",
    "cross_region",
    "kms_replica",
)

PROVIDER_ALIASES = {
    "google-beta": "google",
    "gcp": "google",
    "azure": "azurerm",
    "k8s": "kubernetes",
    "tf": "terraform",
}

PROVIDER_CATEGORIES = {
    "cloud_infrastructure": frozenset(
        {
            "aws",
            "google",
            "azurerm",
            "azuread",
            "cloudflare",
            "digitalocean",
            "fastly",
            "hcloud",
            "linode",
            "oci",
            "kubernetes",
            "helm",
            "akamai",
        }
    ),
    "ai_and_data": frozenset(
        {
            "openai",
            "anthropic",
            "pinecone",
            "snowflake",
            "databricks",
            "confluent",
            "mongodb",
            "mongodbatlas",
            "redis",
            "rediscloud",
            "supabase",
            "neon",
            "clickhouse",
            "weaviate",
            "qdrant",
            "elastic",
            "bigquery",
            "dbtcloud",
        }
    ),
    "observability_and_delivery": frozenset(
        {
            "datadog",
            "pagerduty",
            "sentry",
            "grafana",
            "newrelic",
            "honeycomb",
            "opsgenie",
            "statuspage",
            "launchdarkly",
            "github",
            "gitlab",
            "circleci",
            "vercel",
            "netlify",
            "stripe",
            "twilio",
            "sendgrid",
        }
    ),
    "security_and_identity": frozenset(
        {
            "vault",
            "okta",
            "auth0",
            "snyk",
            "tailscale",
            "onepassword",
            "boundary",
            "tls",
        }
    ),
}

PRIMARY_CLOUD_PROVIDERS = frozenset({"aws", "google", "azurerm", "oci", "digitalocean", "hcloud"})


def verify_hcp_signature(
    raw_body: bytes,
    signature_header: Optional[str],
    hmac_key: Optional[str],
) -> bool:
    """Verify HashiCorp HCP Terraform `X-TFC-Task-Signature` (HMAC-SHA512)."""
    if not hmac_key:
        return True
    if not signature_header:
        return False
    expected = hmac.new(
        hmac_key.encode("utf-8"),
        raw_body,
        hashlib.sha512,
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip().lower())


def _is_sensitive_key(key: str) -> bool:
    low = key.lower()
    return any(frag in low for frag in SENSITIVE_KEY_FRAGMENTS)


def sanitize_metadata(obj: Any) -> Any:
    """Recursively strip any sensitive keys from read-only Terraform metadata."""
    if isinstance(obj, dict):
        return {
            str(k): sanitize_metadata(v)
            for k, v in obj.items()
            if not _is_sensitive_key(str(k))
        }
    if isinstance(obj, list):
        return [sanitize_metadata(item) for item in obj]
    return obj


def _normalize_provider_name(raw_name: str) -> Optional[str]:
    cleaned = raw_name.strip().lower()
    if not cleaned:
        return None
    # Handle registry paths like registry.terraform.io/hashicorp/aws or snowflake-labs/snowflake
    if "/" in cleaned:
        cleaned = cleaned.rsplit("/", 1)[-1]
    if cleaned.startswith("terraform-provider-"):
        cleaned = cleaned[len("terraform-provider-") :]
    cleaned = PROVIDER_ALIASES.get(cleaned, cleaned)
    if cleaned in {"null", "random", "local", "time", "template", "external", "archive", "http"}:
        return None
    return cleaned or None


def _provider_from_resource_type(resource_type: str) -> Optional[str]:
    rt = resource_type.strip().lower()
    if not rt:
        return None
    # Strip data. prefix if present (e.g., data.aws_ami)
    if rt.startswith("data."):
        rt = rt[5:]
    prefix = rt.split("_", 1)[0]
    return _normalize_provider_name(prefix)


@dataclass
class ReproducibilityAndDrift:
    """Dimension 1: Remote state hygiene, module reuse, and drift posture."""

    remote_state_managed: bool
    managed_resource_count: int
    module_count: int
    module_reuse_enabled: bool
    drift_detection_enabled: bool
    drift_status: str  # "clean" | "drifted" | "not_configured" | "unknown"
    drifted_resource_count: int
    drifted_workspaces: List[str] = field(default_factory=list)
    terraform_versions: List[str] = field(default_factory=list)
    status: str = "verified"
    provenance: str = "measured"


@dataclass
class ResilienceAndBlastRadius:
    """Dimension 2: Environment isolation, blast radius, and HA/backup posture."""

    workspace_environments: List[str]
    multi_env_isolated: bool
    blast_radius_tier: str  # "segmented_multi_env" | "single_environment" | "unverified"
    ha_or_multi_az_detected: bool
    backup_or_failover_detected: bool
    resilience_primitives: List[str] = field(default_factory=list)
    status: str = "verified"
    provenance: str = "measured"


@dataclass
class GovernanceAndPolicy:
    """Dimension 3: Sentinel / OPA policy-as-code enforcement and pass rate."""

    policy_checks_enabled: bool
    policy_framework: str  # "Sentinel" | "OPA" | "Sentinel / OPA" | "none"
    enforcement_level: str  # "hard-mandatory" | "soft-mandatory" | "advisory" | "none"
    policy_checks_passed: int
    policy_checks_total: int
    policy_pass_rate_pct: Optional[float]
    status: str = "verified"
    provenance: str = "measured"


@dataclass
class ProviderDependencyInventory:
    """Dimension 4: Unique Terraform provider & third-party dependency map."""

    unique_providers: List[str]
    provider_count: int
    categories: Dict[str, List[str]]
    cloud_concentration: str  # "single_cloud" | "multi_cloud" | "none_detected"
    ai_and_data_dependencies: List[str]
    vendor_lock_in_notes: List[str] = field(default_factory=list)
    provenance: str = "measured"


@dataclass
class TechnicalDueDiligenceEvidence:
    """Structured CAMP Advantage evidence block produced from read-only Terraform metadata."""

    schema_version: str
    camp_pillar: str
    anchor: str
    mode: str  # "on_demand_snapshot" | "continuous_run_task"
    organization_name: str
    workspace_names: List[str]
    captured_at_utc: str
    reproducibility_and_drift: ReproducibilityAndDrift
    resilience_and_blast_radius: ResilienceAndBlastRadius
    governance_and_policy: GovernanceAndPolicy
    provider_dependencies: ProviderDependencyInventory
    observed_release_mttr_hours: Optional[float]
    provenance_transitions: Dict[str, Dict[str, str]]
    provenance_updates: Dict[str, str]
    posture_score_100: int
    findings: List[str] = field(default_factory=list)
    open_gaps: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_provenance_updates(self) -> Dict[str, str]:
        return dict(self.provenance_updates)


def extract_provider_dependencies(
    explicit_providers: Iterable[str],
    resource_types: Iterable[str],
) -> ProviderDependencyInventory:
    """Extract and categorize unique Terraform providers for lock-in visibility."""
    found = set()
    for p in explicit_providers:
        norm = _normalize_provider_name(str(p))
        if norm:
            found.add(norm)
    for rt in resource_types:
        norm = _provider_from_resource_type(str(rt))
        if norm:
            found.add(norm)

    unique_sorted = sorted(found)
    categories: Dict[str, List[str]] = {
        "cloud_infrastructure": [],
        "ai_and_data": [],
        "observability_and_delivery": [],
        "security_and_identity": [],
        "other": [],
    }
    for prov in unique_sorted:
        placed = False
        for cat, members in PROVIDER_CATEGORIES.items():
            if prov in members:
                categories[cat].append(prov)
                placed = True
                break
        if not placed:
            categories["other"].append(prov)

    primary_clouds = sorted(p for p in unique_sorted if p in PRIMARY_CLOUD_PROVIDERS)
    if len(primary_clouds) >= 2:
        cloud_concentration = "multi_cloud"
    elif len(primary_clouds) == 1:
        cloud_concentration = "single_cloud"
    else:
        cloud_concentration = "none_detected"

    ai_data = list(categories["ai_and_data"])
    notes: List[str] = []
    if len(primary_clouds) == 1:
        notes.append(f"Primary cloud concentration: single-cloud ({primary_clouds[0]}).")
    elif len(primary_clouds) >= 2:
        notes.append(f"Multi-cloud footprint detected across {', '.join(primary_clouds)}.")
    else:
        notes.append("No primary cloud IaaS provider identified in supplied metadata.")

    if ai_data:
        notes.append(f"External AI & data dependencies visible in IaC: {', '.join(ai_data)}.")
    if categories["security_and_identity"]:
        notes.append(
            f"Security/identity providers managed via IaC: {', '.join(categories['security_and_identity'])}."
        )

    return ProviderDependencyInventory(
        unique_providers=unique_sorted,
        provider_count=len(unique_sorted),
        categories=categories,
        cloud_concentration=cloud_concentration,
        ai_and_data_dependencies=ai_data,
        vendor_lock_in_notes=notes,
        provenance="measured" if unique_sorted else "open",
    )


def _infer_environment_tags(workspace_name: str, declared_envs: Iterable[str]) -> List[str]:
    envs = {str(e).strip().lower() for e in declared_envs if str(e).strip()}
    low = workspace_name.lower()
    if any(tok in low for tok in ("prod", "production")):
        envs.add("production")
    if any(tok in low for tok in ("stage", "staging")):
        envs.add("staging")
    if any(tok in low for tok in ("dev", "sandbox")):
        envs.add("development")
    return sorted(envs)


def build_technical_due_diligence_evidence(
    *,
    organization_name: str,
    workspaces: List[Dict[str, Any]],
    mode: str = "on_demand_snapshot",
    captured_at_utc: Optional[str] = None,
) -> TechnicalDueDiligenceEvidence:
    """Analyze one or more sanitized HCP Terraform workspaces into structured Tech DD Evidence.

    Zero secrets, zero credentials, zero state variable values are retained.
    All 4 dimensions are evaluated transparently from read-only structural metadata.
    """
    if not workspaces:
        raise ValueError("At least one workspace metadata record is required.")

    sanitized_workspaces = [sanitize_metadata(ws) for ws in workspaces]
    workspace_names: List[str] = []
    all_resource_types: List[str] = []
    all_explicit_providers: List[str] = []
    all_envs: set[str] = set()
    terraform_versions: set[str] = set()

    total_managed_resources = 0
    total_modules = 0
    all_remote_state = True
    any_remote_state = False
    drift_detection_any = False
    drifted_resource_total = 0
    drifted_workspaces: List[str] = []
    explicit_clean_any = False

    ha_explicit = False
    backup_explicit = False

    policy_enabled_any = False
    policy_frameworks: set[str] = set()
    enforcement_levels: set[str] = set()
    policy_passed_total = 0
    policy_checks_total = 0
    explicit_pass_rates: List[float] = []

    observed_mttr_values: List[float] = []

    for idx, ws in enumerate(sanitized_workspaces):
        ws_name = str(ws.get("workspace_name") or ws.get("name") or f"workspace-{idx + 1}")
        workspace_names.append(ws_name)

        rtypes = [str(r) for r in ws.get("resource_types", []) if str(r).strip()]
        all_resource_types.extend(rtypes)
        all_explicit_providers.extend(str(p) for p in ws.get("providers", []) if str(p).strip())

        managed = int(ws.get("managed_resource_count", len(rtypes)) or 0)
        total_managed_resources += max(0, managed)
        total_modules += max(0, int(ws.get("module_count", 0) or 0))

        remote_state = bool(ws.get("remote_state_managed", True))
        all_remote_state = all_remote_state and remote_state
        any_remote_state = any_remote_state or remote_state

        tf_ver = ws.get("terraform_version")
        if tf_ver:
            terraform_versions.add(str(tf_ver))

        # Drift posture
        drift_enabled = bool(
            ws.get("drift_detection_enabled", ws.get("assessments_enabled", False))
        )
        drift_detection_any = drift_detection_any or drift_enabled
        ws_drifted_count = max(0, int(ws.get("drifted_resource_count", 0) or 0))
        raw_drift_status = str(ws.get("drift_status") or "").strip().lower()
        is_drifted = (
            raw_drift_status == "drifted"
            or bool(ws.get("drifted", False))
            or ws_drifted_count > 0
        )
        if is_drifted:
            drifted_workspaces.append(ws_name)
            drifted_resource_total += max(1, ws_drifted_count) if ws_drifted_count == 0 else ws_drifted_count
            drift_detection_any = True
        elif raw_drift_status == "clean" or drift_enabled:
            explicit_clean_any = True

        # Environments & resilience
        ws_envs = _infer_environment_tags(ws_name, ws.get("workspace_environments", []))
        all_envs.update(ws_envs)
        if ws.get("environment"):
            all_envs.add(str(ws["environment"]).strip().lower())

        ha_explicit = ha_explicit or bool(ws.get("multi_az_enabled", False))
        backup_explicit = backup_explicit or bool(ws.get("backup_or_failover_enabled", False))

        # Policy-as-code
        if bool(ws.get("policy_checks_enabled", False)):
            policy_enabled_any = True
        if ws.get("policy_framework"):
            policy_frameworks.add(str(ws["policy_framework"]).strip())
        if ws.get("policy_enforcement_level"):
            enforcement_levels.add(str(ws["policy_enforcement_level"]).strip().lower())

        p_total = max(0, int(ws.get("policy_checks_total", 0) or 0))
        p_passed = max(0, int(ws.get("policy_checks_passed", 0) or 0))
        if p_total > 0:
            policy_enabled_any = True
            policy_checks_total += p_total
            policy_passed_total += min(p_passed, p_total)
        elif ws.get("policy_pass_rate_pct") is not None:
            policy_enabled_any = True
            explicit_pass_rates.append(float(ws["policy_pass_rate_pct"]))

        # Strictly optional genuinely observed MTTR — NEVER fabricated
        obs_mttr = ws.get("observed_release_mttr_hours")
        if obs_mttr is not None:
            try:
                val = float(obs_mttr)
                if val >= 0.05:
                    observed_mttr_values.append(val)
            except (TypeError, ValueError):
                pass

    # 1. Reproducibility & Drift
    if drifted_workspaces:
        drift_status = "drifted"
    elif drift_detection_any and explicit_clean_any:
        drift_status = "clean"
    elif drift_detection_any:
        drift_status = "clean"
    else:
        drift_status = "not_configured"

    module_reuse_enabled = total_modules >= 1
    repro_status = (
        "attention"
        if drift_status == "drifted"
        else ("verified" if (all_remote_state and total_managed_resources >= 1) else "gap")
    )
    reproducibility = ReproducibilityAndDrift(
        remote_state_managed=all_remote_state and any_remote_state,
        managed_resource_count=total_managed_resources,
        module_count=total_modules,
        module_reuse_enabled=module_reuse_enabled,
        drift_detection_enabled=drift_detection_any,
        drift_status=drift_status,
        drifted_resource_count=drifted_resource_total,
        drifted_workspaces=sorted(set(drifted_workspaces)),
        terraform_versions=sorted(terraform_versions),
        status=repro_status,
        provenance="measured" if (any_remote_state or total_managed_resources > 0) else "open",
    )

    # 2. Resilience & Blast Radius
    sorted_envs = sorted(all_envs)
    multi_env_isolated = len(sorted_envs) >= 2 or (
        "staging" in all_envs and "production" in all_envs
    )
    if multi_env_isolated:
        blast_radius_tier = "segmented_multi_env"
    elif len(sorted_envs) == 1:
        blast_radius_tier = "single_environment"
    else:
        blast_radius_tier = "unverified"

    ha_matched = sorted(
        {rt for rt in all_resource_types if any(m in rt.lower() for m in HA_MARKERS)}
    )
    backup_matched = sorted(
        {rt for rt in all_resource_types if any(m in rt.lower() for m in BACKUP_FAILOVER_MARKERS)}
    )
    ha_detected = ha_explicit or bool(ha_matched)
    backup_detected = backup_explicit or bool(backup_matched)
    resilience_primitives = sorted(set(ha_matched) | set(backup_matched))
    resilience_status = (
        "verified"
        if (multi_env_isolated and ha_detected and backup_detected)
        else ("attention" if (multi_env_isolated or ha_detected) else "gap")
    )
    resilience = ResilienceAndBlastRadius(
        workspace_environments=sorted_envs,
        multi_env_isolated=multi_env_isolated,
        blast_radius_tier=blast_radius_tier,
        ha_or_multi_az_detected=ha_detected,
        backup_or_failover_detected=backup_detected,
        resilience_primitives=resilience_primitives,
        status=resilience_status,
        provenance="measured" if (sorted_envs or all_resource_types or ha_explicit) else "open",
    )

    # 3. Governance & Policy-as-Code
    if policy_checks_total > 0:
        pass_rate: Optional[float] = round((policy_passed_total / policy_checks_total) * 100.0, 1)
    elif explicit_pass_rates:
        pass_rate = round(sum(explicit_pass_rates) / len(explicit_pass_rates), 1)
    else:
        pass_rate = None

    if policy_frameworks:
        framework_label = " / ".join(sorted(policy_frameworks))
    elif policy_enabled_any:
        framework_label = "Sentinel / OPA"
    else:
        framework_label = "none"

    if "hard-mandatory" in enforcement_levels:
        enf_label = "hard-mandatory"
    elif "soft-mandatory" in enforcement_levels:
        enf_label = "soft-mandatory"
    elif "advisory" in enforcement_levels:
        enf_label = "advisory"
    elif policy_enabled_any:
        enf_label = "advisory"
    else:
        enf_label = "none"

    gov_status = (
        "verified"
        if (policy_enabled_any and (pass_rate is None or pass_rate >= 90.0))
        else ("attention" if policy_enabled_any else "gap")
    )
    governance = GovernanceAndPolicy(
        policy_checks_enabled=policy_enabled_any,
        policy_framework=framework_label,
        enforcement_level=enf_label,
        policy_checks_passed=policy_passed_total,
        policy_checks_total=policy_checks_total,
        policy_pass_rate_pct=pass_rate,
        status=gov_status,
        provenance="measured" if policy_enabled_any else "open",
    )

    # 4. Provider & Third-Party Dependency Inventory
    providers = extract_provider_dependencies(all_explicit_providers, all_resource_types)

    # Transparent client-side structural checklist score (0-100) — purely deterministic rule sum
    score = 0
    # Reproducibility & Drift (30 pts)
    if reproducibility.remote_state_managed:
        score += 10
    if total_managed_resources >= 5:
        score += 6
    elif total_managed_resources >= 1:
        score += 3
    if total_modules >= 2:
        score += 6
    elif total_modules == 1:
        score += 3
    if drift_status == "clean":
        score += 8
    elif drift_status == "drifted":
        score += 0  # explicit penalty vs clean drift
    elif drift_status == "not_configured":
        score += 2

    # Resilience & Blast Radius (30 pts)
    if multi_env_isolated:
        score += 12
    if ha_detected:
        score += 10
    if backup_detected:
        score += 8

    # Governance & Policy-as-Code (25 pts)
    if policy_enabled_any:
        score += 15
        if pass_rate is None:
            score += 5
        elif pass_rate >= 95.0:
            score += 10
        elif pass_rate >= 80.0:
            score += 6
        else:
            score += 2

    # Dependency Visibility (15 pts)
    if providers.provider_count >= 1:
        score += 15

    # Findings & Open Gaps across all 4 dimensions
    findings: List[str] = []
    open_gaps: List[str] = []

    if drift_status == "clean":
        findings.append(
            f"Reproducibility & Drift: {total_managed_resources} IaC resources across {total_modules} modules, remote state managed, drift check CLEAN."
        )
    elif drift_status == "drifted":
        msg = (
            f"Open gap: Infrastructure drift detected ({drifted_resource_total} drifted resources in "
            f"{', '.join(reproducibility.drifted_workspaces)}); reconcile state before diligence sign-off."
        )
        findings.append(msg)
        open_gaps.append(msg)
    else:
        msg = (
            f"Open gap: {total_managed_resources} IaC resources across {total_modules} modules, "
            "but continuous HCP Terraform drift detection is not yet enabled."
        )
        findings.append(msg)
        open_gaps.append(msg)

    if multi_env_isolated and ha_detected and backup_detected:
        findings.append(
            f"Resilience & Blast Radius: Isolated environments ({', '.join(sorted_envs)}) with HA/multi-AZ and backup/failover primitives ({len(resilience_primitives)} verified)."
        )
    else:
        missing_res = []
        if not multi_env_isolated:
            missing_res.append("staging/production workspace separation")
        if not ha_detected:
            missing_res.append("multi-AZ / HA primitives")
        if not backup_detected:
            missing_res.append("automated backup/failover primitives")
        msg = f"Open gap: Resilience posture missing {', '.join(missing_res)}."
        findings.append(msg)
        open_gaps.append(msg)

    if policy_enabled_any:
        rate_str = (
            f"{pass_rate:.1f}% pass rate ({policy_passed_total}/{policy_checks_total})"
            if policy_checks_total > 0 and pass_rate is not None
            else (f"{pass_rate:.1f}% pass rate" if pass_rate is not None else "active")
        )
        findings.append(
            f"Governance & Policy-as-Code: {framework_label} ({enf_label}) {rate_str}."
        )
        if pass_rate is not None and pass_rate < 90.0:
            gap = f"Open gap: Policy-as-code pass rate ({pass_rate:.1f}%) is below 90% diligence threshold."
            open_gaps.append(gap)
    else:
        msg = "Open gap: Policy-as-code checks (Sentinel / OPA) not enabled on workspace."
        findings.append(msg)
        open_gaps.append(msg)

    if providers.unique_providers:
        ai_note = (
            f" | AI/data: {', '.join(providers.ai_and_data_dependencies)}"
            if providers.ai_and_data_dependencies
            else ""
        )
        findings.append(
            f"Provider & Dependency Inventory: {providers.provider_count} Terraform providers mapped ({', '.join(providers.unique_providers)}){ai_note}."
        )
    else:
        msg = "Open gap: No Terraform provider dependencies reported in workspace metadata."
        findings.append(msg)
        open_gaps.append(msg)

    # Dimension 5: Provenance Upgrades (`stated` -> `measured`) + Strictly Optional Observed MTTR
    observed_mttr: Optional[float] = (
        round(sum(observed_mttr_values) / len(observed_mttr_values), 2)
        if observed_mttr_values
        else None
    )

    provenance_transitions: Dict[str, Dict[str, str]] = {
        "reproducibility_and_drift": {
            "from": "stated",
            "to": reproducibility.provenance,
            "source": "hcp_terraform_read_only",
        },
        "resilience_and_blast_radius": {
            "from": "stated",
            "to": resilience.provenance,
            "source": "hcp_terraform_read_only",
        },
        "policy_as_code_governance": {
            "from": "stated",
            "to": governance.provenance,
            "source": "hcp_terraform_read_only",
        },
        "provider_dependency_inventory": {
            "from": "stated",
            "to": providers.provenance,
            "source": "hcp_terraform_read_only",
        },
    }
    provenance_updates: Dict[str, str] = {
        k: v["to"] for k, v in provenance_transitions.items()
    }
    if observed_mttr is not None:
        provenance_transitions["release_mttr_hours"] = {
            "from": "stated",
            "to": "measured",
            "source": "observed_deployment_telemetry",
        }
        provenance_updates["release_mttr_hours"] = "measured"

    timestamp = captured_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return TechnicalDueDiligenceEvidence(
        schema_version="2.0",
        camp_pillar="CAMP:Advantage",
        anchor="hashicorp_terraform_infrastructure_proof",
        mode=mode,
        organization_name=organization_name,
        workspace_names=workspace_names,
        captured_at_utc=timestamp,
        reproducibility_and_drift=reproducibility,
        resilience_and_blast_radius=resilience,
        governance_and_policy=governance,
        provider_dependencies=providers,
        observed_release_mttr_hours=observed_mttr,
        provenance_transitions=provenance_transitions,
        provenance_updates=provenance_updates,
        posture_score_100=min(100, max(0, score)),
        findings=findings,
        open_gaps=open_gaps,
    )


def analyze_terraform_plan_structure(
    workspace_name: str,
    organization_name: str,
    plan_metadata: Dict[str, Any],
) -> TechnicalDueDiligenceEvidence:
    """Single-workspace convenience helper for Mode B Run Task post-plan events."""
    ws = dict(plan_metadata or {})
    ws.setdefault("workspace_name", workspace_name)
    return build_technical_due_diligence_evidence(
        organization_name=organization_name,
        workspaces=[ws],
        mode="continuous_run_task",
    )


def fetch_hcp_workspace_snapshot(
    organization_name: str,
    workspace_names: List[str],
    *,
    hcp_api_token: str,
    hcp_base_url: str = DEFAULT_HCP_API_URL,
    timeout: float = 15.0,
) -> List[Dict[str, Any]]:
    """Pull read-only workspace metadata from HCP Terraform REST API.

    Inspects ONLY structural workspace attributes (terraform-version,
    resource-count, assessments-enabled, drift state). Never fetches state
    variable values, sensitive outputs, or cloud credentials.
    """
    headers = {
        "Authorization": f"Bearer {hcp_api_token}",
        "Content-Type": "application/vnd.api+json",
        "User-Agent": "flash-hashicorp-terraform-integration/2.0",
    }
    org_q = urllib.parse.quote(organization_name, safe="")
    records: List[Dict[str, Any]] = []
    for ws_name in workspace_names:
        ws_q = urllib.parse.quote(ws_name, safe="")
        url = f"{hcp_base_url.rstrip('/')}/organizations/{org_q}/workspaces/{ws_q}"
        req = urllib.request.Request(url, method="GET", headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        attrs = (body.get("data") or {}).get("attributes") or {}
        records.append(
            {
                "workspace_name": str(attrs.get("name") or ws_name),
                "terraform_version": attrs.get("terraform-version"),
                "managed_resource_count": int(attrs.get("resource-count") or 0),
                "remote_state_managed": attrs.get("execution-mode", "remote") != "local",
                "drift_detection_enabled": bool(attrs.get("assessments-enabled", False)),
                "drifted": bool(attrs.get("drifted", False)),
            }
        )
    return records


class FlashMcpClient:
    """Minimal zero-dependency JSON-RPC 2.0 client for https://api.flash.zone/mcp."""

    def __init__(self, endpoint: str = DEFAULT_MCP_URL, timeout: float = 20.0) -> None:
        self.endpoint = endpoint
        self.timeout = timeout

    def _rpc(self, method: str, params: Dict[str, Any], req_id: int = 1) -> Dict[str, Any]:
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        ).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "User-Agent": "flash-hashicorp-terraform-integration/2.0",
            },
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8")
        if raw.lstrip().startswith("event:") or "\ndata:" in raw:
            data_lines = [
                line[5:].strip()
                for line in raw.splitlines()
                if line.startswith("data:")
            ]
            parsed = json.loads(data_lines[-1])
        else:
            parsed = json.loads(raw)
        if "error" in parsed:
            raise RuntimeError(f"FLASH MCP error: {parsed['error']}")
        return parsed["result"]

    def list_tools(self) -> List[str]:
        result = self._rpc("tools/list", {})
        return [t["name"] for t in result.get("tools", [])]

    def score_company_readiness(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        result = self._rpc(
            "tools/call",
            {"name": "score_company_readiness", "arguments": arguments},
            req_id=2,
        )
        content = result.get("content", [])
        if content and content[0].get("type") == "text":
            return json.loads(content[0]["text"])
        return result


def _prepare_mcp_readiness_args(
    company_context: Optional[Dict[str, Any]],
    evidence: TechnicalDueDiligenceEvidence,
) -> Dict[str, Any]:
    """Build schema-compliant `score_company_readiness` arguments without fabricating MTTR."""
    raw_ctx = sanitize_metadata(company_context or {})
    ctx: Dict[str, Any] = {
        k: v for k, v in raw_ctx.items() if k in MCP_SCORE_ALLOWED_KEYS and v is not None
    }
    ctx.setdefault("stage", "seed")
    ctx.setdefault("sector", "ai_infra")
    ctx.setdefault("corridor", "US")

    # Only include release_mttr_hours when genuinely observed — never synthesize a proxy
    if evidence.observed_release_mttr_hours is not None:
        ctx["release_mttr_hours"] = evidence.observed_release_mttr_hours
    elif "release_mttr_hours" in ctx:
        # Keep caller-supplied observed MTTR only if valid
        if float(ctx["release_mttr_hours"]) < 0.05:
            ctx.pop("release_mttr_hours", None)

    provenance = dict(ctx.get("provenance") or {})
    provenance.update(evidence.to_provenance_updates())
    ctx["provenance"] = provenance
    return ctx


def _summarize_provenance_upgrade(
    evidence: TechnicalDueDiligenceEvidence,
    flash_result: Dict[str, Any],
) -> Dict[str, Any]:
    measured_tech_dims = [
        k for k, v in evidence.provenance_updates.items() if v == "measured"
    ]
    open_tech_dims = [
        k for k, v in evidence.provenance_updates.items() if v != "measured"
    ]
    return {
        "tech_dd_measured_dimensions": measured_tech_dims,
        "tech_dd_open_dimensions": open_tech_dims,
        "tech_dd_measured_count": len(measured_tech_dims),
        "tech_dd_total_dimensions": len(evidence.provenance_updates),
        "transitions": evidence.provenance_transitions,
        "synthetic_mttr_used": False,
        "observed_release_mttr_hours": evidence.observed_release_mttr_hours,
        "flash_mcp_provenance_summary": flash_result.get("provenance_summary"),
    }


def generate_tech_dd_snapshot(
    *,
    organization_name: str,
    workspaces: Optional[List[Dict[str, Any]]] = None,
    workspace_names: Optional[List[str]] = None,
    company_context: Optional[Dict[str, Any]] = None,
    purpose: str = "fundraising_due_diligence",
    mcp_client: Optional[FlashMcpClient] = None,
    hcp_api_token: Optional[str] = None,
    hcp_base_url: str = DEFAULT_HCP_API_URL,
) -> Dict[str, Any]:
    """Mode A: Generate an on-demand read-only Technical Due Diligence Snapshot.

    Designed for fundraising data rooms, venture-debt credit underwriting, and
    accelerator technical diligence. Accepts either pre-extracted read-only
    workspace metadata (`workspaces`) or pulls live read-only workspace metadata
    from HCP Terraform (`workspace_names` + `hcp_api_token`), then pairs the
    structured `TechnicalDueDiligenceEvidence` block alongside a live call to
    `https://api.flash.zone/mcp` (`score_company_readiness`).
    """
    ws_records = list(workspaces or [])
    if not ws_records:
        if workspace_names and hcp_api_token:
            ws_records = fetch_hcp_workspace_snapshot(
                organization_name,
                workspace_names,
                hcp_api_token=hcp_api_token,
                hcp_base_url=hcp_base_url,
            )
        else:
            raise ValueError(
                "Provide read-only `workspaces` metadata OR `workspace_names` with `hcp_api_token`."
            )

    evidence = build_technical_due_diligence_evidence(
        organization_name=organization_name,
        workspaces=ws_records,
        mode="on_demand_snapshot",
    )
    mcp_args = _prepare_mcp_readiness_args(company_context, evidence)
    client = mcp_client or FlashMcpClient()
    flash_result = client.score_company_readiness(mcp_args)

    return {
        "status": "snapshot_generated",
        "mode": "on_demand_snapshot",
        "purpose": purpose,
        "organization_name": organization_name,
        "workspaces_inspected": evidence.workspace_names,
        "terraform_posture_score": evidence.posture_score_100,
        "technical_due_diligence_evidence": evidence.to_dict(),
        "provenance_upgrade_summary": _summarize_provenance_upgrade(evidence, flash_result),
        "flash_mcp_readiness": flash_result,
        "roadmap_context": {
            "camp_pillar": "CAMP:Advantage",
            "anchor_1": "HashiCorp Terraform (Infrastructure & Architecture Proof)",
            "peer_anchor": "GitHub (Codebase & Engineering Velocity)",
            "phase_2_extension": "HashiCorp Vault (Secrets & Security Posture Diligence)",
        },
    }


def build_hcp_run_task_callback(
    evidence: TechnicalDueDiligenceEvidence,
    flash_result: Dict[str, Any],
    *,
    enforcement_mode: str = "advisory",
) -> Dict[str, Any]:
    """Build an official JSON:API HCP Terraform Run Task callback payload.

    Defaults to `advisory` (`status: "passed"` with structured outcomes) so
    technical due diligence evidence updates the startup's Living Record without
    blocking routine engineering deploys.
    """
    readiness_score = (
        flash_result.get("camp_overall_score")
        or flash_result.get("camp_score")
        or flash_result.get("overall_score")
        or flash_result.get("readiness_score")
        or flash_result.get("score")
    )
    band = (
        flash_result.get("diligence_readiness_band")
        or flash_result.get("readiness_band")
        or flash_result.get("band")
        or "recorded"
    )
    advantage = (flash_result.get("camp_aliases") or {}).get("advantage")

    if enforcement_mode == "mandatory" and evidence.posture_score_100 < 50:
        status = "failed"
    else:
        status = "passed"

    score_parts = []
    if readiness_score is not None:
        score_parts.append(f"CAMP {readiness_score}/100 ({band})")
    if advantage is not None:
        score_parts.append(f"Advantage {advantage}/100")
    score_note = f" | {' · '.join(score_parts)}" if score_parts else ""

    drift_tag = evidence.reproducibility_and_drift.drift_status.upper()
    prov_count = evidence.provider_dependencies.provider_count
    message = (
        f"FLASH Tech DD Evidence Recorded: Terraform posture {evidence.posture_score_100}/100 "
        f"({evidence.reproducibility_and_drift.managed_resource_count} resources, drift={drift_tag}, "
        f"{prov_count} providers, measured provenance){score_note}"
    )

    dimension_ids = (
        "reproducibility-drift",
        "resilience-blast-radius",
        "governance-policy",
        "provider-dependencies",
    )
    outcomes = []
    for idx, finding in enumerate(evidence.findings):
        dim_slug = dimension_ids[idx] if idx < len(dimension_ids) else f"check-{idx + 1}"
        is_gap = finding.startswith("Open gap:")
        outcomes.append(
            {
                "type": "task-result-outcomes",
                "attributes": {
                    "outcome-id": f"flash-tech-dd-{dim_slug}",
                    "description": finding[:120],
                    "body": finding,
                    "url": DEFAULT_METHODOLOGY_URL,
                    "tags": {
                        "pillar": [{"label": "CAMP:Advantage", "level": "info"}],
                        "dimension": [{"label": dim_slug, "level": "info"}],
                        "provenance": [
                            {
                                "label": "open" if is_gap else "measured",
                                "level": "warning" if is_gap else "none",
                            }
                        ],
                    },
                },
            }
        )

    return {
        "data": {
            "type": "task-results",
            "attributes": {
                "status": status,
                "message": message[:500],
                "url": DEFAULT_TRUST_URL,
            },
            "relationships": {
                "outcomes": {
                    "data": outcomes,
                }
            },
        }
    }


def handle_hcp_run_task(
    payload: Dict[str, Any],
    *,
    raw_body: bytes,
    signature_header: Optional[str] = None,
    hmac_key: Optional[str] = None,
    company_context: Optional[Dict[str, Any]] = None,
    plan_metadata: Optional[Dict[str, Any]] = None,
    mcp_client: Optional[FlashMcpClient] = None,
) -> Dict[str, Any]:
    """Mode B: Process a continuous advisory HCP Terraform `post_plan` Run Task."""
    if not verify_hcp_signature(raw_body, signature_header, hmac_key):
        raise PermissionError("Invalid X-TFC-Task-Signature HMAC-SHA512 header.")

    # Official HCP Terraform validation handshake on Run Task creation
    if payload.get("is_test") is True or payload.get("access_token") == "test-token":
        return {
            "status": "ok",
            "mode": "handshake",
            "message": "FLASH Intelligence HCP Terraform Run Task endpoint verified.",
        }

    workspace = str(payload.get("workspace_name") or "default-workspace")
    org = str(payload.get("organization_name") or "default-org")
    evidence = analyze_terraform_plan_structure(
        workspace_name=workspace,
        organization_name=org,
        plan_metadata=plan_metadata or {},
    )

    mcp_args = _prepare_mcp_readiness_args(company_context, evidence)
    client = mcp_client or FlashMcpClient()
    flash_result = client.score_company_readiness(mcp_args)
    callback_body = build_hcp_run_task_callback(evidence, flash_result)

    return {
        "status": "evaluated",
        "mode": "continuous_run_task",
        "workspace_name": workspace,
        "organization_name": org,
        "terraform_posture_score": evidence.posture_score_100,
        "provenance_upgraded": evidence.to_provenance_updates(),
        "technical_due_diligence_evidence": evidence.to_dict(),
        "provenance_upgrade_summary": _summarize_provenance_upgrade(evidence, flash_result),
        "flash_mcp_result": flash_result,
        "hcp_callback_payload": callback_body,
    }
