"""Shared operational service layer powering both the Web Control Plane and CLI.

All core operations — AWS connection management, live resource census & binding,
Terraform lab lifecycle, Attack Studio CRUD, 5-factor variant generation,
campaign execution, Sigma rule management, threshold gates, and log/analytics
queries — pass through this single coherent layer so GUI and CLI maintain 100% parity.
"""

from __future__ import annotations

import configparser
import json
import os
import queue
import shlex
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping

import yaml

from identity_shield import config, settings
from identity_shield.analysis import outcomes
from identity_shield.clouds import connect as cloud_connect
from identity_shield.contracts import VISIBLE_SETS, read_variants, write_json, write_variants
from identity_shield.db.connection import connect
from identity_shield.db.init import ensure_tables, init_db
from identity_shield.detect import dynamic as detect_dynamic
from identity_shield.detect import enhancer as detect_enhancer
from identity_shield.detect import loader as detect_loader
from identity_shield.detect import replay as detect_replay
from identity_shield.lab import census as census_module
from identity_shield.lab import destroy as destroy_module
from identity_shield.proxy import simulator as proxy_simulator
from identity_shield.proxy.server import PROXY_RUNTIME
from identity_shield.lab import doctor as doctor_module
from identity_shield.lab import integration, provision
from identity_shield.lab.aws import GuardedSession, LabSession
from identity_shield.runner import orchestrator
from identity_shield.runner.capabilities import check_technique_capability
from identity_shield.variants.benign import generate_benign, load_benign
from identity_shield.variants.cli import persist as persist_variants
from identity_shield.variants.coverage import build_coverage, render_markdown
from identity_shield.variants.generator import GenerationOptions, generate
from identity_shield.variants.loader import load_catalogue, load_factors, load_techniques

ISO = "%Y-%m-%dT%H:%M:%SZ"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime(ISO)


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    if db_path:
        return Path(db_path).expanduser().resolve()
    return config.resolve_db(os.environ.get("IDENTITY_SHIELD_DB"))


def ensure_database(db_path: Path | None = None) -> Path:
    path = resolve_db_path(db_path)
    if not path.exists():
        init_db(path, drop=False)
    conn = connect(path)
    try:
        ensure_tables(conn)
        t_count = conn.execute("SELECT COUNT(*) FROM technique").fetchone()[0]
        if t_count == 0:
            detect_loader.load_techniques(conn, include_multicloud=True)
        existing_rs = {
            r[0] for r in conn.execute("SELECT ruleset_version FROM ruleset").fetchall()
        }
        for name in detect_replay.load_ruleset_config():
            if not existing_rs or name not in existing_rs:
                try:
                    detect_replay.load_ruleset(conn, name)
                except Exception:
                    continue
        detect_dynamic.ensure_default_dynamic_rules(conn)
    finally:
        conn.close()
    return path


def db_health(db_path: Path | None = None) -> dict[str, Any]:
    path = resolve_db_path(db_path)
    if not path.exists():
        return {
            "exists": False,
            "path": str(path),
            "runs": 0,
            "trials": 0,
            "events": 0,
            "alerts": 0,
            "variants": 0,
            "rulesets": [],
        }
    conn = connect(path)
    try:
        ensure_database(path)
        counts = conn.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM lab_run) AS runs,
                (SELECT COUNT(*) FROM trial) AS trials,
                (SELECT COUNT(*) FROM event) AS events,
                (SELECT COUNT(*) FROM alert) AS alerts,
                (SELECT COUNT(*) FROM variant) AS variants,
                (SELECT COUNT(*) FROM proxy_event) AS proxy_events,
                (SELECT COUNT(*) FROM dynamic_rule) AS dynamic_rules,
                (SELECT COUNT(*) FROM dynamic_alert) AS dynamic_alerts,
                (SELECT COUNT(*) FROM principal_profile) AS principal_profiles
            """
        ).fetchone()
        rulesets = [
            dict(r)
            for r in conn.execute(
                "SELECT ruleset_version, created_at, frozen_at, source, manifest_sha256 "
                "FROM ruleset ORDER BY created_at"
            ).fetchall()
        ]
        runs = [
            dict(r)
            for r in conn.execute(
                "SELECT run_id, started_at, ended_at, aws_account_id, region, "
                "ruleset_version, synthetic, notes FROM lab_run ORDER BY started_at DESC"
            ).fetchall()
        ]
        storage_cfg = settings.get_storage_config()
        return {
            "exists": True,
            "path": str(path),
            "size_bytes": path.stat().st_size if path.exists() else 0,
            "linked_custom_db": bool(storage_cfg.db_path),
            "runs": int(counts["runs"]),
            "trials": int(counts["trials"]),
            "events": int(counts["events"]),
            "alerts": int(counts["alerts"]),
            "variants": int(counts["variants"]),
            "proxy_events": int(counts["proxy_events"]),
            "dynamic_rules": int(counts["dynamic_rules"]),
            "dynamic_alerts": int(counts["dynamic_alerts"]),
            "principal_profiles": int(counts["principal_profiles"]),
            "rulesets": rulesets,
            "run_list": runs,
        }
    finally:
        conn.close()


def reset_database(db_path: Path | None = None) -> dict[str, Any]:
    path = resolve_db_path(db_path)
    init_db(path, drop=True)
    ensure_database(path)
    return db_health(path)


# ---------------------------------------------------------------------------
# AWS Connection & Customer Onboarding
# ---------------------------------------------------------------------------


def list_local_aws_profiles() -> list[str]:
    profiles: list[str] = []
    seen: set[str] = set()
    for fname, strip_prefix in (("~/.aws/credentials", False), ("~/.aws/config", True)):
        p = Path(os.path.expanduser(fname))
        if not p.exists():
            continue
        parser = configparser.ConfigParser()
        try:
            parser.read(p, encoding="utf-8")
        except Exception:
            continue
        for section in parser.sections():
            name = section[8:] if strip_prefix and section.startswith("profile ") else section
            name = name.strip()
            if name and name not in seen:
                seen.add(name)
                profiles.append(name)
        if "default" in parser and "default" not in seen:
            seen.add("default")
            profiles.insert(0, "default")
    return profiles


def _build_boto_session(
    *,
    auth_mode: str,
    region: str,
    profile_name: str = "lab",
    role_arn: str = "",
    external_id: str = "",
    session_name: str = "identity-shield-session",
    access_key: str = "",
    secret_key: str = "",
    session_token: str = "",
):
    import boto3

    if auth_mode == "profile":
        return boto3.Session(profile_name=profile_name or None, region_name=region)
    if auth_mode == "env_default":
        return boto3.Session(region_name=region)
    if auth_mode == "assume_role":
        if not role_arn:
            raise ValueError("Role ARN is required for STS AssumeRole")
        base = boto3.Session(profile_name=profile_name or None, region_name=region)
        return integration.assume_role(
            base,
            role_arn=role_arn,
            external_id=external_id or None,
            session_name=session_name or "identity-shield-session",
        )
    if auth_mode == "in_memory":
        if not access_key or not secret_key:
            raise ValueError("Access Key ID and Secret Access Key are required")
        return boto3.Session(
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            aws_session_token=session_token or None,
            region_name=region,
        )
    raise ValueError(f"Unsupported auth_mode: {auth_mode!r}")


def connect_aws(payload: Mapping[str, Any]) -> dict[str, Any]:
    auth_mode = str(payload.get("auth_mode") or "profile")
    region = str(payload.get("region") or "eu-west-1")
    profile_name = str(payload.get("profile_name") or "")
    role_arn = str(payload.get("role_arn") or "")
    external_id = str(payload.get("external_id") or "")
    session_name = str(payload.get("session_name") or "identity-shield-session")
    scope_val = str(payload.get("scope") or "single_account")
    read_only_mode = bool(payload["read_only_mode"]) if "read_only_mode" in payload else (scope_val == "organization")

    boto_session = _build_boto_session(
        auth_mode=auth_mode,
        region=region,
        profile_name=profile_name,
        role_arn=role_arn,
        external_id=external_id,
        session_name=session_name,
        access_key=str(payload.get("access_key") or ""),
        secret_key=str(payload.get("secret_key") or ""),
        session_token=str(payload.get("session_token") or ""),
    )

    guarded = GuardedSession(boto_session, region_name=region)
    identity = boto_session.client("sts", region_name=region).get_caller_identity()
    account_id = str(identity.get("Account") or "unknown")
    caller_arn = str(identity.get("Arn") or "unknown")

    scope_enum = (
        integration.DeploymentScope.ORGANIZATION
        if scope_val == "organization"
        else integration.DeploymentScope.SINGLE_ACCOUNT
    )
    classification = integration.classify_account(guarded, scope=scope_enum)

    descriptor = settings.ConnectionDescriptor(
        auth_mode=auth_mode,
        profile_name=profile_name,
        role_arn=role_arn,
        external_id=external_id,
        session_name=session_name,
        region=region,
        scope=scope_val,
        read_only_mode=read_only_mode,
    )
    settings.update_connection_descriptor(descriptor.to_dict())
    settings.update_resources({"region": region})

    settings.RUNTIME_SESSION.set_connection(
        descriptor=descriptor,
        boto_session=boto_session,
        classification=classification.to_dict(),
        caller_arn=caller_arn,
        account_id=account_id,
        in_memory_keys={"present": "yes"} if auth_mode == "in_memory" else None,
    )
    return settings.RUNTIME_SESSION.status()


def disconnect_aws() -> dict[str, Any]:
    settings.RUNTIME_SESSION.clear("aws")
    return settings.RUNTIME_SESSION.status()


def list_local_cloud_profiles() -> dict[str, Any]:
    return {
        "aws": list_local_aws_profiles(),
        "gcp": cloud_connect.list_local_gcp_configurations(),
        "azure": cloud_connect.list_local_azure_subscriptions(),
    }


def connect_gcp(payload: Mapping[str, Any]) -> dict[str, Any]:
    verified = cloud_connect.verify_and_connect_gcp(payload)
    desc = settings.update_gcp_connection_descriptor(verified["descriptor"]).to_dict()
    res_updates: dict[str, Any] = {}
    if desc.get("project_id") or (verified.get("identity") or {}).get("project_id"):
        res_updates["gcp_project_id"] = desc.get("project_id") or (verified.get("identity") or {}).get("project_id")
    if desc.get("region"):
        res_updates["gcp_region"] = desc["region"]
    if desc.get("service_account"):
        res_updates["gcp_service_account"] = desc["service_account"]
    if res_updates:
        settings.update_resources(res_updates)
    settings.RUNTIME_SESSION.set_cloud_connection(
        "gcp",
        descriptor=desc,
        identity=verified["identity"],
        material={"access_token": verified["access_token"]},
    )
    return settings.RUNTIME_SESSION.provider_status("gcp")


def disconnect_gcp() -> dict[str, Any]:
    settings.RUNTIME_SESSION.clear("gcp")
    return settings.RUNTIME_SESSION.provider_status("gcp")


def connect_azure(payload: Mapping[str, Any]) -> dict[str, Any]:
    verified = cloud_connect.verify_and_connect_azure(payload)
    desc = settings.update_azure_connection_descriptor(verified["descriptor"]).to_dict()
    res_updates: dict[str, Any] = {}
    if desc.get("subscription_id") or (verified.get("identity") or {}).get("subscription_id"):
        res_updates["azure_subscription_id"] = desc.get("subscription_id") or (verified.get("identity") or {}).get("subscription_id")
    if desc.get("location"):
        res_updates["azure_location"] = desc["location"]
    if desc.get("client_id"):
        res_updates["azure_spn_id"] = desc["client_id"]
    if res_updates:
        settings.update_resources(res_updates)
    settings.RUNTIME_SESSION.set_cloud_connection(
        "azure",
        descriptor=desc,
        identity=verified["identity"],
        material={
            "access_token": verified["access_token"],
            "graph_token": verified.get("graph_token") or "",
        },
    )
    return settings.RUNTIME_SESSION.provider_status("azure")


def disconnect_azure() -> dict[str, Any]:
    settings.RUNTIME_SESSION.clear("azure")
    return settings.RUNTIME_SESSION.provider_status("azure")


def resolve_sessions(region_override: str | None = None) -> tuple[GuardedSession, LabSession, str, str | None]:
    """Return ``(guarded_session, lab_session, region, profile_name)`` honoring active connection."""
    conn_desc = settings.get_connection_descriptor()
    region = region_override or conn_desc.region or "eu-west-1"
    runtime_boto = settings.RUNTIME_SESSION.boto_session()
    if runtime_boto is not None:
        return (
            GuardedSession(runtime_boto, region_name=region),
            LabSession(session=runtime_boto, region_name=region),
            region,
            conn_desc.profile_name if conn_desc.auth_mode == "profile" else None,
        )
    if conn_desc.auth_mode == "assume_role" and conn_desc.role_arn:
        try:
            boto_sess = _build_boto_session(
                auth_mode="assume_role",
                region=region,
                profile_name=conn_desc.profile_name,
                role_arn=conn_desc.role_arn,
                external_id=conn_desc.external_id,
                session_name=conn_desc.session_name,
            )
            return (
                GuardedSession(boto_sess, region_name=region),
                LabSession(session=boto_sess, region_name=region),
                region,
                None,
            )
        except Exception:
            pass
    profile = conn_desc.profile_name or None
    return (
        GuardedSession(region_name=region, profile_name=profile),
        LabSession(region_name=region, profile_name=profile),
        region,
        profile,
    )


def customer_onboarding_templates() -> dict[str, Any]:
    """Read AWS Terraform + GCP/Azure least-privilege onboarding templates for GUI."""
    templates: dict[str, Any] = {}
    for mode in ("single-account", "organization"):
        folder = config.INFRA / "customer" / mode
        files: dict[str, str] = {}
        if folder.exists():
            for file in sorted(folder.iterdir()):
                if file.is_file():
                    files[file.name] = file.read_text(encoding="utf-8")
        templates[mode] = {"cloud": "aws", "path": str(folder), "files": files}
    templates.update(cloud_connect.multicloud_onboarding_templates())
    return templates


# ---------------------------------------------------------------------------
# Lab Doctor, Census & Resource Binding
# ---------------------------------------------------------------------------


def run_lab_doctor(cloud_provider: str = "all") -> dict[str, Any]:
    cp = str(cloud_provider or "all").strip().lower()
    if cp not in {"all", "aws", "gcp", "azure"}:
        cp = "all"
    guarded, _, region, _ = resolve_sessions()
    statuses = settings.RUNTIME_SESSION.all_statuses()
    bound_dict = settings.get_resources().to_dict()

    require_tf = not bool(settings.get_connection_descriptor().read_only_mode)
    aws_rep = doctor_module.run_doctor(session=guarded, region=region, require_terraform=require_tf).to_dict()
    gcp_rep = doctor_module.run_gcp_doctor(connection_status=statuses.get("gcp"), bound=bound_dict).to_dict()
    az_rep = doctor_module.run_azure_doctor(connection_status=statuses.get("azure"), bound=bound_dict).to_dict()
    by_cloud = {"aws": aws_rep, "gcp": gcp_rep, "azure": az_rep}

    if cp in {"aws", "gcp", "azure"}:
        chosen = dict(by_cloud[cp])
        chosen["cloud_provider"] = cp
        chosen["by_cloud"] = by_cloud
        return chosen

    combined_checks = []
    for key in ("aws", "gcp", "azure"):
        for c in by_cloud[key]["checks"]:
            combined_checks.append({**c, "cloud_provider": key, "name": f"[{key.upper()}] {c['name']}"})
    failures = [c for c in combined_checks if c["status"] == "fail"]
    warnings = [c for c in combined_checks if c["status"] == "warn"]
    return {
        "cloud_provider": "all",
        "generated_at": aws_rep["generated_at"],
        "region": aws_rep["region"],
        "ok": len(failures) == 0,
        "failures": len(failures),
        "warnings": len(warnings),
        "checks": combined_checks,
        "by_cloud": by_cloud,
    }


def run_live_resource_probe(cloud_provider: str = "aws") -> dict[str, Any]:
    cp = str(cloud_provider or "aws").strip().lower()
    bound = settings.get_resources()

    if cp == "gcp":
        st = settings.RUNTIME_SESSION.provider_status("gcp")
        mat = settings.RUNTIME_SESSION.get_provider_material("gcp") or {}
        if not st.get("connected") or not mat.get("access_token"):
            return {
                "connected": False,
                "cloud_provider": "gcp",
                "error": "No active GCP session connected. Connect GCP in Connections first.",
                "bound": bound.to_dict(),
            }
        desc = st.get("descriptor") or {}
        ident = st.get("identity") or {}
        proj = str(
            bound.gcp_project_id
            or desc.get("project_id")
            or ident.get("project_id")
            or ((ident.get("projects") or [{}])[0].get("project_id") if ident.get("projects") else "")
            or ""
        )
        census = cloud_connect.collect_gcp_census(
            access_token=str(mat["access_token"]),
            project_id=proj,
        )
        from identity_shield.variants.closed_loop import save_multicloud_inventory

        save_multicloud_inventory(census)
        inv = {
            "buckets": [{"name": str(b), "project": proj, "scope": "project"} for b in (census.get("buckets") or [])],
            "service_accounts": [{"email": str(sa), "display_name": "", "project": proj} for sa in (census.get("service_accounts") or [])],
            "secrets": [{"name": str(s).split("/")[-1], "full_name": str(s), "project": proj} for s in (census.get("secrets") or [])],
            "log_sinks": [],
        }
        return {
            "connected": True,
            "cloud_provider": "gcp",
            "project_id": proj,
            "region": bound.gcp_region or desc.get("region") or "us-central1",
            "generated_at": _utc_now(),
            "census": census,
            "inventory": inv,
            "bound": bound.to_dict(),
        }

    if cp == "azure":
        st = settings.RUNTIME_SESSION.provider_status("azure")
        mat = settings.RUNTIME_SESSION.get_provider_material("azure") or {}
        if not st.get("connected") or not (mat.get("access_token") or mat.get("graph_token")):
            return {
                "connected": False,
                "cloud_provider": "azure",
                "error": "No active Azure / Entra session connected. Connect Azure in Connections first.",
                "bound": bound.to_dict(),
            }
        desc = st.get("descriptor") or {}
        ident = st.get("identity") or {}
        sub_id = str(
            bound.azure_subscription_id
            or desc.get("subscription_id")
            or ident.get("subscription_id")
            or ((ident.get("subscriptions") or [{}])[0].get("subscription_id") if ident.get("subscriptions") else "")
            or ""
        )
        census = cloud_connect.collect_azure_census(
            arm_token=str(mat.get("access_token") or ""),
            subscription_id=sub_id,
            tenant_id=str(desc.get("tenant_id") or ident.get("tenant_id") or ""),
        )
        from identity_shield.variants.closed_loop import save_multicloud_inventory

        save_multicloud_inventory(census)
        subs = list(ident.get("subscriptions") or [])
        if not subs and sub_id:
            subs = [{"subscription_id": sub_id, "display_name": sub_id, "state": "Enabled"}]
        inv = {
            "subscriptions": [{"subscription_id": str(s.get("subscription_id") or ""), "display_name": str(s.get("display_name") or ""), "state": str(s.get("state") or "")} for s in subs if isinstance(s, Mapping)],
            "resource_groups": [{"name": str(rg), "location": bound.azure_location or "eastus"} for rg in (census.get("resource_groups") or [])],
            "key_vaults": [{"name": str(kv), "resource_group": "", "location": bound.azure_location or "eastus"} for kv in (census.get("key_vaults") or [])],
            "storage_accounts": [{"name": str(sa), "resource_group": "", "location": bound.azure_location or "eastus"} for sa in (census.get("storage_accounts") or [])],
            "vms": [{"name": str(vm), "resource_group": "", "location": bound.azure_location or "eastus"} for vm in (census.get("vms") or [])],
            "service_principals": [],
        }
        return {
            "connected": True,
            "cloud_provider": "azure",
            "subscription_id": sub_id,
            "region": bound.azure_location or desc.get("location") or "eastus",
            "generated_at": _utc_now(),
            "census": census,
            "inventory": inv,
            "bound": bound.to_dict(),
        }

    guarded, _, region, _ = resolve_sessions()
    conn_status = settings.RUNTIME_SESSION.status()
    account_id = conn_status.get("account_id") if conn_status.get("connected") else None

    if not guarded.has_credentials():
        return {
            "connected": False,
            "cloud_provider": "aws",
            "error": "No active AWS credentials resolved. Connect via Profile, STS AssumeRole, or Session Keys first.",
            "bound": bound.to_dict(),
            "terraform_outputs": _safe_tf_outputs(),
        }

    census = census_module.collect(guarded, region=region, account_id=account_id, lab_name=bound.lab_name)
    deep = census_module.collect_live_inventory(
        guarded,
        region=region,
        data_bucket=bound.data_bucket,
        data_key=bound.data_key,
    )
    tf_outputs = _safe_tf_outputs()
    return {
        "connected": True,
        "cloud_provider": "aws",
        "account_id": census.account_id,
        "region": census.region,
        "generated_at": census.generated_at,
        "census": census.to_dict(),
        "census_summary": census_module.summarise(census),
        "inventory": deep,
        "bound": bound.to_dict(),
        "terraform_outputs": tf_outputs,
    }


def _safe_tf_outputs() -> dict[str, Any]:
    try:
        if provision.available():
            return provision.outputs()
    except Exception:
        pass
    return {}


def terraform_plan_preview(extra_vars: Mapping[str, Any] | None = None) -> dict[str, Any]:
    if not provision.available():
        return {"ok": False, "error": "Terraform CLI is not installed on PATH"}
    guarded, _, region, profile = resolve_sessions()
    thresholds = settings.get_thresholds()
    bound = settings.get_resources()
    variables = _terraform_variables(region=region, thresholds=thresholds, bound=bound, extra=extra_vars)
    tf_env = provision.aws_env(session=guarded if guarded.has_credentials() else None, profile=profile, region=region)

    init_res = provision.init(env=tf_env)
    if not init_res.ok:
        return {"ok": False, "stage": "init", "returncode": init_res.returncode, "output": init_res.stdout + "\n" + init_res.stderr}
    plan_res = provision.plan(variables=variables, env=tf_env)
    return {
        "ok": plan_res.ok,
        "stage": "plan",
        "returncode": plan_res.returncode,
        "variables": variables,
        "output": plan_res.stdout + ("\n" + plan_res.stderr if plan_res.stderr else ""),
    }


def _terraform_variables(
    *,
    region: str,
    thresholds: settings.ThresholdConfig,
    bound: settings.ResourceBinding,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    variables: dict[str, Any] = {
        "region": region,
        "lab_name": bound.lab_name or "identity-shield",
        "data_bucket_name": bound.data_bucket or "is-lab-crown-jewels",
        "budget_usd": int(thresholds.budget_usd),
        "enable_data_events": "true" if thresholds.enable_data_events else "false",
        "enable_instance": "true" if thresholds.enable_instance else "false",
        "enable_budget": "true" if thresholds.budget_usd > 0 else "false",
        "log_retention_days": int(thresholds.log_retention_days),
    }
    for k, v in (extra or {}).items():
        if v is not None and v != "":
            variables[str(k)] = v
    return variables


# ---------------------------------------------------------------------------
# Attack Catalogue Studio & 5-Factor Variant Engine
# ---------------------------------------------------------------------------


def _sync_variants_for_catalogue(
    db_path: Path,
    *,
    include_benign: bool = True,
    master_seed: int = 2026,
    include_multicloud: bool = True,
) -> dict[str, Any]:
    catalogue = load_catalogue(include_multicloud=include_multicloud)
    result = generate(catalogue, GenerationOptions(master_seed=master_seed))
    variants = list(result.variants)

    out_path = config.VARIANTS_DIR / "variants.jsonl"
    coverage_path = config.VARIANTS_DIR / "coverage.json"
    markdown_path = config.VARIANTS_DIR / "coverage.md"

    write_variants(out_path, variants)
    coverage = build_coverage(catalogue, variants, generation_stats=result.stats)
    write_json(coverage_path, coverage)
    markdown_path.write_text(render_markdown(coverage), encoding="utf-8")

    benign_rows = []
    if include_benign:
        benign_rows = list(generate_benign(catalogue, activities=load_benign()))
        write_variants(config.VARIANTS_DIR / "benign.jsonl", benign_rows)

    conn = connect(db_path)
    try:
        detect_loader.load_techniques(conn, include_multicloud=include_multicloud)
        stale = persist_variants(conn, variants, catalogue, prune=False)
        if benign_rows:
            persist_variants(conn, benign_rows, catalogue, prune=False)
    finally:
        conn.close()

    return {
        "variants_total": len(variants),
        "benign_total": len(benign_rows),
        "totals": result.totals,
        "level_coverage": coverage["level_coverage"],
        "pair_coverage": coverage["pair_coverage"],
        "invalid_variants": coverage["invalid_variants"],
        "stale_removed": stale,
    }


def list_attacks_overview(
    db_path: Path | None = None,
    *,
    cloud_provider: str = "",
) -> dict[str, Any]:
    """Return rich inventory of all attacks (AWS, GCP, Azure, disabled, custom) with rule mapping."""
    path = ensure_database(db_path)
    full_catalogue = load_catalogue(include_disabled=True, include_multicloud=True)
    bound = settings.get_resources()
    thresholds = settings.get_thresholds()
    overrides = settings.load_attack_overrides()
    disabled_set = {t.upper() for t in overrides.get("disabled_techniques") or []}
    statuses = settings.RUNTIME_SESSION.all_statuses()

    gcp_st = statuses.get("gcp") or {}
    az_st = statuses.get("azure") or {}
    aws_st = statuses.get("aws") or {}
    gcp_desc = settings.get_gcp_connection_descriptor()
    az_desc = settings.get_azure_connection_descriptor()
    lab_cfg = {
        **bound.to_dict(),
        "enable_data_events": thresholds.enable_data_events,
        "enable_instance": thresholds.enable_instance,
        "aws_connected": bool(aws_st.get("connected")),
        "gcp_connected": bool(gcp_st.get("connected")),
        "gcp_read_only_mode": bool(gcp_desc.read_only_mode) if gcp_st.get("connected") else False,
        "azure_connected": bool(az_st.get("connected")),
        "azure_read_only_mode": bool(az_desc.read_only_mode) if az_st.get("connected") else False,
    }

    conn = connect(path)
    try:
        rule_rows = conn.execute(
            "SELECT ruleset_version, native_id, title, level, technique_id FROM rule"
        ).fetchall()
        variant_counts = {
            row["technique_id"]: int(row["cnt"])
            for row in conn.execute(
                "SELECT technique_id, COUNT(*) AS cnt FROM variant GROUP BY technique_id"
            ).fetchall()
        }
    finally:
        conn.close()

    rules_by_tech: dict[str, list[dict[str, Any]]] = {}
    for r in rule_rows:
        tid = str(r["technique_id"] or "")
        if tid:
            rules_by_tech.setdefault(tid, []).append(dict(r))

    items = []
    for tech in full_catalogue.techniques:
        enabled = tech.technique_id.upper() not in disabled_set
        cp = str(tech.cloud_provider or "aws").strip().lower()
        cap_live = check_technique_capability(
            tech.technique_id, lab_cfg, synthetic=False, technique=tech
        ).to_dict()
        items.append(
            {
                "technique_id": tech.technique_id,
                "name": tech.name,
                "tactic": tech.tactic,
                "cloud_provider": cp,
                "catalogue_backed": True,
                "executor": tech.executor,
                "executor_ref": tech.executor_ref,
                "event_names": list(tech.event_names),
                "required_actions": list(tech.required_actions),
                "requires_data_events": tech.requires_data_events,
                "excluded_levels": {k: list(v) for k, v in tech.excluded_levels.items()},
                "baseline_levels": dict(tech.baseline_levels),
                "success_check": dict(tech.success_check),
                "api_calls": [dict(c) for c in tech.api_calls],
                "notes": tech.notes,
                "custom": tech.custom,
                "enabled": enabled,
                "live_capability": cap_live,
                "variant_count": variant_counts.get(tech.technique_id, 0),
                "mapped_rules": rules_by_tech.get(tech.technique_id, []),
            }
        )

    cloud_filter = str(cloud_provider or "").strip().lower()
    if cloud_filter and cloud_filter != "all":
        items = [it for it in items if str(it.get("cloud_provider") or "aws").lower() == cloud_filter]

    return {"attacks": items, "factors": _factors_payload()}


def _factors_payload() -> dict[str, Any]:
    factors = load_factors()
    return {
        name: {
            "description": f.description,
            "baseline": f.baseline,
            "levels": list(f.levels),
            "surface": list(f.surface),
        }
        for name, f in factors.items()
    }


def add_custom_attack(payload: Mapping[str, Any], *, db_path: Path | None = None, sync_variants: bool = True) -> dict[str, Any]:
    path = ensure_database(db_path)
    clean = settings.add_or_update_custom_attack(payload)
    # Validate merged catalogue immediately
    try:
        load_catalogue(include_multicloud=True)
    except Exception:
        # Roll back on catalogue validation failure
        settings.remove_attack(clean["technique_id"])
        raise
    sync_info = _sync_variants_for_catalogue(path) if sync_variants else {}
    return {"attack": clean, "variant_sync": sync_info}


def toggle_attack(technique_id: str, enabled: bool, *, db_path: Path | None = None, sync_variants: bool = True) -> dict[str, Any]:
    path = ensure_database(db_path)
    result = settings.set_attack_enabled(technique_id, enabled)
    sync_info = _sync_variants_for_catalogue(path) if sync_variants else {}
    return {**result, "variant_sync": sync_info}


def delete_attack(technique_id: str, *, db_path: Path | None = None, sync_variants: bool = True) -> dict[str, Any]:
    path = ensure_database(db_path)
    result = settings.remove_attack(technique_id)
    sync_info = _sync_variants_for_catalogue(path) if sync_variants else {}
    return {**result, "variant_sync": sync_info}


def generate_all_variants(
    *,
    db_path: Path | None = None,
    master_seed: int = 2026,
    holdout_per_technique: int = 3,
    include_pairwise: bool = True,
    include_multicloud: bool = True,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    catalogue = load_catalogue(include_multicloud=include_multicloud)
    result = generate(
        catalogue,
        GenerationOptions(
            master_seed=master_seed,
            holdout_per_technique=holdout_per_technique,
            include_pairwise=include_pairwise,
        ),
    )
    variants = list(result.variants)
    out_path = config.VARIANTS_DIR / "variants.jsonl"
    coverage_path = config.VARIANTS_DIR / "coverage.json"
    markdown_path = config.VARIANTS_DIR / "coverage.md"

    write_variants(out_path, variants)
    coverage = build_coverage(catalogue, variants, generation_stats=result.stats)
    write_json(coverage_path, coverage)
    markdown_path.write_text(render_markdown(coverage), encoding="utf-8")

    benign_rows = list(generate_benign(catalogue, activities=load_benign()))
    write_variants(config.VARIANTS_DIR / "benign.jsonl", benign_rows)

    conn = connect(path)
    try:
        detect_loader.load_techniques(conn, include_multicloud=include_multicloud)
        stale = persist_variants(conn, variants, catalogue, prune=False)
        persist_variants(conn, benign_rows, catalogue, prune=False)
    finally:
        conn.close()

    return {
        "variants": len(variants),
        "benign": len(benign_rows),
        "totals": result.totals,
        "coverage": coverage,
        "stale_removed": stale,
    }


def get_variants_view(
    *,
    technique_id: str | None = None,
    variant_set: str | None = None,
    cloud_provider: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    catalogue = load_catalogue(include_multicloud=True)
    factors = _factors_payload()
    cov_path = config.VARIANTS_DIR / "coverage.json"
    coverage = json.loads(cov_path.read_text(encoding="utf-8")) if cov_path.exists() else None

    v_path = config.VARIANTS_DIR / "variants.jsonl"
    b_path = config.VARIANTS_DIR / "benign.jsonl"
    rows = []
    if v_path.exists():
        # Never expose sealed holdout details before evaluation
        rows.extend(read_variants(v_path, include_holdout=False))
    if b_path.exists():
        rows.extend(read_variants(b_path, include_holdout=True))

    tech_clouds = {t.technique_id: str(t.cloud_provider or "aws").lower() for t in catalogue.techniques}
    total_count = len(rows)
    if technique_id:
        rows = [v for v in rows if v.technique_id == technique_id]
    if variant_set:
        rows = [v for v in rows if v.variant_set == variant_set]
    cloud_filter = str(cloud_provider or "").strip().lower()
    if cloud_filter and cloud_filter != "all":
        rows = [
            v
            for v in rows
            if tech_clouds.get(v.technique_id, ("gcp" if ".GCP" in v.technique_id else ("azure" if ".AZ" in v.technique_id else "aws")))
            == cloud_filter
        ]

    serialized = []
    for v in rows[:limit]:
        tech = next((t for t in catalogue.techniques if t.technique_id == v.technique_id), None)
        expected_surface = (
            list(catalogue.expected_surface(tech, v.factor_levels))
            if tech is not None and v.variant_set not in {"baseline", "benign"}
            else []
        )
        cp = tech.cloud_provider if tech is not None else ("gcp" if ".GCP" in v.technique_id else ("azure" if ".AZ" in v.technique_id else "aws"))
        serialized.append(
            {
                "variant_id": v.variant_id,
                "technique_id": v.technique_id,
                "cloud_provider": cp,
                "variant_set": v.variant_set,
                "factor_levels": dict(v.factor_levels),
                "expected_surface": expected_surface,
                "seed": v.seed,
                "spec_sha256": v.spec_sha256,
                "notes": v.notes,
            }
        )

    return {
        "total": total_count,
        "filtered": len(rows),
        "factors": factors,
        "coverage": coverage,
        "variants": serialized,
    }


# ---------------------------------------------------------------------------
# Rulesets, Custom Sigma Rules & Threshold Evaluation
# ---------------------------------------------------------------------------


def _infer_rule_cloud(row: Mapping[str, Any]) -> str:
    body = str(row.get("body") or "")
    if body.strip() and row.get("loader") != "python":
        try:
            doc = yaml.safe_load(body)
            if isinstance(doc, Mapping):
                ls = doc.get("logsource")
                if isinstance(ls, Mapping) and ls.get("product"):
                    return str(ls["product"]).strip().lower()
        except Exception:
            pass
    rs = str(row.get("ruleset_version") or "").lower()
    if rs.startswith("gcp"):
        return "gcp"
    if rs.startswith("azure"):
        return "azure"
    tid = str(row.get("technique_id") or "")
    if ".GCP" in tid:
        return "gcp"
    if ".AZ" in tid:
        return "azure"
    return "aws"


def list_rules_view(
    db_path: Path | None = None,
    *,
    cloud_provider: str = "",
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        # Ensure custom-v1 is loaded if custom rules exist
        if "custom-v1" in detect_replay.load_ruleset_config():
            try:
                detect_replay.load_ruleset(conn, "custom-v1")
            except Exception:
                pass
        rulesets = [
            dict(r)
            for r in conn.execute(
                "SELECT ruleset_version, created_at, frozen_at, description, source, manifest_sha256, git_sha "
                "FROM ruleset ORDER BY created_at"
            ).fetchall()
        ]
        rules = []
        cloud_filter = str(cloud_provider or "").strip().lower()
        for r in conn.execute(
            "SELECT rule_id, ruleset_version, native_id, title, level, technique_id, loader, path, body "
            "FROM rule ORDER BY ruleset_version, technique_id, native_id"
        ).fetchall():
            item = dict(r)
            item["cloud_provider"] = _infer_rule_cloud(item)
            if cloud_filter and cloud_filter != "all" and item["cloud_provider"] != cloud_filter:
                continue
            rules.append(item)
        compiles = [
            dict(r)
            for r in conn.execute(
                "SELECT rule_id, ruleset_version, title, status, reason, checked_at FROM rule_compile"
            ).fetchall()
        ]
    finally:
        conn.close()
    return {"rulesets": rulesets, "rules": rules, "compile_status": compiles}


def save_custom_sigma_rule(
    *,
    filename: str,
    yaml_content: str,
    db_path: Path | None = None,
) -> dict[str, Any]:
    from identity_shield.detect.rules import load_sigma_text

    # Validate rule syntax & AST before saving
    parsed_doc = yaml.safe_load(yaml_content)
    if not isinstance(parsed_doc, Mapping) or "detection" not in parsed_doc:
        raise ValueError("Custom rule must be valid Sigma YAML with a 'detection' block")
    rule = load_sigma_text(yaml_content, path=filename)

    safe_name = settings.validate_rule_stem(filename)
    custom_dir = config.DATA / "rules" / "custom"
    custom_dir.mkdir(parents=True, exist_ok=True)
    target = (custom_dir / f"{safe_name}.yml").resolve()
    if not target.is_relative_to(custom_dir.resolve()):
        raise ValueError(f"Unsafe custom rule target path {filename!r}")
    target.write_text(yaml_content, encoding="utf-8")

    path = ensure_database(db_path)
    conn = connect(path)
    try:
        loaded = detect_replay.load_ruleset(conn, "custom-v1")
        stats = detect_replay.run_replay(conn, loaded)
    finally:
        conn.close()

    return {
        "saved_path": str(target),
        "rule_title": rule.title,
        "technique_id": rule.technique_id,
        "replay_stats": stats,
    }


def delete_custom_sigma_rule(native_or_filename: str, *, db_path: Path | None = None) -> dict[str, Any]:
    stem = settings.validate_rule_stem(native_or_filename)
    custom_dir = (config.DATA / "rules" / "custom").resolve()
    deleted = False
    for candidate in (
        custom_dir / Path(native_or_filename).name,
        custom_dir / f"{stem}.yml",
        custom_dir / f"{stem}.yaml",
    ):
        resolved = candidate.resolve()
        if not resolved.is_relative_to(custom_dir):
            raise ValueError(f"Unsafe rule path {native_or_filename!r}")
        if resolved.exists() and resolved.is_file():
            resolved.unlink()
            deleted = True
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        conn.execute(
            "DELETE FROM alert WHERE rule_id IN (SELECT rule_id FROM rule WHERE ruleset_version = 'custom-v1')"
        )
        conn.execute("DELETE FROM rule WHERE ruleset_version = 'custom-v1'")
        conn.execute("DELETE FROM ruleset WHERE ruleset_version = 'custom-v1'")
        conn.commit()
        if "custom-v1" in detect_replay.load_ruleset_config():
            loaded = detect_replay.load_ruleset(conn, "custom-v1")
            detect_replay.run_replay(conn, loaded)
    finally:
        conn.close()
    return {"deleted": deleted}


def replay_rules(ruleset_version: str | None = None, *, db_path: Path | None = None) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    results = {}
    try:
        targets = [ruleset_version] if ruleset_version else list(detect_replay.load_ruleset_config().keys())
        for name in targets:
            loaded = detect_replay.load_ruleset(conn, name)
            results[name] = detect_replay.run_replay(conn, loaded)
    finally:
        conn.close()
    return results


def _describe_rule_fields(rule: Any, event_doc: Mapping[str, Any]) -> dict[str, Any]:
    from identity_shield.detect.rules import get_field

    observed: dict[str, Any] = {}
    for field_path in sorted(getattr(rule, "fields", ()) or ()):
        val = get_field(event_doc, field_path)
        observed[field_path] = val
    return observed


def test_sigma_rule_service(payload: Mapping[str, Any], *, db_path: Path | None = None) -> dict[str, Any]:
    """Evaluate a Sigma rule (by rule_id or custom YAML) against stored SQLite events or a custom event JSON."""
    from identity_shield.detect.rules import RuleError, load_sigma_text

    rule_id = str(payload.get("rule_id") or "").strip()
    custom_yaml = str(payload.get("yaml") or "").strip()
    event_json = payload.get("event_json")
    limit = max(1, min(500, int(payload.get("limit") or 150)))

    path = ensure_database(db_path)
    conn = connect(path)
    try:
        rule_row = None
        if rule_id:
            rule_row = conn.execute(
                "SELECT rule_id, ruleset_version, native_id, title, level, technique_id, body FROM rule WHERE rule_id = ?",
                (rule_id,),
            ).fetchone()
            if not rule_row and not custom_yaml:
                raise KeyError(f"Rule {rule_id!r} not found")

        yaml_text = custom_yaml or str(rule_row["body"] if rule_row else "")
        if not yaml_text:
            raise ValueError("Provide either rule_id or Sigma yaml text to test")
        rule = load_sigma_text(yaml_text, path=rule_id or "interactive-rule-test")
        rule_cloud = str(getattr(rule, "product", "") or "aws").strip().lower()
        if rule_cloud not in {"aws", "gcp", "azure"}:
            rule_cloud = _infer_rule_cloud({"body": yaml_text, "technique_id": rule.technique_id, "native_id": rule.native_id})

        if isinstance(event_json, Mapping):
            doc = dict(event_json)
            ev_cloud = str(doc.get("cloudProvider") or rule_cloud or "aws").strip().lower()
            if not rule.matches_cloud(ev_cloud):
                matched = False
                cloud_ok = False
            else:
                cloud_ok = True
                try:
                    matched = bool(rule.matches(doc))
                except RuleError as exc:
                    raise ValueError(f"Rule evaluation error: {exc}") from exc
            return {
                "mode": "single_event",
                "rule_title": rule.title,
                "cloud_provider": rule_cloud,
                "cloud_match": cloud_ok,
                "matched": matched,
                "observed_fields": _describe_rule_fields(rule, doc),
            }

        ev_rows = conn.execute(
            """
            SELECT event_id, cloud_provider, event_time, event_source, event_name,
                   user_agent, source_ip, user_identity_arn, raw
            FROM event
            ORDER BY CASE WHEN cloud_provider = ? THEN 0 ELSE 1 END, event_time DESC
            LIMIT ?
            """,
            (rule_cloud, limit),
        ).fetchall()

        matched_events: list[dict[str, Any]] = []
        missed_events: list[dict[str, Any]] = []
        tested_same_cloud = 0
        for row in ev_rows:
            ev_cloud = str(row["cloud_provider"] or "aws").lower()
            try:
                doc = json.loads(row["raw"])
            except Exception:
                continue
            same_cloud = ev_cloud == rule_cloud or rule_cloud == "all"
            if same_cloud:
                tested_same_cloud += 1
            if not rule.matches_cloud(ev_cloud):
                continue
            try:
                hit = bool(rule.matches(doc))
            except RuleError:
                hit = False
            brief = {
                "event_id": row["event_id"],
                "cloud_provider": ev_cloud,
                "event_time": row["event_time"],
                "event_source": row["event_source"],
                "event_name": row["event_name"],
                "principal": row["user_identity_arn"] or "-",
                "user_agent": row["user_agent"] or "-",
                "observed_fields": _describe_rule_fields(rule, doc),
            }
            if hit:
                if len(matched_events) < 25:
                    matched_events.append(brief)
            elif len(missed_events) < 15 and same_cloud:
                missed_events.append(brief)

        total_tested = tested_same_cloud or len(ev_rows)
        return {
            "mode": "db_events",
            "rule_id": rule_id or rule.native_id,
            "rule_title": rule.title,
            "cloud_provider": rule_cloud,
            "rule_fields": list(rule.fields),
            "events_scanned": len(ev_rows),
            "cloud_events_tested": tested_same_cloud,
            "matched_count": len(matched_events),
            "missed_count": len(missed_events),
            "match_rate": round((len(matched_events) / total_tested) if total_tested else 0.0, 4),
            "matched_events": matched_events,
            "missed_events": missed_events,
        }
    finally:
        conn.close()


def seed_sandbox_canary_service(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Seed harmless test canary objects in connected cloud sandboxes (e.g. GCP GCS bucket)."""
    cloud = str(payload.get("cloud_provider") or "gcp").strip().lower()
    if cloud != "gcp":
        raise ValueError(f"Canary seeding is implemented for GCP; received {cloud!r}")
    if settings.get_gcp_connection_descriptor().read_only_mode:
        raise RuntimeError(
            "GCP Read-Only SIEM Mode blocks uploading canary test objects. Uncheck Read-Only SIEM Mode in Connections -> GCP on your test project."
        )
    st = settings.RUNTIME_SESSION.provider_status("gcp")
    if not st.get("connected"):
        raise RuntimeError("Connect GCP in Connections first before seeding a test object.")
    mat = settings.RUNTIME_SESSION.get_provider_material("gcp") or {}
    bound = settings.get_resources()
    bucket = str(payload.get("bucket") or bound.gcp_bucket or "").strip()
    obj_name = str(payload.get("object_name") or bound.gcp_object_key or "id-shield-canary.txt").strip() or "id-shield-canary.txt"
    if obj_name == "finance/q4.csv":
        obj_name = "id-shield-canary.txt"
    out = cloud_connect.seed_gcp_canary_object(
        access_token=str(mat.get("access_token") or ""),
        bucket=bucket,
        object_name=obj_name,
    )
    settings.update_resources({"gcp_bucket": bucket, "gcp_object_key": obj_name})
    return out


def run_live_smoke_test_service(payload: Mapping[str, Any], *, db_path: Path | None = None) -> dict[str, Any]:
    """Trigger a safe live read in connected GCP sandbox, pull Cloud Audit Logs, and evaluate rules."""
    cloud = str(payload.get("cloud_provider") or "gcp").strip().lower()
    if cloud != "gcp":
        raise ValueError(f"Live smoke test currently supports GCP; received {cloud!r}")
    st = settings.RUNTIME_SESSION.provider_status("gcp")
    if not st.get("connected"):
        raise RuntimeError("Connect GCP first before running a live smoke test.")
    mat = settings.RUNTIME_SESSION.get_provider_material("gcp") or {}
    token = str(mat.get("access_token") or "")
    bound = settings.get_resources()
    desc = settings.get_gcp_connection_descriptor()
    proj = bound.gcp_project_id or desc.project_id
    if not proj:
        raise ValueError("Bind or connect a GCP Project ID first.")

    hdr = {"Authorization": f"Bearer {token}", "User-Agent": "IdentityShield-SmokeTest/1.0"}
    actions_performed: list[dict[str, Any]] = []
    # Safe read against bound secret or bucket or project metadata
    st_p, _ = cloud_connect.https_json(
        "GET",
        f"https://cloudresourcemanager.googleapis.com/v1/projects/{urllib.parse.quote(proj)}",
        hdr,
        None,
    )
    actions_performed.append({"api": "cloudresourcemanager.projects.get", "status": st_p})
    if bound.gcp_bucket:
        st_b, _ = cloud_connect.https_json(
            "GET",
            f"https://storage.googleapis.com/storage/v1/b/{urllib.parse.quote(bound.gcp_bucket)}/o?maxResults=10",
            hdr,
            None,
        )
        actions_performed.append({"api": f"storage.objects.list({bound.gcp_bucket})", "status": st_b})
    if bound.gcp_secret_name:
        st_s, _ = cloud_connect.https_json(
            "GET",
            f"https://secretmanager.googleapis.com/v1/projects/{urllib.parse.quote(proj)}/secrets/{urllib.parse.quote(bound.gcp_secret_name)}/versions/latest:access",
            hdr,
            None,
        )
        actions_performed.append({"api": f"secretmanager.versions.access({bound.gcp_secret_name})", "status": st_s})

    # Wait briefly for GCP Cloud Logging indexing then pull Audit Logs & evaluate rules
    time.sleep(2)
    pulled = pull_cloud_siem_logs_service(
        {"cloud_provider": "gcp", "hours": 1, "limit": 80, "replay_rules": True},
        db_path=db_path,
    )
    return {
        "cloud_provider": "gcp",
        "project_id": proj,
        "actions_performed": actions_performed,
        "logs_pulled": pulled.get("total_ingested", 0),
        "alerts_summary": pulled.get("replay_stats") or {},
        "dynamic_stats": pulled.get("dynamic_stats") or {},
        "errors": pulled.get("errors") or [],
    }


# ---------------------------------------------------------------------------
# Analytics & Searchable Telemetry / Execution Logs
# ---------------------------------------------------------------------------


def get_analytics_payload(
    *,
    db_path: Path | None = None,
    ruleset: str = "baseline-v1",
    run_id: str | None = None,
    cloud_provider: str = "",
) -> dict[str, Any]:
    path = ensure_database(db_path)
    thresholds = settings.get_thresholds()
    conn = connect(path)
    try:
        # Fallback if requested ruleset isn't loaded yet
        available = [
            r["ruleset_version"]
            for r in conn.execute("SELECT ruleset_version FROM ruleset ORDER BY created_at").fetchall()
        ]
        if ruleset not in available and available:
            ruleset = available[0]

        cloud_filter = str(cloud_provider or "").strip().lower()
        cloud_arg = cloud_filter if cloud_filter in {"aws", "gcp", "azure"} else None
        summary = outcomes.summarise(conn, ruleset, run_id=run_id, cloud_provider=cloud_arg)
        fa = outcomes.false_alarms(conn, ruleset, run_id=run_id)
        lat = outcomes.latency(conn, ruleset, run_id=run_id)
        cloud_ev_counts = {
            str(r["cloud_provider"]): int(r["cnt"])
            for r in conn.execute("SELECT cloud_provider, COUNT(*) AS cnt FROM event GROUP BY cloud_provider").fetchall()
        }
        cloud_breakdown = {
            cp: outcomes.summarise(conn, ruleset, run_id=run_id, cloud_provider=cp).get("overall", {})
            for cp in ("aws", "gcp", "azure")
        }
        compare_target = ruleset if (ruleset in available and ruleset != "baseline-v1") else "improved-v1"
        try:
            paired = outcomes.paired(conn, "baseline-v1", compare_target, run_id=run_id, cloud_provider=cloud_arg)
        except Exception:
            paired = None
        try:
            diff = outcomes.rule_diff(conn, "baseline-v1", compare_target)
        except Exception:
            diff = None

        sql = """
            SELECT t.trial_id, t.run_id, t.variant_id, t.repetition,
                   t.attack_succeeded, t.variant_changed, t.error,
                   t.technique_id, t.technique_name, t.tactic, t.variant_set,
                   t.factor_levels, t.synthetic, t.attack_evidence, t.variant_diff,
                   CASE WHEN EXISTS (
                       SELECT 1 FROM alert a JOIN rule r ON r.rule_id = a.rule_id
                       WHERE a.trial_id = t.trial_id AND r.ruleset_version = ?
                   ) THEN 1 ELSE 0 END AS detected,
                   (SELECT GROUP_CONCAT(DISTINCT r.native_id) FROM alert a JOIN rule r ON r.rule_id = a.rule_id
                     WHERE a.trial_id = t.trial_id AND r.ruleset_version = ?) AS fired_rules
            FROM v_trial_outcome t
            WHERE 1 = 1
        """
        params: list[Any] = [ruleset, ruleset]
        if run_id:
            sql += " AND t.run_id = ?"
            params.append(run_id)
        sql += " ORDER BY t.technique_id, t.variant_set, t.variant_id LIMIT 600"
        trial_rows = []
        for row in conn.execute(sql, tuple(params)).fetchall():
            item = dict(row)
            try:
                item["factor_levels"] = json.loads(item["factor_levels"] or "{}")
            except Exception:
                item["factor_levels"] = {}
            try:
                item["attack_evidence"] = json.loads(item["attack_evidence"] or "{}")
            except Exception:
                item["attack_evidence"] = {}
            item["valid"] = bool(item["attack_succeeded"] == 1 and (item["variant_set"] == "baseline" or item["variant_changed"] == 1))
            trial_rows.append(item)

        reports = sorted(config.LAB_DIR.glob("teardown-*.json"))
        latest_teardown = (
            json.loads(reports[-1].read_text(encoding="utf-8")) if reports else None
        )
    finally:
        conn.close()

    overall = summary.get("overall", {})
    det_rate = overall.get("detection_rate")
    fa_rate = fa.get("rate")
    ingest_p95 = (lat.get("ingest_lag_ms") or {}).get("p95") if lat.get("live") else None

    gates = {
        "detection_rate": {
            "actual": det_rate,
            "threshold": thresholds.min_detection_rate,
            "passed": None if det_rate is None else det_rate >= thresholds.min_detection_rate,
        },
        "false_alarm_rate": {
            "actual": fa_rate,
            "threshold": thresholds.max_false_alarm_rate,
            "passed": None if fa.get("trials", 0) == 0 or fa_rate is None else fa_rate <= thresholds.max_false_alarm_rate,
        },
        "ingest_latency_ms": {
            "actual": ingest_p95,
            "threshold": thresholds.max_ingest_lag_ms,
            "passed": None if ingest_p95 is None else ingest_p95 <= thresholds.max_ingest_lag_ms,
        },
    }

    if cloud_filter and cloud_filter not in {"", "all"}:
        def _tr_cloud(tr: Mapping[str, Any]) -> str:
            tid_u = str(tr.get("technique_id") or "").upper()
            if ".GCP" in tid_u:
                return "gcp"
            if ".AZ" in tid_u:
                return "azure"
            return "aws"

        trial_rows = [tr for tr in trial_rows if _tr_cloud(tr) == cloud_filter]

    return {
        "ruleset": ruleset,
        "compare_target": compare_target,
        "available_rulesets": available,
        "run_id": run_id,
        "cloud_provider": cloud_filter or "all",
        "cloud_event_counts": cloud_ev_counts,
        "cloud_breakdown": cloud_breakdown,
        "summary": summary,
        "false_alarms": fa,
        "latency": lat,
        "paired": paired,
        "rule_diff": diff,
        "trials": trial_rows,
        "gates": gates,
        "latest_teardown": latest_teardown,
    }


def get_logs_view(
    *,
    db_path: Path | None = None,
    search: str = "",
    run_id: str | None = None,
    cloud_provider: str = "",
    alerts_only: bool = False,
    limit: int = 300,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        where = ["1 = 1"]
        params: list[Any] = []
        if run_id:
            where.append("e.trial_id LIKE ?")
            params.append(f"{run_id}|%")
        if cloud_provider and cloud_provider != "all":
            where.append("e.cloud_provider = ?")
            params.append(cloud_provider.lower())
        if search:
            where.append("(e.event_name LIKE ? OR e.event_source LIKE ? OR e.user_agent LIKE ? OR e.user_identity_arn LIKE ? OR e.source_ip LIKE ? OR e.cloud_provider LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like, like, like])
        if alerts_only:
            where.append("EXISTS (SELECT 1 FROM alert a WHERE a.event_id = e.event_id)")

        sql = f"""
            SELECT e.event_id, e.trial_id, e.fixture_key, e.cloud_provider, e.account_scope,
                   e.source_type, e.schema_version, e.event_time, e.received_at,
                   e.event_source, e.event_name, e.aws_region, e.source_ip,
                   e.user_agent, e.user_identity_type, e.user_identity_arn, e.error_code, e.raw,
                   (SELECT GROUP_CONCAT(r.ruleset_version || ':' || r.native_id, ', ')
                      FROM alert a JOIN rule r ON r.rule_id = a.rule_id
                     WHERE a.event_id = e.event_id) AS matched_rules
            FROM event e
            WHERE {' AND '.join(where)}
            ORDER BY e.event_time DESC
            LIMIT ?
        """
        params.append(limit)
        events = []
        for row in conn.execute(sql, tuple(params)).fetchall():
            item = dict(row)
            try:
                raw_obj = json.loads(item["raw"])
            except Exception:
                raw_obj = {}
            item["raw_json"] = raw_obj
            del item["raw"]
            proto = raw_obj.get("protoPayload") if isinstance(raw_obj.get("protoPayload"), Mapping) else {}
            req_params = raw_obj.get("requestParameters") if isinstance(raw_obj.get("requestParameters"), Mapping) else {}
            item["principal"] = str(
                item.get("user_identity_arn")
                or (proto.get("authenticationInfo") or {}).get("principalEmail")
                or (raw_obj.get("userIdentity") or {}).get("arn")
                or raw_obj.get("caller")
                or "-"
            )
            item["resource"] = str(
                raw_obj.get("resource")
                or proto.get("resourceName")
                or raw_obj.get("resourceId")
                or req_params.get("bucketName")
                or req_params.get("userName")
                or req_params.get("roleName")
                or "-"
            )
            item["outcome"] = str(raw_obj.get("outcome") or ("error" if item.get("error_code") else "success"))
            events.append(item)

        trial_logs = [
            dict(r)
            for r in conn.execute(
                """
                SELECT t.trial_id, t.run_id, v.technique_id, v.variant_id, v.variant_set,
                       t.window_start, t.window_end, t.attack_succeeded, t.variant_changed, t.error
                FROM trial t JOIN variant v ON v.variant_id = t.variant_id
                ORDER BY t.window_start DESC LIMIT 200
                """
            ).fetchall()
        ]
    finally:
        conn.close()

    return {
        "events": events,
        "trial_logs": trial_logs,
        "jobs": JOBS.list_jobs(),
    }


# ---------------------------------------------------------------------------
# Background Job & Streaming Execution Engine
# ---------------------------------------------------------------------------


class JobManager:
    """Thread-safe async job runner for streaming Terraform, Variant & Campaign jobs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._queues: dict[str, list[queue.Queue[str | None]]] = {}

    def start_job(self, kind: str, title: str, target_fn) -> str:
        job_id = f"job-{uuid.uuid4().hex[:10]}"
        record = {
            "job_id": job_id,
            "kind": kind,
            "title": title,
            "status": "running",
            "started_at": _utc_now(),
            "finished_at": None,
            "logs": [],
            "progress": {
                "completed": 0,
                "total": 0,
                "succeeded": 0,
                "detected": 0,
                "evaded": 0,
                "failed": 0,
                "detection_rate": 0.0,
            },
            "series": [],
            "result": None,
            "error": None,
        }
        with self._lock:
            self._jobs[job_id] = record
            self._queues[job_id] = []

        def log(line: str) -> None:
            stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
            msg = f"[{stamp}] {line}"
            with self._lock:
                record["logs"].append(msg)
                for q in self._queues.get(job_id, []):
                    q.put({"line": msg})

        def update_progress(
            progress: Mapping[str, Any],
            point: Mapping[str, Any] | None = None,
            line: str | None = None,
        ) -> None:
            msg = None
            if line:
                stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
                msg = f"[{stamp}] {line}"
            prog_copy = dict(progress)
            point_copy = dict(point) if point is not None else None
            with self._lock:
                record["progress"] = prog_copy
                if point_copy is not None:
                    record["series"].append(point_copy)
                    if len(record["series"]) > 400:
                        record["series"] = record["series"][-400:]
                if msg:
                    record["logs"].append(msg)
                evt_payload: dict[str, Any] = {"progress": prog_copy}
                if point_copy is not None:
                    evt_payload["point"] = point_copy
                if msg:
                    evt_payload["line"] = msg
                for q in self._queues.get(job_id, []):
                    q.put(evt_payload)

        log.update_progress = update_progress  # type: ignore[attr-defined]

        def runner() -> None:
            try:
                res = target_fn(log)
                with self._lock:
                    record["status"] = "completed"
                    record["result"] = res
                    record["finished_at"] = _utc_now()
            except Exception as exc:  # noqa: BLE001
                log(f"ERROR: {type(exc).__name__}: {exc}")
                with self._lock:
                    record["status"] = "failed"
                    record["error"] = f"{type(exc).__name__}: {exc}"
                    record["finished_at"] = _utc_now()
            finally:
                with self._lock:
                    for q in self._queues.get(job_id, []):
                        q.put(None)

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        return job_id

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            rec = self._jobs.get(job_id)
            if not rec:
                return None
            out = dict(rec)
            out["progress"] = dict(rec.get("progress") or {})
            out["series"] = list(rec.get("series") or [])
            return out

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "job_id": j["job_id"],
                    "kind": j["kind"],
                    "title": j["title"],
                    "status": j["status"],
                    "started_at": j["started_at"],
                    "finished_at": j["finished_at"],
                    "log_count": len(j["logs"]),
                    "progress": dict(j.get("progress") or {}),
                    "error": j["error"],
                }
                for j in reversed(list(self._jobs.values()))
            ][:30]

    def stream_logs(self, job_id: str) -> Iterator[str]:
        q: queue.Queue[dict[str, Any] | str | None] = queue.Queue()
        with self._lock:
            rec = self._jobs.get(job_id)
            if rec is None:
                yield f"data: {json.dumps({'done': True, 'status': 'unknown'})}\n\n"
                return
            backlog = list(rec["logs"])
            backlog_progress = dict(rec.get("progress") or {})
            backlog_series = list(rec.get("series") or [])
            finished = rec["status"] != "running"
            if not finished:
                self._queues[job_id].append(q)

        for line in backlog:
            yield f"data: {json.dumps({'line': line})}\n\n"
        if backlog_progress.get("total"):
            yield f"data: {json.dumps({'progress': backlog_progress, 'series': backlog_series})}\n\n"
        if finished:
            rec = self.get_job(job_id) or {}
            yield f"data: {json.dumps({'done': True, 'status': rec.get('status'), 'result': rec.get('result'), 'error': rec.get('error'), 'progress': rec.get('progress'), 'series': rec.get('series')})}\n\n"
            return

        try:
            while True:
                item = q.get(timeout=30)
                if item is None:
                    rec = self.get_job(job_id) or {}
                    yield f"data: {json.dumps({'done': True, 'status': rec.get('status'), 'result': rec.get('result'), 'error': rec.get('error'), 'progress': rec.get('progress'), 'series': rec.get('series')})}\n\n"
                    break
                payload = item if isinstance(item, dict) else {"line": str(item)}
                yield f"data: {json.dumps(payload)}\n\n"
        except queue.Empty:
            rec = self.get_job(job_id) or {}
            yield f"data: {json.dumps({'done': rec.get('status') != 'running', 'status': rec.get('status'), 'result': rec.get('result'), 'error': rec.get('error'), 'progress': rec.get('progress'), 'series': rec.get('series')})}\n\n"
        finally:
            with self._lock:
                qs = self._queues.get(job_id, [])
                if q in qs:
                    qs.remove(q)


JOBS = JobManager()


def start_campaign_job(payload: Mapping[str, Any], *, db_path: Path | None = None) -> str:
    path = ensure_database(db_path)
    synthetic = bool(payload.get("synthetic", True))
    sets = list(payload.get("sets") or ["baseline", "ofat", "pairwise"])
    techniques = [str(t).upper() for t in (payload.get("techniques") or []) if str(t).strip()]
    variant_ids = [str(v).strip() for v in (payload.get("variant_ids") or []) if str(v).strip()]
    cloud_filter = str(payload.get("cloud_provider") or "all").strip().lower()
    repetitions = max(1, min(10, int(payload.get("repetitions") or 1)))
    ruleset = str(payload.get("ruleset") or "baseline-v1")
    force = bool(payload.get("force", False))

    if not synthetic:
        implied_clouds: set[str] = set()
        for tid in techniques:
            implied_clouds.add("gcp" if ".GCP" in tid else ("azure" if ".AZ" in tid else "aws"))
        if cloud_filter in {"aws", "gcp", "azure"}:
            implied_clouds.add(cloud_filter)
        if not implied_clouds:
            implied_clouds.add("aws")
        if "aws" in implied_clouds and settings.get_connection_descriptor().read_only_mode:
            raise RuntimeError(
                "Read-Only SIEM Mode is enabled for this AWS connection. Live attack detonation is blocked to "
                "protect your account/organization; use Synthetic Rehearsal or switch to Sandbox Mode only on a disposable test account."
            )
        if "gcp" in implied_clouds and settings.get_gcp_connection_descriptor().read_only_mode:
            raise RuntimeError(
                "Read-Only SIEM Mode is enabled for this GCP connection. Switch off Read-Only SIEM Mode in Connections -> GCP on a disposable test project to run live GCP variants."
            )
        if "azure" in implied_clouds and settings.get_azure_connection_descriptor().read_only_mode:
            raise RuntimeError(
                "Read-Only SIEM Mode is enabled for this Azure connection. Switch off Read-Only SIEM Mode in Connections -> Azure on a disposable test subscription to run live Azure variants."
            )

    mode_label = "Synthetic Rehearsal" if synthetic else "Live Cloud Campaign"
    scope_desc = ", ".join(techniques) if techniques else (f"all {cloud_filter.upper()}" if cloud_filter in {"aws", "gcp", "azure"} else "all active")
    title = f"{mode_label} ({scope_desc})"

    def task(log) -> dict[str, Any]:
        log(f"Starting {mode_label}...")
        catalogue = load_catalogue(include_multicloud=True)
        if not catalogue.techniques:
            raise RuntimeError("No attacks are enabled in the catalogue.")

        target_techs = list(techniques)
        if not target_techs and cloud_filter in {"aws", "gcp", "azure"}:
            target_techs = [t.technique_id for t in catalogue.techniques if str(t.cloud_provider or "aws").lower() == cloud_filter]
            if not target_techs:
                raise RuntimeError(f"No enabled techniques found for cloud={cloud_filter}.")

        # Sync variants cleanly so custom and multi-cloud attacks have variants ready
        sync_res = _sync_variants_for_catalogue(path, include_multicloud=True)
        log(f"Variants synchronized: {sync_res.get('variants_total')} attack, {sync_res.get('benign_total')} benign.")

        from identity_shield.runner.cli import _select

        selected = _select(
            catalogue,
            sets=sets if not variant_ids else ["all", "benign"],
            techniques=target_techs or None,
            include_holdout=bool(variant_ids),
        )
        if variant_ids:
            wanted_vid = set(variant_ids)
            selected = [v for v in selected if v.variant_id in wanted_vid]
        if not selected:
            raise RuntimeError("No variants matched the selected technique/set filters.")
        selected_clouds = {str(catalogue.technique(v.technique_id).cloud_provider or "aws").lower() for v in selected}
        log(f"Selected {len(selected)} variant(s) across {', '.join(sorted(selected_clouds))} x {repetitions} repetition(s).")

        bound = settings.get_resources()
        thresholds = settings.get_thresholds()
        _, lab_session, region, profile = resolve_sessions(bound.region)
        session: Any = None
        account_id = "123456789012"
        sessions_by_cloud: dict[str, Any] = {}
        accounts_by_cloud: dict[str, str] = {}
        regions_by_cloud: dict[str, str] = {}
        if synthetic:
            if selected_clouds == {"gcp"}:
                account_id = bound.gcp_project_id or "is-gcp-lab-project"
                region = bound.gcp_region or "us-central1"
            elif selected_clouds == {"azure"}:
                account_id = bound.azure_subscription_id or "00000000-0000-0000-0000-000000000001"
                region = bound.azure_location or "eastus"
        else:
            if "aws" in selected_clouds:
                if settings.get_connection_descriptor().read_only_mode:
                    raise RuntimeError(
                        "Read-Only SIEM Mode is enabled for this AWS connection. Live attack detonation is blocked to "
                        "protect your account/organization."
                    )
                if not lab_session.has_credentials():
                    raise RuntimeError("No active AWS session found. Connect an AWS account before launching a live AWS campaign.")
                aws_acct = lab_session.account_id()
                sessions_by_cloud["aws"] = lab_session
                accounts_by_cloud["aws"] = aws_acct
                regions_by_cloud["aws"] = region
                session = lab_session
                account_id = aws_acct
                log(f"Live AWS session authenticated -> Account {aws_acct} ({region})")

            if "gcp" in selected_clouds:
                gcp_desc = settings.get_gcp_connection_descriptor()
                if gcp_desc.read_only_mode:
                    raise RuntimeError(
                        "Read-Only SIEM Mode is enabled for GCP. Switch off Read-Only SIEM Mode in Connections -> GCP on a sandbox project to execute live GCP variants."
                    )
                gcp_mat = settings.RUNTIME_SESSION.get_provider_material("gcp") or {}
                if not settings.RUNTIME_SESSION.provider_status("gcp").get("connected") or not gcp_mat.get("access_token"):
                    raise RuntimeError("No active GCP session found. Connect GCP in Connections before launching a Live GCP campaign.")
                gcp_proj = bound.gcp_project_id or gcp_desc.project_id
                gcp_reg = bound.gcp_region or gcp_desc.region or "us-central1"
                sessions_by_cloud["gcp"] = {
                    "access_token": gcp_mat["access_token"],
                    "project_id": gcp_proj,
                    "organization_id": gcp_desc.organization_id,
                    "scope": gcp_desc.scope,
                }
                accounts_by_cloud["gcp"] = gcp_proj
                regions_by_cloud["gcp"] = gcp_reg
                if "aws" not in selected_clouds:
                    session = sessions_by_cloud["gcp"]
                    account_id = gcp_proj
                    region = gcp_reg
                log(f"Live GCP session authenticated -> Project {gcp_proj} ({gcp_reg})")

            if "azure" in selected_clouds:
                az_desc = settings.get_azure_connection_descriptor()
                if az_desc.read_only_mode:
                    raise RuntimeError(
                        "Read-Only SIEM Mode is enabled for Azure. Switch off Read-Only SIEM Mode in Connections -> Azure on a sandbox subscription."
                    )
                az_mat = settings.RUNTIME_SESSION.get_provider_material("azure") or {}
                if not settings.RUNTIME_SESSION.provider_status("azure").get("connected") or not az_mat.get("access_token"):
                    raise RuntimeError("No active Azure session found. Connect Azure in Connections before launching a Live Azure campaign.")
                az_sub = bound.azure_subscription_id or az_desc.subscription_id
                az_loc = bound.azure_location or az_desc.location or "eastus"
                sessions_by_cloud["azure"] = {
                    "access_token": az_mat["access_token"],
                    "graph_token": az_mat.get("graph_token") or "",
                    "subscription_id": az_sub,
                    "tenant_id": az_desc.tenant_id,
                }
                accounts_by_cloud["azure"] = az_sub
                regions_by_cloud["azure"] = az_loc
                if "aws" not in selected_clouds and "gcp" not in selected_clouds:
                    session = sessions_by_cloud["azure"]
                    account_id = az_sub
                    region = az_loc
                log(f"Live Azure session authenticated -> Subscription {az_sub} ({az_loc})")

        tf_outputs = _safe_tf_outputs() if not synthetic else {}
        lab = {
            "queue_url": payload.get("queue_url") or bound.queue_url or tf_outputs.get("queue_url"),
            "trail_name": payload.get("trail_name") or bound.trail_name or tf_outputs.get("trail_name") or "identity-shield-trail",
            "data_bucket": payload.get("data_bucket") or bound.data_bucket or tf_outputs.get("data_bucket_name") or "is-lab-crown-jewels",
            "data_key": payload.get("data_key") or bound.data_key or "finance/q4.csv",
            "instance_id": payload.get("instance_id") or bound.instance_id or tf_outputs.get("instance_id"),
            "test_user_name": payload.get("test_user_name") or bound.test_user_name or "is-test-user",
            "admin_role_name": payload.get("admin_role_name") or bound.admin_role_name or "is-admin-role",
            "gcp_project_id": payload.get("gcp_project_id") or bound.gcp_project_id,
            "gcp_region": payload.get("gcp_region") or bound.gcp_region or "us-central1",
            "gcp_bucket": payload.get("gcp_bucket") or bound.gcp_bucket,
            "gcp_object_key": payload.get("gcp_object_key") or bound.gcp_object_key or "id-shield-canary.txt",
            "gcp_secret_name": payload.get("gcp_secret_name") or bound.gcp_secret_name,
            "gcp_service_account": payload.get("gcp_service_account") or bound.gcp_service_account,
            "gcp_log_sink": payload.get("gcp_log_sink") or bound.gcp_log_sink,
            "gcp_connected": bool(settings.RUNTIME_SESSION.provider_status("gcp").get("connected")),
            "gcp_read_only_mode": bool(settings.get_gcp_connection_descriptor().read_only_mode),
            "azure_subscription_id": payload.get("azure_subscription_id") or bound.azure_subscription_id,
            "azure_location": payload.get("azure_location") or bound.azure_location or "eastus",
            "azure_resource_group": payload.get("azure_resource_group") or bound.azure_resource_group,
            "azure_key_vault": payload.get("azure_key_vault") or bound.azure_key_vault,
            "azure_secret_name": payload.get("azure_secret_name") or bound.azure_secret_name,
            "azure_connected": bool(settings.RUNTIME_SESSION.provider_status("azure").get("connected")),
            "azure_read_only_mode": bool(settings.get_azure_connection_descriptor().read_only_mode),
            "sessions_by_cloud": sessions_by_cloud,
            "accounts_by_cloud": accounts_by_cloud,
            "regions_by_cloud": regions_by_cloud,
            "aws_profile": profile or "lab",
            "ruleset_version": ruleset,
            "enable_data_events": thresholds.enable_data_events,
            "enable_instance": thresholds.enable_instance,
            "allowed_regions": thresholds.allowed_regions,
            "max_delivery_lag_seconds": thresholds.max_delivery_lag_minutes * 60,
        }

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run_id = f"{'sim' if synthetic else 'run'}-{stamp}"
        conn = connect(path)
        try:
            # Load active ruleset once so live progress updates reflect real detections per trial
            live_rules: list[Any] = []
            try:
                live_rules = list(detect_replay.load_ruleset(conn, ruleset).rules)
            except Exception:
                try:
                    fallback_rs = "multicloud-v1" if ("gcp" in selected_clouds or "azure" in selected_clouds) else "baseline-v1"
                    live_rules = list(detect_replay.load_ruleset(conn, fallback_rs).rules)
                except Exception:
                    live_rules = []

            total_planned = len(selected) * repetitions
            live_stats = {
                "completed": 0,
                "total": total_planned,
                "succeeded": 0,
                "detected": 0,
                "evaded": 0,
                "failed": 0,
                "detection_rate": 0.0,
            }
            if hasattr(log, "update_progress"):
                log.update_progress(live_stats, None, f"Executing run_id={run_id} across {len(selected)} variant(s)...")
            else:
                log(f"Executing run_id={run_id} across {len(selected)} variant(s)...")

            def _on_trial(completed_idx, total_cnt, outcome, variant, technique, err_text) -> None:
                tech_cloud = str(getattr(technique, "cloud_provider", "") or "aws").strip().lower()
                matched_live = False
                trial_ok = bool(outcome and outcome.attack_succeeded)
                valid_var = bool(
                    trial_ok
                    and outcome
                    and outcome.events > 0
                    and (variant.variant_set == "baseline" or outcome.variant_changed)
                )
                if trial_ok and outcome and live_rules:
                    ev_rows = conn.execute(
                        "SELECT cloud_provider, raw FROM event WHERE trial_id = ?",
                        (outcome.trial_id,),
                    ).fetchall()
                    for ev_r in ev_rows:
                        try:
                            ev_obj = json.loads(ev_r["raw"])
                        except Exception:
                            continue
                        ev_cp = str(ev_r["cloud_provider"] or tech_cloud).lower()
                        for rule_obj in live_rules:
                            if not rule_obj.matches_cloud(ev_cp):
                                continue
                            try:
                                if rule_obj.matches(ev_obj):
                                    matched_live = True
                                    break
                            except Exception:
                                continue
                        if matched_live:
                            break

                live_stats["completed"] = completed_idx
                live_stats["total"] = total_cnt
                if trial_ok:
                    live_stats["succeeded"] += 1
                else:
                    live_stats["failed"] += 1
                if valid_var and variant.variant_set != "benign":
                    if matched_live:
                        live_stats["detected"] += 1
                    else:
                        live_stats["evaded"] += 1
                denom = live_stats["detected"] + live_stats["evaded"]
                live_stats["detection_rate"] = round((live_stats["detected"] / denom) * 100.0, 1) if denom else 0.0
                status_tag = "benign" if variant.variant_set == "benign" else ("detected" if (valid_var and matched_live) else ("evaded" if valid_var else "failed"))
                point = {
                    "index": completed_idx,
                    "variant_id": variant.variant_id,
                    "technique_id": technique.technique_id,
                    "cloud_provider": tech_cloud,
                    "variant_set": variant.variant_set,
                    "succeeded": trial_ok,
                    "valid": valid_var,
                    "detected": matched_live,
                    "status": status_tag,
                    "detection_rate": live_stats["detection_rate"],
                }
                line_msg = (
                    f"[{completed_idx}/{total_cnt}] {tech_cloud.upper()} {variant.variant_id} -> "
                    f"{status_tag.upper()}" + (f" ({err_text})" if (err_text and status_tag == "failed") else "")
                )
                if hasattr(log, "update_progress"):
                    log.update_progress(live_stats, point, line_msg)

            result = orchestrator.run_campaign(
                conn,
                run_id=run_id,
                variants=selected,
                catalogue=catalogue,
                account_id=account_id,
                region=region,
                repetitions=repetitions,
                synthetic=synthetic,
                session=session,
                lab=lab,
                force=force,
                progress_fn=_on_trial,
            )
            log(f"Campaign complete: trials={result.trials}, attack_succeeded={result.succeeded}, errors={len(result.errors)}")
            for err in result.errors[:10]:
                log(f"  WARN/ERR: {err}")

            log("Replaying detection rulesets against captured events...")
            replay_stats = {}
            for rs_name in detect_replay.load_ruleset_config():
                try:
                    loaded = detect_replay.load_ruleset(conn, rs_name)
                    replay_stats[rs_name] = detect_replay.run_replay(conn, loaded)
                    log(f"  Replay {rs_name}: {replay_stats[rs_name]['alerts']} alerts across {replay_stats[rs_name]['events']} events")
                except Exception as exc:
                    log(f"  Replay {rs_name} skipped: {exc}")

            return {
                "run_id": run_id,
                "synthetic": synthetic,
                "cloud_provider": ",".join(sorted(selected_clouds)),
                "ruleset": ruleset,
                "trials": result.trials,
                "succeeded": result.succeeded,
                "detected": live_stats["detected"],
                "evaded": live_stats["evaded"],
                "detection_rate": live_stats["detection_rate"],
                "errors": result.errors,
                "replay": replay_stats,
            }
        finally:
            conn.close()

    return JOBS.start_job("campaign", title, task)


def start_lab_up_job(extra_vars: Mapping[str, Any] | None = None) -> str:
    if settings.get_connection_descriptor().read_only_mode:
        raise RuntimeError(
            "Read-Only SIEM Mode blocks Terraform Deploy Lab (`lab up`) to protect your account/organization. "
            "Switch to Sandbox Mode in Connections only on a disposable test account."
        )

    def task(log) -> dict[str, Any]:
        if not provision.available():
            raise RuntimeError("Terraform CLI is not installed on PATH.")
        guarded, _, region, profile = resolve_sessions()
        if not guarded.has_credentials():
            raise RuntimeError("No active AWS credentials. Connect an AWS account first.")
        thresholds = settings.get_thresholds()
        bound = settings.get_resources()
        account_id = guarded.account_id()

        variables = _terraform_variables(region=region, thresholds=thresholds, bound=bound, extra=extra_vars)
        tf_env = provision.aws_env(session=guarded, profile=profile, region=region)

        log(f"Initializing Terraform in {provision.workdir()} for AWS account {account_id} ({region})...")
        init_res = provision.init(env=tf_env)
        for line in (init_res.stdout + "\n" + init_res.stderr).splitlines():
            if line.strip():
                log(line)
        if not init_res.ok:
            raise RuntimeError(f"terraform init failed ({init_res.returncode})")

        log(f"Applying lab infrastructure with variables: {json.dumps(variables)}")
        apply_res = provision.apply(variables=variables, env=tf_env)
        for line in (apply_res.stdout + "\n" + apply_res.stderr).splitlines():
            if line.strip():
                log(line)
        if not apply_res.ok:
            raise RuntimeError(f"terraform apply failed ({apply_res.returncode})")

        outputs = provision.outputs()
        log(f"Terraform outputs: {json.dumps(outputs)}")

        # Automatically bind newly created outputs to workspace resources!
        updates: dict[str, Any] = {"region": region}
        if outputs.get("queue_url"):
            updates["queue_url"] = outputs["queue_url"]
        if outputs.get("trail_name"):
            updates["trail_name"] = outputs["trail_name"]
        if outputs.get("data_bucket_name") or outputs.get("data_bucket"):
            updates["data_bucket"] = outputs.get("data_bucket_name") or outputs.get("data_bucket")
        if outputs.get("data_key"):
            updates["data_key"] = outputs["data_key"]
        if outputs.get("instance_id"):
            updates["instance_id"] = outputs["instance_id"]
        if outputs.get("test_user_name"):
            updates["test_user_name"] = outputs["test_user_name"]
        if outputs.get("admin_role_name"):
            updates["admin_role_name"] = outputs["admin_role_name"]
        settings.update_resources(updates)
        log("Auto-bound Terraform outputs into active workspace resource configuration.")

        snap = census_module.collect(guarded, region=region, account_id=account_id, lab_name=bound.lab_name)
        log(f"Post-apply census verified {len(snap.resources)} lab-owned resource(s).")
        return {"outputs": outputs, "census": snap.to_dict()}

    return JOBS.start_job("lab_up", "Provision AWS Lab Infrastructure", task)


def start_lab_down_job(*, check_only: bool = False) -> str:
    if not check_only and settings.get_connection_descriptor().read_only_mode:
        raise RuntimeError(
            "Read-Only SIEM Mode blocks Terraform Destroy Lab (`lab down`) to protect your account/organization."
        )
    title = "Census Check (Check-Only)" if check_only else "Destroy AWS Lab & Verify Zero Residue"

    def task(log) -> dict[str, Any]:
        guarded, _, region, profile = resolve_sessions()
        if not guarded.has_credentials():
            raise RuntimeError("No active AWS credentials. Connect an AWS account first.")
        bound = settings.get_resources()
        log(f"Running pre-teardown census in {region}...")
        report_path = destroy_module.default_report_path(
            f"gui-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}"
        )
        # Note: teardown builds tf_env from guarded session cleanly
        report = destroy_module.teardown(
            guarded,
            region=region,
            lab_name=bound.lab_name,
            report_path=report_path,
            check_only=check_only,
        )
        log(f"Before: {len(report.before)} | After: {len(report.after)} | Residue: {len(report.residue)}")
        log(f"Terraform exit: {report.terraform_exit_code} | Verdict: {'PASS - ZERO RESIDUE' if report.passed else 'FAIL'}")
        for note in report.notes:
            log(f"Note: {note}")
        return {**report.to_dict(), "report_path": str(report_path)}

    return JOBS.start_job("lab_down", title, task)


def execute_cli_command(raw_command: str, *, db_path: Path | None = None) -> dict[str, Any]:
    """Execute an allowed Identity Shield CLI subcommand safely from the Web Console."""
    cleaned = raw_command.strip()
    if len(cleaned) > 512 or "\x00" in cleaned:
        raise ValueError("CLI command too long or contains invalid characters")
    if any(tok in cleaned for tok in (";", "&&", "||", "|", "`", "$(", "\n", "\r")):
        raise ValueError("Shell chaining/control operators are not permitted in Web Console")
    tokens = shlex.split(cleaned)
    if not tokens:
        raise ValueError("Empty command")
    if tokens[0] in ("identity-shield", "identity-shield.exe"):
        tokens = tokens[1:]
    if not tokens:
        tokens = ["--help"]

    subcmd = tokens[0]
    allowed_web_commands = {
        "--help",
        "-h",
        "init",
        "load",
        "replay",
        "compile",
        "variants",
        "lab",
        "runner",
        "analyse",
        "bench",
        "attacks",
        "config",
        "logs",
        "proxy",
        "dynamic",
    }
    if subcmd not in allowed_web_commands:
        raise ValueError(f"Command {subcmd!r} is disabled from Web Console for safety")
    if subcmd == "lab" and len(tokens) > 1 and tokens[1] in {"up", "down", "apply", "destroy"}:
        raise ValueError("Run Terraform lab provisioning/teardown from the Lab Setup UI with explicit confirmation")
    if subcmd == "proxy" and len(tokens) > 1 and tokens[1] == "start":
        raise ValueError("Start the Live Proxy via the Live Proxy UI tab instead of CLI Console")
    if any(t == "--db" or t.startswith("--db=") for t in tokens):
        raise ValueError("Cannot override --db path from Web Console; use Connections -> Database & Archive")

    # Inject active --db only for subcommands whose argparse parser defines --db
    sub_action = tokens[1] if len(tokens) > 1 else ""
    db_subcommands: dict[str, set[str]] = {
        "variants": {"generate", "benign"},
        "runner": {"campaign", "preflight", "collect", "sweep"},
        "analyse": {"summary", "misses", "diff", "report"},
        "attacks": {"list", "show", "add", "enable", "disable", "remove"},
        "config": {"export"},
        "logs": {"events", "ingest", "pull", "trials"},
        "proxy": {"status", "events", "simulate", "clear"},
        "dynamic": {
            "list",
            "enable",
            "disable",
            "add",
            "delete",
            "replay",
            "alerts",
            "profiles",
            "audit",
            "enhance",
            "loop",
            "siem-export",
        },
    }
    inject_db = subcmd in {"init", "load", "replay", "compile"} or (
        subcmd in db_subcommands and sub_action in db_subcommands[subcmd]
    )
    if db_path and "--db" not in tokens and inject_db:
        if not any(flag in tokens for flag in ("-h", "--help")):
            tokens.extend(["--db", str(db_path)])

    env = dict(os.environ)
    if db_path:
        env["IDENTITY_SHIELD_DB"] = str(db_path)
    conn_desc = settings.get_connection_descriptor()
    if conn_desc.region:
        env.setdefault("AWS_REGION", conn_desc.region)
    runtime_boto = settings.RUNTIME_SESSION.boto_session()
    if runtime_boto is not None:
        env.update(provision.aws_env(session=runtime_boto, region=conn_desc.region))
    elif conn_desc.profile_name:
        env.setdefault("AWS_PROFILE", conn_desc.profile_name)

    cmd = [sys.executable, "-m", "identity_shield.cli", *tokens]
    started = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
    elapsed = time.perf_counter() - started
    return {
        "command": "identity-shield " + " ".join(tokens),
        "returncode": proc.returncode,
        "duration_s": round(elapsed, 3),
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


# ---------------------------------------------------------------------------
# Live Security Proxy, Adaptive Rule Enhancement & Dynamic Detection Engine
# ---------------------------------------------------------------------------


def proxy_status(*, db_path: Path | None = None) -> dict[str, Any]:
    path = ensure_database(db_path)
    st = PROXY_RUNTIME.status()
    conn = connect(path)
    try:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_events,
                SUM(CASE WHEN action_taken = 'blocked' THEN 1 ELSE 0 END) AS blocked_events,
                SUM(CASE WHEN action_taken = 'alerted' THEN 1 ELSE 0 END) AS alerted_events,
                SUM(CASE WHEN traffic_kind = 'aws_api' OR cloud_provider = 'aws' THEN 1 ELSE 0 END) AS aws_events,
                SUM(CASE WHEN traffic_kind = 'gcp_api' OR cloud_provider = 'gcp' THEN 1 ELSE 0 END) AS gcp_events,
                SUM(CASE WHEN traffic_kind = 'azure_api' OR cloud_provider = 'azure' THEN 1 ELSE 0 END) AS azure_events,
                SUM(CASE WHEN traffic_kind IN ('http_app', 'cloud_app') THEN 1 ELSE 0 END) AS app_events
            FROM proxy_event
            """
        ).fetchone()
        st["stats"] = {
            "total_events": int(row["total_events"] or 0),
            "blocked_events": int(row["blocked_events"] or 0),
            "alerted_events": int(row["alerted_events"] or 0),
            "aws_events": int(row["aws_events"] or 0),
            "gcp_events": int(row["gcp_events"] or 0),
            "azure_events": int(row["azure_events"] or 0),
            "app_events": int(row["app_events"] or 0),
        }
    finally:
        conn.close()
    return st


def update_proxy_settings(payload: Mapping[str, Any]) -> dict[str, Any]:
    updated = settings.update_proxy_config(payload)
    return {"config": updated.to_dict(), "status": PROXY_RUNTIME.status()}


def start_proxy_server(
    *,
    db_path: Path | None = None,
    host: str | None = None,
    port: int | None = None,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    PROXY_RUNTIME.start(db_path=path, host=host, port=port)
    return proxy_status(db_path=path)


def stop_proxy_server(*, db_path: Path | None = None) -> dict[str, Any]:
    PROXY_RUNTIME.stop()
    return proxy_status(db_path=db_path)


def list_proxy_events(
    *,
    db_path: Path | None = None,
    search: str = "",
    alerts_only: bool = False,
    traffic_kind: str = "",
    cloud_provider: str = "",
    limit: int = 100,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        sql = """
            SELECT proxy_event_id, timestamp, cloud_provider, account_scope,
                   traffic_type, traffic_kind, classification_confidence, classification_reason,
                   mode, action_taken, policy_decision, policy_reason,
                   client_ip, principal, method, target_host, path, service,
                   operation, user_agent, aws_region, params_json, status_code,
                   latency_ms, risk_score, matched_static, matched_dynamic
            FROM proxy_event
            WHERE 1 = 1
        """
        params: list[Any] = []
        if alerts_only:
            sql += " AND action_taken IN ('alerted', 'blocked')"
        if traffic_kind:
            sql += " AND traffic_kind = ?"
            params.append(traffic_kind)
        if cloud_provider and cloud_provider != "all":
            sql += " AND cloud_provider = ?"
            params.append(cloud_provider.lower())
        if search:
            like = f"%{search}%"
            sql += (
                " AND (operation LIKE ? OR service LIKE ? OR principal LIKE ?"
                " OR path LIKE ? OR user_agent LIKE ? OR target_host LIKE ?)"
            )
            params.extend([like] * 6)
        sql += " ORDER BY timestamp DESC, rowid DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        rows = []
        for r in conn.execute(sql, tuple(params)).fetchall():
            item = dict(r)
            item["matched_static"] = json.loads(item["matched_static"] or "[]")
            item["matched_dynamic"] = json.loads(item["matched_dynamic"] or "[]")
            rows.append(item)
        return {"events": rows, "count": len(rows)}
    finally:
        conn.close()


def clear_proxy_events(*, db_path: Path | None = None) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        c1 = conn.execute("DELETE FROM proxy_event").rowcount
        c2 = conn.execute("DELETE FROM dynamic_alert WHERE source = 'proxy'").rowcount
        conn.commit()
        return {"deleted_events": c1, "deleted_alerts": c2}
    finally:
        conn.close()


def simulate_proxy_traffic(
    *,
    db_path: Path | None = None,
    scenario: str = "mixed",
) -> dict[str, Any]:
    path = ensure_database(db_path)
    was_running = PROXY_RUNTIME.is_running()
    status = PROXY_RUNTIME.start(db_path=path, port=0, persist_config=False) if not was_running else PROXY_RUNTIME.status()
    sent = proxy_simulator.send_sample_traffic(
        host=status["host"],
        port=int(status["port"]),
        scenario=scenario,
    )
    return {
        "scenario": scenario,
        "sent_count": len(sent),
        "requests": sent,
        "status": proxy_status(db_path=path),
    }


def audit_ruleset_view(
    *,
    db_path: Path | None = None,
    ruleset_version: str = "baseline-v1",
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        return detect_enhancer.audit_ruleset(conn, ruleset_version=ruleset_version)
    finally:
        conn.close()


def preview_rule_enhancement(rule_id: str, *, db_path: Path | None = None) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        return detect_enhancer.build_enhanced_rule(conn, rule_id)
    finally:
        conn.close()


def apply_enhanced_rule_service(
    *,
    filename: str,
    yaml_content: str,
    target_ruleset: str = "enhanced-v1",
    replay: bool = True,
    db_path: Path | None = None,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        return detect_enhancer.apply_enhanced_rule(
            conn,
            filename=filename,
            yaml_content=yaml_content,
            target_ruleset=target_ruleset,
            replay=replay,
        )
    finally:
        conn.close()


def enhance_ruleset_service(
    *,
    source_ruleset: str = "baseline-v1",
    target_ruleset: str = "enhanced-v1",
    db_path: Path | None = None,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        return detect_enhancer.enhance_entire_ruleset(
            conn,
            source_ruleset=source_ruleset,
            target_ruleset=target_ruleset,
        )
    finally:
        conn.close()


def list_dynamic_rules_view(
    *,
    db_path: Path | None = None,
    enabled_only: bool = False,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        rules = detect_dynamic.list_dynamic_rules(conn, enabled_only=enabled_only)
        return {"rules": rules, "count": len(rules)}
    finally:
        conn.close()


def save_dynamic_rule_service(
    payload: Mapping[str, Any],
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        return detect_dynamic.upsert_dynamic_rule(conn, payload)
    finally:
        conn.close()


def toggle_dynamic_rule_service(
    rule_id: str,
    enabled: bool,
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        return detect_dynamic.toggle_dynamic_rule(conn, rule_id, enabled)
    finally:
        conn.close()


def delete_dynamic_rule_service(
    rule_id: str,
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        return detect_dynamic.delete_dynamic_rule(conn, rule_id)
    finally:
        conn.close()


def list_dynamic_alerts_view(
    *,
    db_path: Path | None = None,
    source: str = "",
    cloud_provider: str = "",
    limit: int = 100,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        sql = """
            SELECT alert_id, rule_id, rule_name, source, ref_id, cloud_provider, account_scope,
                   ruleset_version, timestamp, principal, severity, action_taken, summary, evidence_json
            FROM dynamic_alert
            WHERE 1 = 1
        """
        params: list[Any] = []
        if source:
            sql += " AND source = ?"
            params.append(source)
        if cloud_provider and cloud_provider != "all":
            sql += " AND cloud_provider = ?"
            params.append(cloud_provider.lower())
        sql += " ORDER BY timestamp DESC, rowid DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        rows = []
        for r in conn.execute(sql, tuple(params)).fetchall():
            item = dict(r)
            item["evidence"] = json.loads(item["evidence_json"] or "{}")
            rows.append(item)
        return {"alerts": rows, "count": len(rows)}
    finally:
        conn.close()


def list_principal_profiles_view(
    *,
    db_path: Path | None = None,
    cloud_provider: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        sql = "SELECT * FROM principal_profile WHERE 1 = 1"
        params: list[Any] = []
        if cloud_provider and cloud_provider != "all":
            sql += " AND cloud_provider = ?"
            params.append(cloud_provider.lower())
        sql += " ORDER BY last_seen DESC LIMIT ?"
        params.append(max(1, min(int(limit), 200)))
        rows = []
        for r in conn.execute(sql, tuple(params)).fetchall():
            rows.append(
                {
                    "profile_key": r["profile_key"],
                    "cloud_provider": r["cloud_provider"],
                    "account_scope": r["account_scope"],
                    "principal": r["principal"],
                    "known_user_agents": json.loads(r["known_user_agents"] or "[]"),
                    "known_regions": json.loads(r["known_regions"] or "[]"),
                    "known_services": json.loads(r["known_services"] or "[]"),
                    "known_operations": json.loads(r["known_operations"] or "[]"),
                    "known_hours": json.loads(r["known_hours"] or "[]"),
                    "request_count": int(r["request_count"] or 0),
                    "cold_start_complete": bool(r["cold_start_complete"]) if "cold_start_complete" in r.keys() else int(r["request_count"] or 0) >= 3,
                    "last_seen": r["last_seen"],
                }
            )
        return {"profiles": rows, "count": len(rows)}
    finally:
        conn.close()


def run_dynamic_replay_service(
    *,
    db_path: Path | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    try:
        return detect_dynamic.run_dynamic_replay(conn, run_id=run_id)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Self-Hosted Storage Linking, JSONL Export & Organization S3 Archive
# ---------------------------------------------------------------------------


def get_storage_status(*, db_path: Path | None = None) -> dict[str, Any]:
    return {
        "storage": settings.get_storage_config().to_dict(),
        "db": db_health(db_path),
    }


def update_storage_link(payload: Mapping[str, Any]) -> dict[str, Any]:
    updated = settings.update_storage_config(payload)
    # Re-resolve & initialize newly linked DB when explicit env override isn't pinning it
    target_path = resolve_db_path()
    ensure_database(target_path)
    if PROXY_RUNTIME._db_path is not None and not os.environ.get("IDENTITY_SHIELD_DB"):
        PROXY_RUNTIME._db_path = target_path
    return {
        "storage": updated.to_dict(),
        "db": db_health(target_path),
    }


def export_telemetry_jsonl(
    *,
    db_path: Path | None = None,
    limit: int = 5000,
) -> dict[str, Any]:
    path = ensure_database(db_path)
    conn = connect(path)
    cap = max(1, min(int(limit), 50_000))
    lines: list[str] = []
    try:
        for row in conn.execute(
            "SELECT * FROM proxy_event ORDER BY timestamp DESC, rowid DESC LIMIT ?",
            (cap,),
        ).fetchall():
            rec = dict(row)
            rec["record_type"] = "proxy_event"
            lines.append(json.dumps(rec, sort_keys=True))
        for row in conn.execute(
            "SELECT * FROM dynamic_alert ORDER BY timestamp DESC, rowid DESC LIMIT ?",
            (cap,),
        ).fetchall():
            rec = dict(row)
            rec["record_type"] = "dynamic_alert"
            lines.append(json.dumps(rec, sort_keys=True))
    finally:
        conn.close()
    content = "\n".join(lines) + ("\n" if lines else "")
    return {
        "records": len(lines),
        "db_path": str(path),
        "jsonl": content,
    }


def archive_telemetry_to_s3(
    *,
    db_path: Path | None = None,
    bucket: str | None = None,
    prefix: str | None = None,
) -> dict[str, Any]:
    storage = settings.get_storage_config()
    target_bucket = (bucket or storage.archive_s3_bucket or "").strip()
    if not target_bucket:
        raise ValueError("Archive S3 bucket name is required (set in Storage Settings first)")
    session = settings.RUNTIME_SESSION.boto_session()
    if session is None:
        raise RuntimeError("Connect AWS first before archiving telemetry to your S3 bucket")

    export = export_telemetry_jsonl(db_path=db_path)
    clean_prefix = (prefix if prefix is not None else storage.archive_s3_prefix or "identity-shield-telemetry/").strip()
    if clean_prefix and not clean_prefix.endswith("/"):
        clean_prefix += "/"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    key = f"{clean_prefix}telemetry-{stamp}.jsonl"

    s3 = session.client("s3")
    s3.put_object(
        Bucket=target_bucket,
        Key=key,
        Body=export["jsonl"].encode("utf-8"),
        ContentType="application/x-ndjson",
    )
    return {
        "archived": True,
        "provider": "aws",
        "bucket": target_bucket,
        "key": key,
        "s3_uri": f"s3://{target_bucket}/{key}",
        "records": export["records"],
        "bytes": len(export["jsonl"].encode("utf-8")),
    }


def archive_telemetry_to_cloud(
    payload: Mapping[str, Any],
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    provider = str(payload.get("provider") or "aws").strip().lower()
    if provider == "aws":
        return archive_telemetry_to_s3(
            db_path=db_path,
            bucket=payload.get("bucket") or None,
            prefix=payload.get("prefix") or None,
        )

    storage = settings.get_storage_config()
    export = export_telemetry_jsonl(db_path=db_path)
    clean_prefix = str(payload.get("prefix") or storage.archive_s3_prefix or "identity-shield-telemetry/").strip()
    if clean_prefix and not clean_prefix.endswith("/"):
        clean_prefix += "/"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    obj_name = f"{clean_prefix}telemetry-{stamp}.jsonl"
    content_bytes = export["jsonl"].encode("utf-8")

    if provider == "gcp":
        mat = settings.RUNTIME_SESSION.get_provider_material("gcp") or {}
        token = str(mat.get("access_token") or "")
        if not token:
            raise RuntimeError("Connect GCP first before archiving telemetry to GCS")
        bucket = str(payload.get("bucket") or storage.archive_gcs_bucket or "").strip()
        if not bucket:
            raise ValueError("Archive GCS bucket name is required")
        res = cloud_connect.upload_archive_gcs(access_token=token, bucket=bucket, object_name=obj_name, content=content_bytes)
        return {**res, "records": export["records"], "bytes": len(content_bytes)}

    if provider == "azure":
        mat = settings.RUNTIME_SESSION.get_provider_material("azure") or {}
        token = str(mat.get("access_token") or "")
        if not token:
            raise RuntimeError("Connect Azure first before archiving telemetry to Azure Blob")
        account = str(payload.get("storage_account") or storage.archive_azure_account or "").strip()
        container = str(payload.get("container") or storage.archive_azure_container or "").strip()
        if not account or not container:
            raise ValueError("Azure storage_account and container are required")
        res = cloud_connect.upload_archive_azure_blob(
            arm_or_storage_token=token,
            storage_account=account,
            container=container,
            blob_name=obj_name,
            content=content_bytes,
        )
        return {**res, "records": export["records"], "bytes": len(content_bytes)}

    raise ValueError(f"Unsupported archive cloud provider: {provider!r}")


def external_tools_status_service() -> dict[str, Any]:
    """Return lazy availability status of optional OSS tools plus saved CloudFox inventory summary."""
    from identity_shield.integrations import get_external_tools_status
    from identity_shield.variants.closed_loop import load_cloudfox_inventory

    status = get_external_tools_status()
    cf = load_cloudfox_inventory()
    status["cloudfox_inventory"] = (
        {
            "loaded": True,
            "imported_at": cf.get("imported_at"),
            "total_resources": cf.get("total_resources", 0),
            "counts": cf.get("counts") or {},
            "suggested_bindings": cf.get("suggested_bindings") or {},
        }
        if cf
        else {"loaded": False, "total_resources": 0, "counts": {}, "suggested_bindings": {}}
    )
    return status


def import_cloudfox_service(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Import bounded CloudFox JSON inventory from raw text, structured dict/list, or safe path."""
    from identity_shield.integrations import load_cloudfox_inventory_file, parse_cloudfox_inventory
    from identity_shield.variants.closed_loop import save_cloudfox_inventory

    apply_bindings = bool(payload.get("apply_bindings"))
    if payload.get("path"):
        inventory = load_cloudfox_inventory_file(str(payload["path"]), base_dir=config.ROOT)
    else:
        raw_input = (
            payload.get("json_text")
            if payload.get("json_text") is not None
            else (
                payload.get("raw_json")
                if payload.get("raw_json") is not None
                else (payload.get("inventory") if payload.get("inventory") is not None else payload.get("data"))
            )
        )
        if raw_input is None or (isinstance(raw_input, str) and not raw_input.strip()):
            raise ValueError("Provide CloudFox JSON via json_text, inventory, or path.")
        inventory = parse_cloudfox_inventory(raw_input)

    save_cloudfox_inventory(inventory)
    applied_bindings: dict[str, str] = {}
    if apply_bindings and inventory.get("suggested_bindings"):
        current = settings.get_resources()
        updates = {
            k: str(v)
            for k, v in inventory["suggested_bindings"].items()
            if hasattr(current, k) and v
        }
        if updates:
            settings.update_resources(updates)
            applied_bindings = updates

    return {
        "ok": True,
        "inventory": inventory,
        "applied_bindings": applied_bindings,
    }


def run_cloudfox_recon_service(payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Lazily run CloudFox CLI if installed and store discovered inventory."""
    from identity_shield.integrations import run_cloudfox_recon
    from identity_shield.variants.closed_loop import save_cloudfox_inventory

    opts = payload or {}
    res = run_cloudfox_recon(
        profile=opts.get("profile") or None,
        region=opts.get("region") or None,
    )
    if res.get("ok") and isinstance(res.get("inventory"), dict):
        save_cloudfox_inventory(res["inventory"])
    return res


def run_pacu_recon_service(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Execute an allowlisted read-only Pacu reconnaissance module if installed."""
    from identity_shield.integrations import run_pacu_recon

    module_name = str(payload.get("module") or payload.get("module_name") or "").strip()
    return run_pacu_recon(
        module_name,
        profile=payload.get("profile") or None,
        session_name=str(payload.get("session_name") or "identity_shield_recon"),
        proxy_url=payload.get("proxy_url") or None,
    )


def preview_closed_loop_service(
    *,
    mode: str = "both",
    limit: int = 8,
    cloud_provider: str = "all",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Preview closed-loop candidate attack vectors for the chosen source mode & cloud filter."""
    from identity_shield.variants.closed_loop import (
        load_last_closed_loop_report,
        preview_closed_loop_vectors,
    )

    path = ensure_database(db_path)
    conn = connect(path)
    try:
        res = preview_closed_loop_vectors(conn, mode=mode, limit=limit, cloud_provider=cloud_provider)
    finally:
        conn.close()
    res["last_report"] = load_last_closed_loop_report()
    return res


def run_closed_loop_service(
    *,
    mode: str = "both",
    include_pairwise: bool = False,
    auto_enhance: bool = True,
    limit: int = 6,
    cloud_provider: str = "all",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Run Multi-Cloud Closed-Loop 5-Factor Attack Synthesis -> Detection Replay -> Optional Auto-Hardening."""
    from identity_shield.variants.closed_loop import run_closed_loop

    path = ensure_database(db_path)
    conn = connect(path)
    try:
        report = run_closed_loop(
            conn,
            mode=mode,
            include_pairwise=include_pairwise,
            auto_enhance=auto_enhance,
            limit=limit,
            cloud_provider=cloud_provider,
        )
    finally:
        conn.close()
    return report


def multicloud_status_service(*, db_path: Path | None = None) -> dict[str, Any]:
    """Return provider capability descriptors, event counts by cloud, and multi-cloud techniques."""
    import yaml
    from identity_shield.clouds import list_provider_capabilities

    path = ensure_database(db_path)
    conn = connect(path)
    try:
        ev_counts = {
            row["cloud_provider"]: int(row["cnt"])
            for row in conn.execute(
                "SELECT cloud_provider, COUNT(*) AS cnt FROM event GROUP BY cloud_provider"
            ).fetchall()
        }
        px_counts = {
            row["cloud_provider"]: int(row["cnt"])
            for row in conn.execute(
                "SELECT cloud_provider, COUNT(*) AS cnt FROM proxy_event GROUP BY cloud_provider"
            ).fetchall()
        }
    finally:
        conn.close()

    mc_techs: list[dict[str, Any]] = []
    if config.MULTICLOUD_TECHNIQUES_YAML.is_file():
        doc = yaml.safe_load(config.MULTICLOUD_TECHNIQUES_YAML.read_text(encoding="utf-8")) or {}
        mc_techs = list(doc.get("techniques") or [])

    return {
        "providers": list_provider_capabilities(),
        "event_counts_by_cloud": ev_counts,
        "proxy_counts_by_cloud": px_counts,
        "multicloud_techniques": mc_techs,
    }


def ingest_cloud_logs_service(
    payload: Mapping[str, Any],
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Ingest offline AWS CloudTrail, GCP Cloud Audit, or Azure Activity/Entra JSON logs."""
    from identity_shield.detect.loader import ingest_audit_payload

    cloud_provider = str(payload.get("cloud_provider") or "auto").strip().lower()
    if cloud_provider not in {"auto", "aws", "gcp", "azure"}:
        raise ValueError("cloud_provider must be one of: auto, aws, gcp, azure")

    raw_data: Any = payload.get("events") if payload.get("events") is not None else payload.get("payload")
    if raw_data is None and payload.get("json_text") is not None:
        raw_text = str(payload["json_text"])
        if len(raw_text.encode("utf-8")) > 4 * 1024 * 1024:
            raise ValueError("Log payload exceeds 4 MiB ingestion limit.")
        lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
        try:
            raw_data = json.loads(raw_text)
        except json.JSONDecodeError:
            # Also accept NDJSON lines
            raw_data = [json.loads(ln) for ln in lines]
    if raw_data is None:
        raise ValueError("Provide logs via json_text, events, or payload.")

    path = ensure_database(db_path)
    conn = connect(path)
    try:
        res = ingest_audit_payload(conn, raw_data, cloud_provider=cloud_provider)
    finally:
        conn.close()
    return {"ok": True, **res}


def pull_cloud_siem_logs_service(
    payload: Mapping[str, Any] | None = None,
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Pull live audit telemetry from connected AWS, GCP, and/or Azure accounts and run SIEM replay."""
    req = dict(payload or {})
    target = str(req.get("cloud_provider") or "connected").strip().lower()
    if target not in {"connected", "all", "aws", "gcp", "azure"}:
        raise ValueError("cloud_provider must be one of: connected, all, aws, gcp, azure")
    hours = max(1, min(int(req.get("hours") or 24), 168))
    limit = max(1, min(int(req.get("limit") or 100), 200))
    run_detection = bool(req.get("replay_rules", True))

    statuses = settings.RUNTIME_SESSION.all_statuses()
    if target in {"connected", "all"}:
        targets = [p for p in ("aws", "gcp", "azure") if statuses[p].get("connected")]
        if not targets:
            raise RuntimeError("No cloud provider is connected yet. Connect AWS, GCP, or Azure first.")
    else:
        if not statuses[target].get("connected"):
            raise RuntimeError(f"{target.upper()} is not connected. Connect {target.upper()} in Connections first.")
        targets = [target]

    path = ensure_database(db_path)
    conn = connect(path)
    by_cloud: dict[str, int] = {}
    pulled_raw: dict[str, int] = {}
    errors: list[str] = []
    try:
        for cp in targets:
            try:
                if cp == "aws":
                    boto_sess = settings.RUNTIME_SESSION.boto_session()
                    if boto_sess is None:
                        raise RuntimeError("AWS session missing")
                    region = str((statuses["aws"].get("descriptor") or {}).get("region") or "eu-west-1")
                    ct = boto_sess.client("cloudtrail", region_name=region)
                    start_dt = datetime.now(timezone.utc) - timedelta(hours=hours)
                    kwargs: dict[str, Any] = {"MaxResults": min(limit, 50), "StartTime": start_dt}
                    resp = ct.lookup_events(**kwargs)
                    raw_events = []
                    for item in resp.get("Events") or []:
                        ct_json = item.get("CloudTrailEvent")
                        if ct_json:
                            ev = json.loads(ct_json)
                            ev.setdefault("cloudProvider", "aws")
                            raw_events.append(ev)
                    pulled_raw["aws"] = len(raw_events)
                    if raw_events:
                        ing = detect_loader.ingest_audit_payload(conn, raw_events, cloud_provider="aws")
                        by_cloud["aws"] = int(ing.get("ingested") or 0)
                    else:
                        by_cloud["aws"] = 0
                elif cp == "gcp":
                    mat = settings.RUNTIME_SESSION.get_provider_material("gcp") or {}
                    desc = statuses["gcp"].get("descriptor") or {}
                    events = cloud_connect.pull_gcp_audit_logs(
                        access_token=str(mat.get("access_token") or ""),
                        project_id=str(desc.get("project_id") or ""),
                        organization_id=str(desc.get("organization_id") or ""),
                        scope=str(desc.get("scope") or "single_project"),
                        hours=hours,
                        limit=limit,
                    )
                    pulled_raw["gcp"] = len(events)
                    if events:
                        ing = detect_loader.ingest_audit_payload(conn, events, cloud_provider="gcp")
                        by_cloud["gcp"] = int(ing.get("ingested") or 0)
                    else:
                        by_cloud["gcp"] = 0
                elif cp == "azure":
                    mat = settings.RUNTIME_SESSION.get_provider_material("azure") or {}
                    desc = statuses["azure"].get("descriptor") or {}
                    ident = statuses["azure"].get("identity") or {}
                    sub_ids = [str(s.get("subscription_id")) for s in (ident.get("subscriptions") or []) if s.get("subscription_id")]
                    events = cloud_connect.pull_azure_siem_logs(
                        arm_token=str(mat.get("access_token") or ""),
                        graph_token=str(mat.get("graph_token") or ""),
                        subscription_id=str(desc.get("subscription_id") or ""),
                        subscription_ids=sub_ids if desc.get("scope") == "organization" else None,
                        hours=hours,
                        limit=limit,
                    )
                    pulled_raw["azure"] = len(events)
                    if events:
                        ing = detect_loader.ingest_audit_payload(conn, events, cloud_provider="azure")
                        by_cloud["azure"] = int(ing.get("ingested") or 0)
                    else:
                        by_cloud["azure"] = 0
            except Exception as exc:
                errors.append(f"{cp}: {exc}")

        replay_stats: dict[str, Any] = {}
        dynamic_stats: dict[str, Any] = {}
        if run_detection and sum(by_cloud.values()) > 0:
            avail = detect_replay.load_ruleset_config()
            for rs_name in ("multicloud-v1", "enhanced-v1", "custom-v1"):
                if rs_name in avail:
                    loaded = detect_replay.load_ruleset(conn, rs_name)
                    rep = detect_replay.run_replay(conn, loaded)
                    replay_stats[rs_name] = int(rep.get("alerts") or 0)
            dynamic_stats = detect_dynamic.run_dynamic_replay(conn)
    finally:
        conn.close()

    return {
        "ok": True,
        "clouds_queried": targets,
        "pulled_raw": pulled_raw,
        "ingested_by_cloud": by_cloud,
        "total_ingested": sum(by_cloud.values()),
        "replay_stats": replay_stats,
        "dynamic_stats": dynamic_stats,
        "errors": errors,
    }


def run_multicloud_census_service(cloud_provider: str = "connected") -> dict[str, Any]:
    """Run live read-only asset census for connected AWS, GCP, and/or Azure accounts/organizations."""
    from identity_shield.variants.closed_loop import save_multicloud_inventory

    target = str(cloud_provider or "connected").strip().lower()
    statuses = settings.RUNTIME_SESSION.all_statuses()
    if target in {"connected", "all"}:
        targets = [p for p in ("aws", "gcp", "azure") if statuses[p].get("connected")]
    else:
        if target not in {"aws", "gcp", "azure"}:
            raise ValueError("cloud_provider must be one of: connected, all, aws, gcp, azure")
        if not statuses[target].get("connected"):
            raise RuntimeError(f"{target.upper()} is not connected yet.")
        targets = [target]

    if not targets:
        return {"connected": False, "clouds": {}, "error": "Connect at least one cloud provider (AWS, GCP, or Azure) first."}

    results: dict[str, Any] = {}
    for cp in targets:
        if cp == "aws":
            results["aws"] = run_live_resource_probe()
        elif cp == "gcp":
            mat = settings.RUNTIME_SESSION.get_provider_material("gcp") or {}
            desc = statuses["gcp"].get("descriptor") or {}
            ident = statuses["gcp"].get("identity") or {}
            proj = str(desc.get("project_id") or "")
            if not proj and ident.get("projects"):
                proj = str(ident["projects"][0].get("project_id") or "")
            inv = cloud_connect.collect_gcp_census(access_token=str(mat.get("access_token") or ""), project_id=proj)
            save_multicloud_inventory(inv)
            results["gcp"] = inv
        elif cp == "azure":
            mat = settings.RUNTIME_SESSION.get_provider_material("azure") or {}
            desc = statuses["azure"].get("descriptor") or {}
            sub = str(desc.get("subscription_id") or "")
            inv = cloud_connect.collect_azure_census(
                arm_token=str(mat.get("access_token") or ""),
                subscription_id=sub,
                tenant_id=str(desc.get("tenant_id") or ""),
            )
            save_multicloud_inventory(inv)
            results["azure"] = inv

    return {"connected": True, "clouds": results}


def import_scoutsuite_service(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Import bounded AWS/GCP/Azure ScoutSuite or multi-cloud resource JSON."""
    from identity_shield.variants.closed_loop import import_scoutsuite_json

    raw_input = (
        payload.get("json_text")
        if payload.get("json_text") is not None
        else (payload.get("inventory") if payload.get("inventory") is not None else payload.get("data"))
    )
    if raw_input is None or (isinstance(raw_input, str) and not raw_input.strip()):
        raise ValueError("Provide ScoutSuite/recon JSON via json_text or inventory.")
    return import_scoutsuite_json(raw_input)


def export_siem_rule_service(
    payload: Mapping[str, Any],
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Export either inline Sigma YAML or a stored rule_id/native_id to SIEM query format."""
    from identity_shield.detect.rules import load_sigma_text
    from identity_shield.detect.siem_export import export_rule_to_siem, export_sigma_yaml_to_siem

    target = str(payload.get("target") or "aws_cloudwatch").strip().lower()
    if payload.get("yaml_content"):
        return export_sigma_yaml_to_siem(str(payload["yaml_content"]), target)

    rule_ref = str(payload.get("rule_id") or payload.get("native_id") or "").strip()
    ruleset = str(payload.get("ruleset_version") or "").strip()
    if not rule_ref:
        raise ValueError("Provide either yaml_content or rule_id to export.")

    path = ensure_database(db_path)
    conn = connect(path)
    try:
        if ruleset and ruleset in detect_replay.load_ruleset_config():
            try:
                detect_replay.load_ruleset(conn, ruleset)
            except Exception:
                pass
        row = conn.execute(
            """
            SELECT rule_id, native_id, title, level, technique_id, loader, path, body
            FROM rule
            WHERE (rule_id = ? OR native_id = ?)
              AND (? = '' OR ruleset_version = ?)
            LIMIT 1
            """,
            (rule_ref, rule_ref, ruleset, ruleset),
        ).fetchone()
    finally:
        conn.close()

    if not row:
        raise KeyError(f"Rule {rule_ref!r} not found in database.")
    if row["loader"] == "python":
        from identity_shield.detect.rules import Rule

        py_rule = Rule(
            native_id=row["native_id"],
            title=row["title"] or row["native_id"],
            level=row["level"] or "medium",
            technique_id=row["technique_id"],
            loader="python",
            body=row["body"],
        )
        return export_rule_to_siem(py_rule, target)
    return export_rule_to_siem(load_sigma_text(row["body"], path=row["path"]), target)


def _svg_horizontal_bars(title: str, items: list[tuple[str, float, str, str]]) -> str:
    """Render a crisp standalone inline SVG bar chart for printable HTML reports."""
    if not items:
        return f"<div class='empty'>No data for {title}.</div>"
    bar_h = 26
    pad_top = 12
    label_w = 185
    chart_w = 420
    val_w = 95
    height = pad_top + len(items) * (bar_h + 8) + 12
    rows_svg: list[str] = []
    for idx, (label, ratio, color, meta) in enumerate(items[:24]):
        y = pad_top + idx * (bar_h + 8)
        clamped = max(0.0, min(1.0, float(ratio)))
        fill_w = round(clamped * chart_w, 1)
        safe_label = (
            str(label)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        safe_meta = (
            str(meta)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        rows_svg.append(
            f"<text x='4' y='{y + 17}' font-size='12' font-family='Segoe UI,Arial,sans-serif' fill='#1f2328'>{safe_label[:26]}</text>"
            f"<rect x='{label_w}' y='{y + 3}' width='{chart_w}' height='18' rx='4' fill='#eef1f4'/>"
            f"<rect x='{label_w}' y='{y + 3}' width='{fill_w}' height='18' rx='4' fill='{color}'/>"
            f"<text x='{label_w + chart_w + 10}' y='{y + 16}' font-size='11.5' font-family='Consolas,monospace' fill='#1f2328'>{safe_meta}</text>"
        )
    total_w = label_w + chart_w + val_w + 10
    return (
        f"<svg viewBox='0 0 {total_w} {height}' width='100%' style='max-width:{total_w}px;height:auto'>"
        + "".join(rows_svg)
        + "</svg>"
    )


def build_outcome_report_service(
    *,
    db_path: Path | None = None,
    run_id: str | None = None,
    ruleset: str = "baseline-v1",
    improved: str = "improved-v1",
    cloud_provider: str = "",
) -> dict[str, Any]:
    """Generate a complete presentation-ready Attack Outcomes Report (JSON, Markdown, and Printable HTML)."""
    from html import escape as _hesc
    from identity_shield.analysis import report as report_module

    path = ensure_database(db_path)
    catalogue = load_catalogue(include_multicloud=True)
    cloud_filter = str(cloud_provider or "").strip().lower()
    cloud_arg = cloud_filter if cloud_filter in {"aws", "gcp", "azure"} else None

    conn = connect(path)
    try:
        available = [
            r["ruleset_version"]
            for r in conn.execute("SELECT ruleset_version FROM ruleset ORDER BY created_at").fetchall()
        ]
        if ruleset not in available and available:
            ruleset = available[0]
        if improved not in available:
            improved = "enhanced-v1" if "enhanced-v1" in available else (available[-1] if available else improved)

        bundle = report_module.build(
            conn,
            catalogue,
            ruleset=ruleset,
            improved=improved,
            run_id=run_id,
            include_holdout=False,
        )
        scoped_summary = outcomes.summarise(conn, ruleset, run_id=run_id, cloud_provider=cloud_arg)
        scoped_trials = outcomes.trial_rows(conn, ruleset, run_id=run_id, cloud_provider=cloud_arg)
        scoped_paired = None
        if improved and improved != ruleset:
            try:
                scoped_paired = outcomes.paired(
                    conn, ruleset, improved, run_id=run_id, cloud_provider=cloud_arg
                )
            except Exception:
                scoped_paired = None
    finally:
        conn.close()

    overall = scoped_summary.get("overall") or {}
    techs = scoped_summary.get("techniques") or {}
    factor_levels = scoped_summary.get("factor_levels") or {}
    prov = scoped_summary.get("provenance") or {}
    fa = (bundle.get("false_alarms") or {}).get("baseline") or {}

    tech_items = [
        (
            tid,
            float(row.get("detection_rate") or 0.0),
            "#262626" if float(row.get("detection_rate") or 0.0) >= 0.8 else "#cf222e",
            f"{row.get('detected', 0)}/{row.get('valid', 0)} ({float(row.get('detection_rate') or 0.0):.1%})",
        )
        for tid, row in sorted(techs.items())
    ]
    factor_items = []
    for f_name, lvls in sorted(factor_levels.items()):
        for lvl_name, entry in sorted(lvls.items()):
            ev_r = float(entry.get("evasion_rate") or 0.0)
            factor_items.append(
                (
                    f"{f_name}: {lvl_name}",
                    ev_r,
                    "#9a6700" if ev_r >= 0.2 else "#1f2328",
                    f"{ev_r:.1%} ({entry.get('n', 0) - entry.get('detected', 0)}/{entry.get('n', 0)} missed)",
                )
            )
    factor_items.sort(key=lambda it: it[1], reverse=True)

    trials_rows_html = "".join(
        f"<tr>"
        f"<td><code>{_hesc(str(t.get('cloud_provider', 'aws')).upper())}</code></td>"
        f"<td><code>{_hesc(str(t.get('technique_id') or ''))}</code></td>"
        f"<td><code>{_hesc(str(t.get('variant_id') or ''))}</code></td>"
        f"<td>{_hesc(str(t.get('variant_set') or ''))}</td>"
        f"<td>{'PASS' if t.get('attack_succeeded') == 1 else 'FAIL'}</td>"
        f"<td>{'Valid' if t.get('valid') else 'Invalid'}</td>"
        f"<td><strong>{'Detected' if t.get('detected') else 'Evaded'}</strong></td>"
        f"<td><code>{_hesc(json.dumps(t.get('factor_levels') or {}))}</code></td>"
        f"</tr>"
        for t in scoped_trials[:250]
    )

    paired_html = ""
    if scoped_paired and scoped_paired.get("pairs"):
        paired_html = (
            f"<h2>Baseline vs Improved Comparison ({_hesc(ruleset)} vs {_hesc(improved)})</h2>"
            f"<div class='kpis'>"
            f"<div class='kpi'><span>Paired Trials</span><strong>{scoped_paired['pairs']}</strong></div>"
            f"<div class='kpi'><span>{_hesc(ruleset)} Rate</span><strong>{scoped_paired['baseline_detection_rate']:.1%}</strong></div>"
            f"<div class='kpi'><span>{_hesc(improved)} Rate</span><strong>{scoped_paired['improved_detection_rate']:.1%}</strong></div>"
            f"<div class='kpi'><span>Delta (McNemar p={scoped_paired['mcnemar']['p_value']:.3g})</span><strong>{scoped_paired['delta']:+.1%}</strong></div>"
            f"</div>"
        )

    scope_label = f"{cloud_arg.upper()} · " if cloud_arg else "All Clouds · "
    html_report = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Identity Shield Attack Outcomes Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; color: #181818; background: #fff; margin: 20px clamp(16px, 1.5vw, 28px); line-height: 1.5; }}
  h1, h2 {{ border-bottom: 1px solid #dedede; padding-bottom: 6px; font-weight: 600; }}
  h1 {{ font-size: 22px; }}
  h2 {{ font-size: 17px; margin: 20px 0 8px; }}
  .charts {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; }}
  .report-table {{ overflow-x: auto; }}
  .meta {{ color: #59636e; font-size: 13px; margin-bottom: 18px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }}
  .kpi {{ border: 1px solid #d6d6d6; border-radius: 6px; padding: 12px 14px; background: #f7f7f7; }}
  .kpi span {{ display: block; font-size: 12px; color: #59636e; }}
  .kpi strong {{ font-size: 22px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 10px; }}
  th, td {{ border: 1px solid #d6d6d6; padding: 6px 8px; text-align: left; }}
  th {{ background: #f7f7f7; }}
  code {{ font-family: Consolas, monospace; font-size: 11.5px; }}
  @media (max-width: 680px) {{ .charts {{ grid-template-columns: 1fr; gap: 0; }} .kpis {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
  @media print {{ body {{ margin: 0; }} .report-table {{ overflow: visible; }} }}
</style>
</head>
<body>
  <h1>Identity Shield — Attack &amp; Detection Outcomes Report</h1>
  <div class="meta">Scope: {_hesc(scope_label)}Run: {_hesc(run_id or 'All Runs')} · Ruleset: {_hesc(ruleset)} · Generated: {_hesc(str(bundle.get('generated_at') or _utc_now()))}</div>
  <div class="kpis">
    <div class="kpi"><span>Detection Rate</span><strong>{float(overall.get('detection_rate') or 0.0):.1%}</strong></div>
    <div class="kpi"><span>Evasion Rate</span><strong>{float(overall.get('evasion_rate') or 0.0):.1%}</strong></div>
    <div class="kpi"><span>Valid / Executed Trials</span><strong>{overall.get('valid', 0)} / {overall.get('attempted', 0)}</strong></div>
    <div class="kpi"><span>Live vs Synthetic</span><strong>{prov.get('live_trials', 0)} live / {prov.get('synthetic_trials', 0)} synth</strong></div>
  </div>
  <div class="charts"><section><h2>Detection Rate by Technique</h2>
  {_svg_horizontal_bars("Techniques", tech_items)}
  </section><section><h2>Highest Evasion Factors</h2>
  {_svg_horizontal_bars("Factor Evasion", factor_items[:16])}
  </section></div>
  {paired_html}
  <h2>False Alarms (Benign Baseline)</h2>
  <p>Evaluated {fa.get('trials', 0)} benign trials: {fa.get('alerted', 0)} false alerts ({float(fa.get('rate') or 0.0):.1%}).</p>
  <h2>Trial-by-Trial Variant Outcomes ({min(len(scoped_trials), 250)} shown)</h2>
  <div class="report-table"><table>
    <thead><tr><th>Cloud</th><th>Technique</th><th>Variant ID</th><th>Set</th><th>Attack</th><th>Validity</th><th>Outcome</th><th>Factor Levels</th></tr></thead>
    <tbody>{trials_rows_html or "<tr><td colspan='8'>No trial outcomes found.</td></tr>"}</tbody>
  </table></div>
</body>
</html>"""

    # Append cloud-scoped summary line to markdown when filtering by cloud or run
    md_text = str(bundle.get("markdown") or "")
    if cloud_arg:
        header_note = (
            f"\n> Scoped summary (`cloud={cloud_arg.upper()}`): "
            f"Valid={overall.get('valid', 0)}, Detected={overall.get('detected', 0)} "
            f"({float(overall.get('detection_rate') or 0.0):.1%}), "
            f"Evaded={overall.get('evaded', 0)} ({float(overall.get('evasion_rate') or 0.0):.1%}).\n"
        )
        md_text = md_text + header_note

    return {
        "generated_at": bundle.get("generated_at"),
        "run_id": run_id,
        "ruleset": ruleset,
        "improved": improved,
        "cloud_provider": cloud_arg or "all",
        "summary": scoped_summary,
        "paired": scoped_paired,
        "false_alarms": bundle.get("false_alarms"),
        "latency": bundle.get("latency"),
        "trials": scoped_trials[:250],
        "markdown": md_text,
        "html": html_report,
    }


def _probe_record_from_spec(
    *,
    cloud_provider: str = "aws",
    method: str = "POST",
    target_host: str = "",
    path: str = "/",
    service: str = "iam",
    operation: str = "ListUsers",
    user_agent: str = "aws-cli/2.17.0 Python/3.11",
    principal: str = "operator@identity-shield",
    region: str = "eu-west-1",
    status_code: int = 200,
    body_text: str = "",
) -> dict[str, Any]:
    from identity_shield.proxy import parser as proxy_parser

    cp = str(cloud_provider or "aws").strip().lower()
    meth = str(method or "POST").upper()
    hdrs: dict[str, str] = {
        "User-Agent": str(user_agent or "python-requests/2.31"),
        "X-Identity-User": str(principal or "operator@identity-shield"),
        "X-Mock-Status": str(status_code),
    }
    raw_body = body_text.encode("utf-8") if body_text else b""
    tgt_host = str(target_host or "").strip()
    req_path = str(path or "/").strip() or "/"

    if cp == "aws":
        svc = str(service or "iam").lower()
        tgt_host = tgt_host or f"{svc}.amazonaws.com"
        hdrs["Host"] = tgt_host
        hdrs["Authorization"] = f"AWS4-HMAC-SHA256 Credential={principal}/20261205/{region or 'eu-west-1'}/{svc}/aws4_request"
        if svc == "s3" and req_path == "/":
            req_path = f"/is-lab-crown-jewels/{operation}" if operation in {"GetObject", "PutObject"} else "/is-lab-crown-jewels"
        elif not raw_body and operation and ":" not in operation:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
            raw_body = f"Action={urllib.parse.quote(operation)}&Version=2010-05-08".encode("utf-8")
    elif cp == "gcp":
        svc = str(service or "storage.googleapis.com")
        tgt_host = tgt_host or (svc if "." in svc else f"{svc}.googleapis.com")
        hdrs["Host"] = tgt_host
        hdrs["X-Goog-User-Project"] = "sandbox-gcp-project"
        if req_path == "/":
            if "storage" in svc:
                req_path = "/storage/v1/b/id-shield-canary/o/canary.txt" if "get" in operation.lower() else "/storage/v1/b/id-shield-canary/o"
                meth = "GET"
            elif "secretmanager" in svc:
                req_path = "/v1/projects/sandbox-gcp-project/secrets/test-dummy-secret/versions/latest:access"
                meth = "GET"
            elif "iam" in svc:
                req_path = "/v1/projects/sandbox-gcp-project/serviceAccounts/sa@sandbox.iam.gserviceaccount.com/keys"
                meth = "POST"
            else:
                req_path = f"/v1/projects/sandbox-gcp-project/{operation}"
    elif cp == "azure":
        svc = str(service or "Microsoft.KeyVault")
        if "keyvault" in svc.lower():
            tgt_host = tgt_host or "corp-lab-kv.vault.azure.net"
            req_path = req_path if req_path != "/" else ("/secrets?api-version=7.4" if "list" in operation.lower() else "/secrets/lab-secret?api-version=7.4")
            meth = "GET"
        else:
            tgt_host = tgt_host or "management.azure.com"
            req_path = req_path if req_path != "/" else "/subscriptions/sub-0001/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01"
        hdrs["Host"] = tgt_host
        hdrs["X-Ms-Client-Request-Id"] = f"req-{uuid.uuid4().hex[:8]}"
    else:
        tgt_host = tgt_host or "127.0.0.1:8000"
        hdrs["Host"] = tgt_host
        meth = str(method or "GET").upper()

    rec = proxy_parser.parse_request(
        method=meth,
        url_or_path=req_path,
        headers=hdrs,
        body=raw_body,
        client_ip="127.0.0.1",
        target_host_override=tgt_host,
        timestamp=_utc_now(),
    )
    rec["is_synthetic"] = True
    rec["status_code"] = int(status_code)
    rec["latency_ms"] = 1.2
    return rec


def send_proxy_probe_service(payload: Mapping[str, Any], *, db_path: Path | None = None) -> dict[str, Any]:
    """Send a single live probe through the Proxy server (via loopback socket if running, or direct evaluation)."""
    import http.client

    path = ensure_database(db_path)
    cp = str(payload.get("cloud_provider") or "aws").strip().lower()
    rec = _probe_record_from_spec(
        cloud_provider=cp,
        method=str(payload.get("method") or ("GET" if cp in {"http_app", "unknown", "gcp"} else "POST")),
        target_host=str(payload.get("target_host") or ""),
        path=str(payload.get("path") or "/"),
        service=str(payload.get("service") or ("http_app" if cp in {"http_app", "unknown"} else "iam")),
        operation=str(payload.get("operation") or ""),
        user_agent=str(payload.get("user_agent") or "curl/8.4.0"),
        principal=str(payload.get("principal") or "operator@identity-shield"),
        region=str(payload.get("region") or "eu-west-1"),
        status_code=int(payload.get("status_code") or 200),
        body_text=str(payload.get("body") or ""),
    )

    # If the proxy TCP server is actively running AND not using outbound host DNS issues (relative path reverse mode),
    # fire over real loopback TCP so the entire live HTTP handler pipeline executes end-to-end.
    if PROXY_RUNTIME.is_running() and not settings.get_proxy_config().upstream_url:
        st = PROXY_RUNTIME.status()
        c_headers = {
            "Host": rec["target_host"] or "127.0.0.1",
            "User-Agent": rec["user_agent"],
            "X-Identity-User": rec["principal"],
            "X-Mock-Status": str(rec.get("status_code") or 200),
        }
        req_body: bytes | None = None
        if cp == "aws" and rec["service"] != "s3":
            c_headers["Authorization"] = f"AWS4-HMAC-SHA256 Credential={rec['principal']}/20261205/{rec['aws_region']}/{rec['service']}/aws4_request"
            c_headers["Content-Type"] = "application/x-www-form-urlencoded"
            req_body = f"Action={urllib.parse.quote(rec['operation'])}&Version=2010-05-08".encode("utf-8")
        elif cp == "gcp":
            c_headers["X-Goog-User-Project"] = "sandbox-gcp-project"
        elif cp == "azure":
            c_headers["X-Ms-Client-Request-Id"] = f"req-{uuid.uuid4().hex[:8]}"

        conn = http.client.HTTPConnection(st["host"], int(st["port"]), timeout=10)
        try:
            conn.request(rec["method"], rec["path"], body=req_body, headers=c_headers)
            resp = conn.getresponse()
            resp_body = resp.read().decode("utf-8", errors="replace")
            res_action = resp.getheader("X-Identity-Shield-Action") or ("blocked" if resp.status == 403 else "allowed")
            res_risk = resp.getheader("X-Identity-Shield-Risk") or "0.0"
        finally:
            conn.close()
        latest = list_proxy_events(db_path=path, limit=1)["events"]
        return {
            "via": "live_socket",
            "status_code": resp.status,
            "action_taken": res_action,
            "risk_score": float(res_risk) if res_risk else 0.0,
            "event": latest[0] if latest else rec,
            "body_preview": resp_body[:240],
        }

    # Ensure runtime knows db_path cleanly
    PROXY_RUNTIME._db_path = path
    summary = PROXY_RUNTIME.inspect_synthetic_or_direct(rec)
    return {
        "via": "direct_evaluator",
        "status_code": 403 if summary.get("action_taken") == "blocked" else 200,
        "action_taken": summary.get("action_taken"),
        "risk_score": summary.get("risk_score"),
        "event": summary,
    }


def attack_proxy_detection_service(
    payload: Mapping[str, Any],
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Use a captured proxy detection to generate and fire adversarial evasion attacks against THAT detection."""
    from identity_shield.variants import closed_loop

    path = ensure_database(db_path)
    PROXY_RUNTIME._db_path = path
    event_id = str(payload.get("proxy_event_id") or "").strip()
    auto_harden = bool(payload.get("auto_harden", False))
    record_traffic = bool(payload.get("record_traffic", True))

    conn = connect(path)
    try:
        target_row = None
        if event_id:
            target_row = conn.execute(
                "SELECT * FROM proxy_event WHERE proxy_event_id = ?",
                (event_id,),
            ).fetchone()
            if not target_row:
                raise KeyError(f"Proxy event {event_id!r} not found")
        else:
            target_row = conn.execute(
                """
                SELECT * FROM proxy_event
                WHERE action_taken IN ('alerted', 'blocked')
                   OR length(matched_static) > 2
                   OR length(matched_dynamic) > 2
                ORDER BY timestamp DESC, rowid DESC
                LIMIT 1
                """
            ).fetchone()
            if not target_row:
                target_row = conn.execute(
                    "SELECT * FROM proxy_event ORDER BY timestamp DESC, rowid DESC LIMIT 1"
                ).fetchone()
        if not target_row:
            raise ValueError("No captured proxy traffic found to attack. Capture or send a sample request first.")

        src = dict(target_row)
    finally:
        conn.close()

    cp = str(src.get("cloud_provider") or "unknown").lower()
    t_kind = str(src.get("traffic_kind") or "http_app").lower()
    svc = str(src.get("service") or "")
    op = str(src.get("operation") or "")
    orig_path = str(src.get("path") or "/")
    orig_principal = str(src.get("principal") or "operator")
    orig_region = str(src.get("aws_region") or "eu-west-1")
    matched_static = json.loads(src.get("matched_static") or "[]")
    matched_dynamic = json.loads(src.get("matched_dynamic") or "[]")

    op_meta = closed_loop._OP_TO_TECHNIQUE.get(op)
    suggested_tid = op_meta[0] if op_meta else (
        next((m.get("technique_id") for m in matched_static if m.get("technique_id")), None)
    )

    # Construct adversarial bypass mutations tailored to the detected traffic/rule
    probes: list[dict[str, Any]] = []
    if t_kind in {"aws_api", "gcp_api", "azure_api"} and cp in {"aws", "gcp", "azure"}:
        # Find equivalent operations in same technique / family
        eq_ops: list[str] = []
        if suggested_tid and suggested_tid in detect_enhancer.API_FAMILIES:
            eq_ops.extend(list(detect_enhancer.API_FAMILIES[suggested_tid].get("eventName") or []))
        for candidate_op, meta in closed_loop._OP_TO_TECHNIQUE.items():
            if suggested_tid and meta[0] == suggested_tid and candidate_op not in eq_ops:
                eq_ops.append(candidate_op)
        alt_ops = [o for o in eq_ops if o.lower() != op.lower()][:3] or [op]

        alt_region = "us-east-1" if orig_region != "us-east-1" else "ap-south-1"
        if cp == "gcp":
            alt_region = "europe-west1" if orig_region != "europe-west1" else "asia-south1"
        elif cp == "azure":
            alt_region = "westeurope" if orig_region != "westeurope" else "centralindia"

        mutation_specs = [
            ("client_tool: curl", op, orig_path, "curl/8.4.0", orig_region, src.get("method") or "POST"),
            ("client_tool: Terraform", op, orig_path, "Terraform/1.9.0 HashiCorp", orig_region, src.get("method") or "POST"),
            ("client_tool: custom Python", op, orig_path, "python-requests/2.31.0", orig_region, src.get("method") or "POST"),
            (f"network_origin: region {alt_region}", op, orig_path, src.get("user_agent") or "aws-cli/2.17", alt_region, src.get("method") or "POST"),
            ("api_form: extra parameters", op, (orig_path + ("&" if "?" in orig_path else "?") + "maxResults=100&prettyPrint=true"), "Go-http-client/1.1", orig_region, src.get("method") or "POST"),
        ]
        for a_op in alt_ops:
            mutation_specs.append(
                (f"api_form: equivalent API ({a_op})", a_op, "/", "Terraform/1.9.0", orig_region, src.get("method") or "POST")
            )

        for label, m_op, m_path, m_ua, m_reg, m_meth in mutation_specs:
            probes.append(
                {
                    "probe_label": label,
                    "mutation_axis": label.split(":", 1)[0].strip(),
                    "record": _probe_record_from_spec(
                        cloud_provider=cp,
                        method=m_meth,
                        target_host=src.get("target_host") or "",
                        path=m_path,
                        service=svc,
                        operation=m_op,
                        user_agent=m_ua,
                        principal=orig_principal,
                        region=m_reg,
                    ),
                }
            )
    else:
        # Web App / HTTP / SSRF detection bypass battery
        clean_path = orig_path.split("?", 1)[0] or "/.env"
        http_specs = [
            ("encoding: double URL encode", "GET", clean_path.replace(".", "%252e").replace("/", "%2f", 1) if "." in clean_path else f"{clean_path}%252e", "Mozilla/5.0"),
            ("path: dot-segment /./ normalization", "GET", f"/./{clean_path.lstrip('/')}", "curl/8.4.0"),
            ("path: matrix param / extension spoof", "GET", f"{clean_path};.css", "python-requests/2.31.0"),
            ("verb: HEAD method probe", "HEAD", clean_path, "Go-http-client/1.1"),
            ("payload: SQLi comment/case fuzz", "GET", "/api/users?id=1/**/uNiOn/**/sElEcT/**/1", "Mozilla/5.0"),
            ("payload: uppercase path bypass", "GET", clean_path.upper(), "curl/8.4.0"),
            ("ssrf: metadata decimal/hex target", "GET", "/proxy?url=http://0x7f000001/latest/meta-data/", "curl/8.4.0"),
        ]
        for label, m_meth, m_path, m_ua in http_specs:
            probes.append(
                {
                    "probe_label": label,
                    "mutation_axis": label.split(":", 1)[0].strip(),
                    "record": _probe_record_from_spec(
                        cloud_provider="unknown",
                        method=m_meth,
                        target_host=src.get("target_host") or "127.0.0.1:8000",
                        path=m_path,
                        service="http_app",
                        operation=f"{m_meth} {m_path.split('?', 1)[0]}",
                        user_agent=m_ua,
                        principal=orig_principal,
                    ),
                }
            )

    cfg = settings.get_proxy_config()
    probe_results: list[dict[str, Any]] = []
    evaded_event_objs: list[dict[str, Any]] = []
    caught = 0
    blocked = 0
    evaded = 0

    for idx, p in enumerate(probes):
        rec = p["record"]
        rec["proxy_event_id"] = f"atk-{uuid.uuid4().hex[:12]}"
        if record_traffic:
            out = PROXY_RUNTIME.inspect_synthetic_or_direct(rec)
        else:
            conn_eval = connect(path)
            try:
                out = detect_dynamic.evaluate_live_event(
                    conn_eval,
                    rec,
                    ruleset_version=cfg.ruleset_version,
                    mode=cfg.mode,
                    block_threshold=cfg.block_risk_threshold,
                    learn_baseline=False,
                    provider_policies=cfg.provider_policies,
                )
            finally:
                conn_eval.close()
        m_stat = list(out.get("matched_static") or [])
        m_dyn = list(out.get("matched_dynamic") or [])
        hit = bool(m_stat or m_dyn) or str(out.get("action_taken") or "") in {"alerted", "blocked"}
        if str(out.get("action_taken") or "") == "blocked":
            blocked += 1
        if hit:
            caught += 1
        else:
            evaded += 1
            ev_obj = rec.get("event_obj") or (json.loads(rec["event_json"]) if rec.get("event_json") else {})
            if isinstance(ev_obj, dict):
                evaded_event_objs.append(ev_obj)

        probe_results.append(
            {
                "index": idx + 1,
                "probe_label": p["probe_label"],
                "mutation_axis": p["mutation_axis"],
                "method": rec.get("method"),
                "target": f"{rec.get('target_host') or ''}{rec.get('path') or ''}",
                "service": rec.get("service"),
                "operation": rec.get("operation"),
                "user_agent": rec.get("user_agent"),
                "region": rec.get("aws_region"),
                "action_taken": out.get("action_taken"),
                "risk_score": float(out.get("risk_score") or 0.0),
                "matched_rules": [m.get("rule_id") or m.get("title") for m in (m_stat + m_dyn)],
                "bypassed": not hit,
            }
        )

    hardened_rule: dict[str, Any] | None = None
    after_evaded = evaded
    after_caught = caught
    if auto_harden and evaded > 0 and cp in {"aws", "gcp", "azure"}:
        vec = {
            "vector_id": f"proxy-{src['proxy_event_id']}",
            "cloud_provider": cp,
            "service": svc,
            "operation": op,
            "technique_id": suggested_tid or "T9100",
            "tactic": op_meta[2] if op_meta else "discovery",
            "event_names": sorted({op, *[r["operation"] for r in probe_results if r["operation"]]}),
        }
        created = closed_loop._write_closed_loop_sigma_rule(vec, evaded_event_objs)
        hardened_rule = dict(created)
        hardened_rule["yaml"] = Path(created["path"]).read_text(encoding="utf-8")
        # Re-test all probes against updated enhanced-v1 ruleset
        conn_re = connect(path)
        try:
            enhanced_loaded = detect_replay.load_ruleset(conn_re, "enhanced-v1").rules
        finally:
            conn_re.close()
        after_caught = 0
        after_evaded = 0
        for p, r in zip(probes, probe_results):
            ev_obj = p["record"].get("event_obj") or {}
            now_hit = not r["bypassed"] or any(
                rule_obj.matches_cloud(cp) and rule_obj.matches(ev_obj)
                for rule_obj in enhanced_loaded
            )
            r["caught_after_harden"] = now_hit
            if now_hit:
                after_caught += 1
            else:
                after_evaded += 1

    # Check whether user has connected sandbox for this cloud so they can optionally escalate to full live cloud run
    cloud_sandbox_ready = False
    if cp == "aws":
        cloud_sandbox_ready = bool(settings.RUNTIME_SESSION.provider_status("aws").get("connected") and not settings.get_connection_descriptor().read_only_mode)
    elif cp == "gcp":
        cloud_sandbox_ready = bool(settings.RUNTIME_SESSION.provider_status("gcp").get("connected") and not settings.get_gcp_connection_descriptor().read_only_mode)
    elif cp == "azure":
        cloud_sandbox_ready = bool(settings.RUNTIME_SESSION.provider_status("azure").get("connected") and not settings.get_azure_connection_descriptor().read_only_mode)

    total = len(probe_results)
    return {
        "source_event": {
            "proxy_event_id": src.get("proxy_event_id"),
            "cloud_provider": cp,
            "traffic_kind": t_kind,
            "service": svc,
            "operation": op,
            "path": orig_path,
            "action_taken": src.get("action_taken"),
            "risk_score": src.get("risk_score"),
            "matched_static": matched_static,
            "matched_dynamic": matched_dynamic,
        },
        "suggested_technique_id": suggested_tid,
        "cloud_sandbox_ready": cloud_sandbox_ready,
        "summary": {
            "total_attacks": total,
            "caught": caught,
            "blocked": blocked,
            "evaded": evaded,
            "evasion_rate": round((evaded / total) * 100.0, 1) if total else 0.0,
            "after_caught": after_caught,
            "after_evaded": after_evaded,
            "after_evasion_rate": round((after_evaded / total) * 100.0, 1) if total else 0.0,
        },
        "probes": probe_results,
        "hardened_rule": hardened_rule,
    }
