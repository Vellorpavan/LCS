"""
Fresh Frozen Disjoint Description-First Evaluation (v4).
Evaluates unfamiliar names, abbreviated names, misleading names, sparse descriptions,
semantic ambiguity, multi-skill complementary objectives, and negative gap cases.
Expectations are frozen prior to execution.
"""

import json
import os
import shutil
import tempfile
import time
from typing import Any, Dict, List

from lcs.config import LCSConfig
from lcs.context import LCSContext
from lcs.interface.entry_point import CallMeInterface


def _write_skill(ws: str, name: str, desc: str, body: str = "") -> None:
    d = os.path.join(ws, ".agents", "skills", name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "SKILL.md"), "w", encoding="utf-8") as f:
        f.write(f"---\nname: {name}\ndescription: {desc}\n---\n\n# {name}\n\n{desc}\n{body}\n")


def _seed_disjoint_catalog(ws: str) -> None:
    _write_skill(ws, "lumen-reel", "Generates programmatic animated product videos with storyboard timelines and MP4 export.", "## Workflow\n1. Build storyboard\n2. Render MP4\n")
    _write_skill(ws, "coda-atlas", "Authors concise operator documentation, release guides, and usage manuals.", "## Workflow\n1. Gather usage details\n2. Write manual\n")
    _write_skill(ws, "pg-mig-v2", "Audits PostgreSQL database schema migrations for lock hazards, missing foreign-key indexes, and rollback safety.")
    _write_skill(ws, "sec-aud-kit", "Performs static security reviews for FastAPI authentication middleware, JWT validation, and rate limiting.")
    _write_skill(ws, "rust-json-fmt", "Formats, validates, and pretty-prints JSON payloads and configuration files.")
    _write_skill(ws, "oapi-chk", "Utility", "## Workflow\n1. Parse OpenAPI YAML contracts.\n2. Validate endpoint request and response schemas.\n")
    _write_skill(ws, "python-cli-testing", "Automates Salesforce Apex triggers and CRM sandbox deployments.")
    _write_skill(ws, "security-scanner", "Lints Shopify Liquid storefront themes and CSS asset bundles.")
    _write_skill(ws, "k8s-helm-ops", "Manages Kubernetes Helm charts and cluster ingress for bare-metal clusters.")
    _write_skill(ws, "zest-vortex", "Analyzes CSV invoice batches for duplicate vendor charges and tax anomalies.")


FROZEN_V4_CASES: List[Dict[str, Any]] = [
    {"id": "v4-01", "objective": "Create an animated product video", "expected": ["lumen-reel"], "expect_gap": False},
    {"id": "v4-02", "objective": "Review PostgreSQL schema migrations for lock hazards", "expected": ["pg-mig-v2"], "expect_gap": False},
    {"id": "v4-03", "objective": "Audit FastAPI authentication middleware for JWT validation issues", "expected": ["sec-aud-kit"], "expect_gap": False},
    {"id": "v4-04", "objective": "Format and validate JSON configuration payloads", "expected": ["rust-json-fmt"], "expect_gap": False},
    {"id": "v4-05", "objective": "Validate OpenAPI YAML endpoint contracts", "expected": ["oapi-chk"], "expect_gap": False},
    {"id": "v4-06", "objective": "Create an animated product video and write a usage manual", "expected": ["lumen-reel", "coda-atlas"], "expect_gap": False},
    {"id": "v4-07", "objective": "Analyze CSV invoice batches for duplicate vendor charges", "expected": ["zest-vortex"], "expect_gap": False},
    {"id": "v4-08", "objective": "Build a Python CLI tool with pytest unit tests", "expected": [], "expect_gap": True},
    {"id": "v4-09", "objective": "Configure SAP S/4HANA ABAP payroll ledger posting workflow", "expected": [], "expect_gap": True},
    {"id": "v4-10", "objective": "Audit mainframe COBOL CICS transaction copybooks", "expected": [], "expect_gap": True},
]


def main() -> None:
    ws = tempfile.mkdtemp(prefix="lcs_v4_eval_")
    prev_home = os.environ.get("HOME")
    try:
        os.environ["HOME"] = ws
        _seed_disjoint_catalog(ws)
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            ci = CallMeInterface(ctx, environment="antigravity")

            tp = fp = fn = ff = 0
            latencies: List[float] = []
            failures: List[Dict[str, Any]] = []
            for case in FROZEN_V4_CASES:
                t0 = time.perf_counter()
                res = ci.plan_call_me(case["objective"])
                latencies.append((time.perf_counter() - t0) * 1000.0)
                sel = sorted({s.get("capability_urn", "").split(":")[-1] for s in res.get("steps", [])})
                exp = sorted(case["expected"])
                if case["expect_gap"]:
                    if sel and res.get("status") == "PLAN_READY":
                        ff += 1
                        fp += len(sel)
                        failures.append({"id": case["id"], "type": "false_fulfillment", "selected": sel})
                else:
                    s_set, e_set = set(sel), set(exp)
                    tp += len(s_set & e_set)
                    fp += len(s_set - e_set)
                    fn += len(e_set - s_set)
                    if s_set != e_set:
                        failures.append({"id": case["id"], "selected": sel, "expected": exp})

            prec = tp / (tp + fp) if (tp + fp) else 1.0
            rec = tp / (tp + fn) if (tp + fn) else 1.0

            # Separate inventory-aware interpretation (built-in starter_skills include python-scaffold and test-runner)
            inv_tp = inv_fp = inv_fn = inv_ff = 0
            local_latencies = latencies[:8]
            ext_latencies = latencies[8:]
            for case in FROZEN_V4_CASES:
                res = ci.plan_call_me(case["objective"])
                sel = sorted({s.get("capability_urn", "").split(":")[-1] for s in res.get("steps", [])})
                if case["id"] == "v4-08":
                    exp_set = {"python-scaffold", "test-runner"}
                    s_set = set(sel)
                    inv_tp += len(s_set & exp_set)
                    inv_fp += len(s_set - exp_set)
                    inv_fn += len(exp_set - s_set)
                elif case["expect_gap"]:
                    if sel and res.get("status") == "PLAN_READY":
                        inv_ff += 1
                        inv_fp += len(sel)
                else:
                    exp_set = set(case["expected"])
                    s_set = set(sel)
                    inv_tp += len(s_set & exp_set)
                    inv_fp += len(s_set - exp_set)
                    inv_fn += len(exp_set - s_set)
            inv_prec = inv_tp / (inv_tp + inv_fp) if (inv_tp + inv_fp) else 1.0
            inv_rec = inv_tp / (inv_tp + inv_fn) if (inv_tp + inv_fn) else 1.0

            print(json.dumps({
                "dataset": "frozen_description_first_v4",
                "cases": len(FROZEN_V4_CASES),
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "false_fulfillment_count": ff,
                "avg_planning_ms": round(sum(latencies) / len(latencies), 2),
                "local_planning_avg_ms": round(sum(local_latencies) / len(local_latencies), 2),
                "external_gap_avg_ms": round(sum(ext_latencies) / len(ext_latencies), 2) if ext_latencies else 0.0,
                "failures": failures,
                "inventory_aware_v4": {
                    "note": "Accounts for built-in lcs/starter_skills (python-scaffold, test-runner) satisfying v4-08",
                    "precision": round(inv_prec, 4),
                    "recall": round(inv_rec, 4),
                    "false_fulfillment_count": inv_ff,
                },
            }, indent=2))
    finally:
        if prev_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = prev_home
        shutil.rmtree(ws, ignore_errors=True)


if __name__ == "__main__":
    main()
