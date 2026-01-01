#!/usr/bin/env python3
"""Mandatory Kani CI verification gate for browsesieve (INV-10).

Enforces:
1. Explicit ``VERIFICATION:- SUCCESSFUL`` banner.
2. Cover-property completeness (``** N of M cover properties satisfied`` with
   ``N == M >= 1``), compensating for Kani 0.68/0.69 exiting 0 on uncovered
   properties.
3. Zero ``UNSATISFIABLE``, ``UNREACHABLE``, ``UNDETERMINED``, or unwinding
   assertion errors across stdout and real Kani ``-Z unstable-options --export-json``
   reports (``error_details``, ``property_details``, and
   ``verification_results.results[*].checks``).
4. Rejection of soundness-disabling unwind or default-check CLI flags.
5. KaPilot vacuity probe check (compiling with ``--cfg vacuity_probe`` MUST
   exit non-zero with ``VERIFICATION:- FAILED``).
6. Optional mutation-canary patch checks (each mutant patch MUST cause
   ``VERIFICATION:- FAILED`` and is always reverted cleanly).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

COVER_RE = re.compile(r"\*\*\s+(\d+)\s+of\s+(\d+)\s+cover properties satisfied")
FORBIDDEN_STATUS_RE = re.compile(r"(?<!instance is )\b(UNSATISFIABLE|UNREACHABLE|UNDETERMINED)\b")
UNWIND_FAILURE_RE = re.compile(
    r"(?:Status:\s*FAILURE[^\n]*\n[^\n]*unwinding assertion|FAILURE:\s*unwinding assertion|Failed Checks:[^\n]*unwinding assertion)",
    re.IGNORECASE,
)
FORBIDDEN_FLAGS = (
    "--" + "-".join(("no", "unwinding", "checks")),
    "--" + "-".join(("no", "default", "checks")),
    "--" + "-".join(("fail", "on", "uncovered")),
)
BAD_LEGACY_JSON_STATUSES = frozenset({"UNSATISFIABLE", "UNREACHABLE", "UNDETERMINED", "FAILURE"})
BAD_KANI_CHECK_STATUSES = frozenset(
    {"FAILURE", "UNSATISFIABLE", "UNDETERMINED", "SOLVERERROR", "SOLVER_ERROR", "UNCOVERED"}
)
BAD_PROPERTY_COUNT_KEYS = ("failed", "unsatisfiable", "undetermined", "solver_error", "uncovered")


def _is_user_assertion_description(description: str) -> bool:
    low = description.strip().lower()
    return (
        "assertion failed:" in low
        or low.startswith("assertion ")
        or "unwinding assertion" in low
    )


def _check_real_kani_json_report(report: dict[str, Any]) -> list[str]:
    """Validates Kani 0.68/0.69 ``-Z unstable-options --export-json`` schema fail-closed."""
    errors: list[str] = []

    # 1. error_details: reject any harness reporting errors.
    if "error_details" in report:
        err_details = report["error_details"]
        if not isinstance(err_details, list):
            errors.append("export-json field 'error_details' must be a list")
        else:
            for idx, entry in enumerate(err_details):
                if not isinstance(entry, dict):
                    errors.append(f"export-json error_details[{idx}] is not an object")
                    continue
                hid = entry.get("harness_id") or f"error_details[{idx}]"
                if entry.get("has_errors"):
                    errors.append(f"export-json harness '{hid}' reported has_errors=true")

    # 2. property_details: reject failed/unsatisfiable/undetermined/solver_error/uncovered > 0
    #    and require satisfied covers >= 1.
    saw_property_details = False
    if "property_details" in report:
        prop_details = report["property_details"]
        if not isinstance(prop_details, list) or not prop_details:
            errors.append("export-json field 'property_details' must be a non-empty list")
        else:
            saw_property_details = True
            for idx, entry in enumerate(prop_details):
                if not isinstance(entry, dict):
                    errors.append(f"export-json property_details[{idx}] is not an object")
                    continue
                hid = entry.get("harness_id") or f"property_details[{idx}]"
                counts = entry.get("property_details", entry)
                if not isinstance(counts, dict):
                    errors.append(f"export-json property_details for '{hid}' is not an object")
                    continue
                for bad_key in BAD_PROPERTY_COUNT_KEYS:
                    val = counts.get(bad_key, 0)
                    if not isinstance(val, int) or val > 0:
                        errors.append(
                            f"export-json harness '{hid}' has property_details.{bad_key}={val}"
                        )
                satisfied = counts.get("satisfied", 0)
                if not isinstance(satisfied, int) or satisfied < 1:
                    errors.append(
                        f"export-json harness '{hid}' has property_details.satisfied={satisfied} (need >= 1)"
                    )

    # 3. verification_results: validate summary + per-harness checks.
    saw_results = False
    if "verification_results" in report:
        vr = report["verification_results"]
        if not isinstance(vr, dict):
            errors.append("export-json field 'verification_results' must be an object")
        else:
            summary = vr.get("summary")
            if isinstance(summary, dict):
                if summary.get("failed", 0) not in (0, None):
                    errors.append(
                        f"export-json verification_results.summary.failed={summary.get('failed')}"
                    )
                if summary.get("successful", 0) < 1:
                    errors.append("export-json verification_results.summary.successful < 1")

            results = vr.get("results")
            if not isinstance(results, list) or not results:
                errors.append("export-json verification_results.results must be a non-empty list")
            else:
                saw_results = True
                for r_idx, res in enumerate(results):
                    if not isinstance(res, dict):
                        errors.append(f"export-json results[{r_idx}] is not an object")
                        continue
                    hid = res.get("harness_id") or f"results[{r_idx}]"
                    r_status = str(res.get("status", "")).lower()
                    if r_status != "success":
                        errors.append(
                            f"export-json harness '{hid}' has non-success status '{res.get('status')}'"
                        )
                    checks = res.get("checks")
                    if not isinstance(checks, list):
                        errors.append(f"export-json harness '{hid}' missing 'checks' list")
                        continue
                    cover_total = 0
                    cover_satisfied = 0
                    for c_idx, chk in enumerate(checks):
                        if not isinstance(chk, dict):
                            errors.append(
                                f"export-json harness '{hid}' checks[{c_idx}] is not an object"
                            )
                            continue
                        cid = chk.get("id", c_idx)
                        status_upper = str(chk.get("status", "")).upper()
                        category = str(chk.get("category", "")).lower()
                        desc = str(chk.get("description", ""))

                        if status_upper in BAD_KANI_CHECK_STATUSES:
                            errors.append(
                                f"export-json harness '{hid}' check #{cid} ({category}) has forbidden status {status_upper}: {desc}"
                            )
                            continue

                        if category == "cover":
                            cover_total += 1
                            if status_upper == "SATISFIED":
                                cover_satisfied += 1
                            else:
                                errors.append(
                                    f"export-json harness '{hid}' cover check #{cid} is {status_upper} (expected SATISFIED): {desc}"
                                )
                            continue

                        if status_upper == "UNREACHABLE" and _is_user_assertion_description(desc):
                            errors.append(
                                f"export-json harness '{hid}' user assertion check #{cid} is UNREACHABLE: {desc}"
                            )

                    if cover_total == 0 or cover_satisfied != cover_total:
                        errors.append(
                            f"export-json harness '{hid}' cover checks failed ({cover_satisfied} of {cover_total} satisfied, need N == M >= 1)"
                        )

    if not saw_property_details and not saw_results:
        errors.append(
            "export-json report missing both 'verification_results' and 'property_details'"
        )

    return errors


def _check_json_report(report: Any) -> list[str]:
    if not isinstance(report, dict):
        return ["export-json root value must be a JSON object"]

    has_real_schema = any(
        k in report for k in ("verification_results", "property_details", "error_details")
    )
    if has_real_schema:
        return _check_real_kani_json_report(report)

    if "properties" in report:
        properties = report["properties"]
        if not isinstance(properties, list):
            return ["export-json field 'properties' is not a list"]
        errors: list[str] = []
        for idx, prop in enumerate(properties):
            if not isinstance(prop, dict):
                errors.append(f"export-json property[{idx}] is not an object")
                continue
            name = prop.get("name") or prop.get("description") or f"property[{idx}]"
            status = str(prop.get("status", "")).upper()
            if status in BAD_LEGACY_JSON_STATUSES:
                errors.append(f"export-json property '{name}' has forbidden status {status}")
        return errors

    return [
        "unrecognized export-json schema (expected Kani 'verification_results'/'property_details'/'error_details' or legacy 'properties')"
    ]


def verify_kani_stdout(
    stdout: str,
    *,
    json_report: dict[str, Any] | None = None,
    extra_args: Sequence[str] | None = None,
) -> tuple[bool, list[str]]:
    """Validates Kani verification stdout (and optional JSON report) fail-closed."""
    errors: list[str] = []

    if extra_args:
        for arg in extra_args:
            for forbidden in FORBIDDEN_FLAGS:
                if arg == forbidden or arg.startswith(f"{forbidden}="):
                    errors.append(f"forbidden Kani soundness flag detected: {forbidden}")

    if "VERIFICATION:- SUCCESSFUL" not in stdout:
        errors.append("missing 'VERIFICATION:- SUCCESSFUL' banner")

    if "VERIFICATION:- FAILED" in stdout:
        errors.append("Kani reported 'VERIFICATION:- FAILED'")

    if UNWIND_FAILURE_RE.search(stdout):
        errors.append("unwinding assertion failure detected in Kani stdout")

    for match in FORBIDDEN_STATUS_RE.finditer(stdout):
        status = match.group(1)
        msg = f"forbidden property status '{status}' detected in Kani stdout"
        if msg not in errors:
            errors.append(msg)

    cover_matches = COVER_RE.findall(stdout)
    if not cover_matches:
        errors.append("missing cover property summary (expected N == M >= 1 satisfied covers)")
    else:
        for sat_s, total_s in cover_matches:
            sat = int(sat_s)
            total = int(total_s)
            if total == 0:
                errors.append("harness reported 0 of 0 cover properties satisfied (need >= 1)")
            elif sat != total:
                errors.append(
                    f"incomplete cover properties: {sat} of {total} cover properties satisfied"
                )

    if json_report is not None:
        errors.extend(_check_json_report(json_report))

    return (len(errors) == 0, errors)


def verify_vacuity_probe(returncode: int, stdout: str) -> tuple[bool, list[str]]:
    """Validates that a KaPilot ``--cfg vacuity_probe`` Kani run failed as expected."""
    errors: list[str] = []
    if returncode == 0:
        errors.append("vacuity probe exited 0 — preconditions are vacuous or unreachable")
    if "VERIFICATION:- SUCCESSFUL" in stdout:
        errors.append("vacuity probe reported VERIFICATION:- SUCCESSFUL (vacuous proof)")
    if "VERIFICATION:- FAILED" not in stdout:
        errors.append("vacuity probe did not report 'VERIFICATION:- FAILED'")
    return (len(errors) == 0, errors)


def _run_kani(args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["cargo", "kani", *args],
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )


def run_harness_gate(
    harness: str,
    *,
    export_json_path: Path | None = None,
    mutant_patches: Sequence[Path] = (),
    extra_kani_args: Sequence[str] = (),
) -> tuple[bool, list[str]]:
    """Executes ``cargo kani`` + KaPilot vacuity probe + optional mutant canaries."""
    errors: list[str] = []
    for arg in extra_kani_args:
        for forbidden in FORBIDDEN_FLAGS:
            if arg == forbidden or arg.startswith(f"{forbidden}="):
                return (False, [f"forbidden Kani soundness flag detected: {forbidden}"])

    # 1. Verify harness + export JSON with unwinding checks strictly enabled
    cmd_args = ["--harness", harness, "--output-format", "terse", *extra_kani_args]
    if export_json_path is not None:
        export_json_path.parent.mkdir(parents=True, exist_ok=True)
        if export_json_path.exists():
            export_json_path.unlink()
        cmd_args.extend(["-Z", "unstable-options", "--export-json", str(export_json_path)])

    res = _run_kani(cmd_args)
    report: dict[str, Any] | None = None
    if export_json_path is not None:
        if not export_json_path.exists():
            errors.append(
                f"requested Kani export-json report was not written: {export_json_path}"
            )
        else:
            try:
                report = json.loads(export_json_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"failed to parse Kani export-json {export_json_path}: {exc}")

    ok, stdout_errs = verify_kani_stdout(
        res.stdout, json_report=report, extra_args=cmd_args
    )
    if res.returncode != 0:
        errors.append(f"cargo kani exited with code {res.returncode} for harness '{harness}'")
    if not ok:
        errors.extend(stdout_errs)
    if errors:
        return (False, errors)

    # 2. KaPilot vacuity probe: MUST fail when --cfg vacuity_probe is active.
    existing_rustflags = os.environ.get("RUSTFLAGS", "").strip()
    vac_rustflags = (
        f"{existing_rustflags} --cfg vacuity_probe".strip()
        if existing_rustflags
        else "--cfg vacuity_probe"
    )
    vac = _run_kani(
        ["--harness", harness, "--output-format", "terse", *extra_kani_args],
        extra_env={"RUSTFLAGS": vac_rustflags},
    )
    vac_ok, vac_errs = verify_vacuity_probe(vac.returncode, vac.stdout)
    if not vac_ok:
        return (False, [f"[{harness}] {e}" for e in vac_errs])

    # 3. Mutation canaries: every supplied patch MUST cause VERIFICATION:- FAILED.
    for patch in mutant_patches:
        apply_proc = subprocess.run(
            ["git", "apply", str(patch)],
            text=True,
            capture_output=True,
            check=False,
        )
        if apply_proc.returncode != 0:
            return (False, [f"failed to apply mutant patch {patch}: {apply_proc.stderr.strip()}"])
        try:
            mut = _run_kani(["--harness", harness, "--output-format", "terse", *extra_kani_args])
            if mut.returncode == 0 or "VERIFICATION:- FAILED" not in mut.stdout:
                errors.append(
                    f"harness '{harness}' survived mutant patch '{patch.name}' (must fail)"
                )
        finally:
            subprocess.run(["git", "apply", "-R", str(patch)], check=False)

    return (len(errors) == 0, errors)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify Kani stdout/JSON reports and KaPilot vacuity probes fail-closed."
    )
    parser.add_argument(
        "--harness",
        action="append",
        default=[],
        help="Run cargo kani + vacuity probe for the named harness (may be repeated).",
    )
    parser.add_argument(
        "--parse-stdout",
        type=Path,
        help="Parse an existing Kani stdout log file offline instead of running cargo kani.",
    )
    parser.add_argument(
        "--parse-json",
        type=Path,
        help="Optional Kani -Z unstable-options --export-json file to cross-check alongside --parse-stdout.",
    )
    parser.add_argument(
        "--vacuity-stdout",
        type=Path,
        help="Optional vacuity-probe stdout log file to verify offline.",
    )
    parser.add_argument(
        "--vacuity-exit-code",
        type=int,
        default=1,
        help="Exit code observed for --vacuity-stdout (default: 1).",
    )
    parser.add_argument(
        "--mutant-patch",
        type=Path,
        action="append",
        default=[],
        help="Optional mutant patch file that MUST trigger VERIFICATION:- FAILED under --harness.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.parse_stdout is not None:
        try:
            stdout_text = args.parse_stdout.read_text(encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"[kani_gate] failed to read stdout file: {exc}\n")
            return 2

        report: dict[str, Any] | None = None
        if args.parse_json is not None:
            try:
                report = json.loads(args.parse_json.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                sys.stderr.write(f"[kani_gate] failed to read JSON report: {exc}\n")
                return 2

        ok, errors = verify_kani_stdout(stdout_text, json_report=report)
        if args.vacuity_stdout is not None:
            try:
                vac_text = args.vacuity_stdout.read_text(encoding="utf-8")
            except OSError as exc:
                sys.stderr.write(f"[kani_gate] failed to read vacuity stdout: {exc}\n")
                return 2
            vac_ok, vac_errors = verify_vacuity_probe(args.vacuity_exit_code, vac_text)
            if not vac_ok:
                ok = False
                errors.extend(vac_errors)

        if not ok:
            for err in errors:
                sys.stderr.write(f"[kani_gate] FAIL: {err}\n")
            return 1
        sys.stdout.write("[kani_gate] PASS\n")
        return 0

    if not args.harness:
        parser.error("specify either --parse-stdout or at least one --harness")

    all_ok = True
    for harness in args.harness:
        ok, errors = run_harness_gate(
            harness,
            export_json_path=Path("target") / f"kani_{harness}.json",
            mutant_patches=args.mutant_patch,
        )
        if not ok:
            all_ok = False
            for err in errors:
                sys.stderr.write(f"[kani_gate] FAIL ({harness}): {err}\n")
        else:
            sys.stdout.write(f"[kani_gate] PASS ({harness})\n")

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
