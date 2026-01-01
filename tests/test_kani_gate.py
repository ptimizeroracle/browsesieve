"""Offline unit tests for scripts/kani_gate.py (INV-10, F-001)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import kani_gate  # noqa: E402


VALID_KANI_STDOUT = """\
Checking harness prove_bounded_trace_equivalence...
SUMMARY:
 ** 0 of 18 failed
 ** 4 of 4 cover properties satisfied

VERIFICATION:- SUCCESSFUL
Verification Time: 1.42s
"""

REAL_KANI_TERSE_STDOUT = """\
Checking harness kani_proofs::prove_fail_closed_capacity_overflow...

VERIFICATION RESULT:
 ** 0 of 578 failed (9 unreachable)

 ** 3 of 3 cover properties satisfied


VERIFICATION:- SUCCESSFUL
Verification Time: 1.83s
"""

VALID_VACUITY_STDOUT = """\
Checking harness prove_bounded_trace_equivalence...
Failed Checks: assertion failed: false
SUMMARY:
 ** 1 of 19 failed

VERIFICATION:- FAILED
"""


def make_real_kani_068_json() -> dict:
    """Real Kani 0.68.0 -Z unstable-options --export-json fixture (passing)."""
    return {
        "error_details": [
            {
                "harness_id": "kani_proofs::prove_fail_closed_capacity_overflow",
                "has_errors": False,
            }
        ],
        "property_details": [
            {
                "harness_id": "kani_proofs::prove_fail_closed_capacity_overflow",
                "property_details": {
                    "total_properties": 5,
                    "passed": 1,
                    "failed": 0,
                    "unreachable": 1,
                    "undetermined": 0,
                    "solver_error": 0,
                    "satisfied": 3,
                    "unsatisfiable": 0,
                    "covered": 0,
                    "uncovered": 0,
                },
            }
        ],
        "verification_results": {
            "summary": {
                "total_harnesses": 1,
                "executed": 1,
                "status": "completed",
                "successful": 1,
                "failed": 0,
                "duration_ms": 1830,
            },
            "results": [
                {
                    "harness_id": "kani_proofs::prove_fail_closed_capacity_overflow",
                    "status": "Success",
                    "duration_ms": 1830,
                    "checks": [
                        {
                            "id": 1,
                            "function": "kani_proofs::prove_fail_closed_capacity_overflow",
                            "status": "Success",
                            "description": "assertion failed: kernel.is_overflowed()",
                            "category": "assertion",
                        },
                        {
                            "id": 2,
                            "function": "TaintKernel::<2, 2, 2>::step",
                            "status": "Unreachable",
                            "description": "index out of bounds: the length is less than or equal to the given index",
                            "category": "assertion",
                        },
                        {
                            "id": 3,
                            "function": "kani_proofs::prove_fail_closed_capacity_overflow",
                            "status": "Satisfied",
                            "description": "context capacity overflow reachable",
                            "category": "cover",
                        },
                        {
                            "id": 4,
                            "function": "kani_proofs::prove_fail_closed_capacity_overflow",
                            "status": "Satisfied",
                            "description": "tab capacity overflow reachable",
                            "category": "cover",
                        },
                        {
                            "id": 5,
                            "function": "kani_proofs::prove_fail_closed_capacity_overflow",
                            "status": "Satisfied",
                            "description": "provenance capacity overflow reachable",
                            "category": "cover",
                        },
                    ],
                }
            ],
        },
    }


class KaniGateStdoutTests(unittest.TestCase):
    # Regression caught: Valid Kani stdout with VERIFICATION:- SUCCESSFUL and
    # N == M >= 1 satisfied covers must pass cleanly with zero error reasons.
    def test_accepts_valid_stdout_with_all_covers_satisfied(self) -> None:
        ok, errors = kani_gate.verify_kani_stdout(VALID_KANI_STDOUT)
        self.assertTrue(ok, f"expected valid stdout to pass, got errors: {errors}")
        self.assertEqual(errors, [])

    # Regression caught: Truncated or crashed Kani output missing the explicit
    # VERIFICATION:- SUCCESSFUL banner must fail closed.
    def test_rejects_missing_verification_successful_banner(self) -> None:
        stdout = "** 2 of 2 cover properties satisfied\n"
        ok, errors = kani_gate.verify_kani_stdout(stdout)
        self.assertFalse(ok)
        self.assertTrue(any("VERIFICATION:- SUCCESSFUL" in e for e in errors), errors)

    # Regression caught: Failed verification must never pass even if covers ran.
    def test_rejects_verification_failed_banner(self) -> None:
        stdout = "** 2 of 2 cover properties satisfied\nVERIFICATION:- FAILED\n"
        ok, errors = kani_gate.verify_kani_stdout(stdout)
        self.assertFalse(ok)
        self.assertTrue(errors)

    # Regression caught: Harnesses with zero cover properties (missing cover
    # summary or 0 of 0) must fail closed so empty/vacuous harnesses cannot pass.
    def test_rejects_zero_or_missing_cover_properties(self) -> None:
        no_covers = "SUMMARY:\n ** 0 of 10 failed\nVERIFICATION:- SUCCESSFUL\n"
        ok, errors = kani_gate.verify_kani_stdout(no_covers)
        self.assertFalse(ok)
        self.assertTrue(any("cover" in e.lower() for e in errors), errors)

        zero_covers = (
            "SUMMARY:\n ** 0 of 10 failed\n"
            " ** 0 of 0 cover properties satisfied\n"
            "VERIFICATION:- SUCCESSFUL\n"
        )
        ok_zero, errors_zero = kani_gate.verify_kani_stdout(zero_covers)
        self.assertFalse(ok_zero)
        self.assertTrue(any("cover" in e.lower() for e in errors_zero), errors_zero)

    # Regression caught: Kani 0.68/0.69 prints VERIFICATION:- SUCCESSFUL even
    # when only 1 of 2 cover properties are satisfied; gate MUST fail closed.
    def test_rejects_partial_cover_properties(self) -> None:
        partial = (
            "SUMMARY:\n ** 0 of 12 failed\n"
            " ** 1 of 2 cover properties satisfied\n"
            "VERIFICATION:- SUCCESSFUL\n"
        )
        ok, errors = kani_gate.verify_kani_stdout(partial)
        self.assertFalse(ok)
        self.assertTrue(any("1 of 2" in e for e in errors), errors)

    # Regression caught: Any UNSATISFIABLE, UNREACHABLE, or UNDETERMINED status
    # printed in Kani stdout must fail closed even alongside SUCCESSFUL.
    def test_rejects_forbidden_statuses_in_stdout(self) -> None:
        for status in ("UNSATISFIABLE", "UNREACHABLE", "UNDETERMINED"):
            stdout = (
                f"Check 3: foo.cover.1\n\t - Status: {status}\n"
                " ** 2 of 2 cover properties satisfied\n"
                "VERIFICATION:- SUCCESSFUL\n"
            )
            ok, errors = kani_gate.verify_kani_stdout(stdout)
            self.assertFalse(ok, f"expected {status} to fail")
            self.assertTrue(any(status in e for e in errors), errors)

    # Regression caught: Loop unwinding assertion failures are inconclusive and
    # must fail closed, while passing unwinding assertions (Status: SUCCESS)
    # printed by real Kani 0.68/0.69 must be accepted.
    def test_rejects_unwinding_assertion_failure_in_stdout(self) -> None:
        passing_unwind = (
            "Check 1: loop.unwind.0\n\t - Status: SUCCESS\n"
            '\t - Description: "unwinding assertion loop 0"\n'
            " ** 1 of 1 cover properties satisfied\n"
            "VERIFICATION:- SUCCESSFUL\n"
        )
        ok_pass, errs_pass = kani_gate.verify_kani_stdout(passing_unwind)
        self.assertTrue(ok_pass, f"passing unwinding check must not false-positive: {errs_pass}")

        stdout = (
            "Check 1: loop.unwind.0\n\t - Status: FAILURE\n"
            '\t - Description: "unwinding assertion loop 0"\n'
            " ** 1 of 1 cover properties satisfied\n"
            "VERIFICATION:- SUCCESSFUL\n"
        )
        ok, errors = kani_gate.verify_kani_stdout(stdout)
        self.assertFalse(ok)
        self.assertTrue(any("unwinding" in e.lower() for e in errors), errors)

    # Regression caught: Passing soundness-disabling unwind/default-check flags
    # silently destroys Kani loop soundness and must be unconditionally rejected.
    def test_rejects_soundness_disabling_flags(self) -> None:
        forbidden = (
            "--" + "-".join(("no", "unwinding", "checks")),
            "--" + "-".join(("no", "default", "checks")),
            "--" + "-".join(("fail", "on", "uncovered")),
        )
        for bad_flag in forbidden:
            ok, errors = kani_gate.verify_kani_stdout(
                VALID_KANI_STDOUT, extra_args=[bad_flag]
            )
            self.assertFalse(ok, f"expected {bad_flag} to be rejected")
            self.assertTrue(any(bad_flag in e for e in errors), errors)

    # Regression caught (F-001): Real Kani 0.68/0.69 --export-json schema
    # (error_details, property_details, verification_results.results[*].checks)
    # must pass when valid (allowing benign dead-branch compiler bounds checks)
    # and fail closed on empty/unknown JSON, has_errors, bad property_details
    # counts, uncovered/unsatisfiable covers, or unreachable user assertions.
    def test_validates_real_kani_068_export_json_schema_fail_closed(self) -> None:
        valid = make_real_kani_068_json()
        ok, errors = kani_gate.verify_kani_stdout(REAL_KANI_TERSE_STDOUT, json_report=valid)
        self.assertTrue(ok, f"real Kani 0.68 JSON must pass: {errors}")

        # Unknown / empty JSON object must fail closed (never silently return []).
        ok_empty, errs_empty = kani_gate.verify_kani_stdout(VALID_KANI_STDOUT, json_report={})
        self.assertFalse(ok_empty)
        self.assertTrue(any("schema" in e.lower() for e in errs_empty), errs_empty)

        # Unreachable USER assert ("assertion failed: x == 42") must fail closed!
        unreach_assert = copy.deepcopy(valid)
        unreach_assert["verification_results"]["results"][0]["checks"][0]["status"] = "Unreachable"
        unreach_assert["verification_results"]["results"][0]["checks"][0]["description"] = (
            "assertion failed: x == 42"
        )
        ok_ua, errs_ua = kani_gate.verify_kani_stdout(
            REAL_KANI_TERSE_STDOUT, json_report=unreach_assert
        )
        self.assertFalse(ok_ua)
        self.assertTrue(any("UNREACHABLE" in e and "x == 42" in e for e in errs_ua), errs_ua)

        # Unreachable or Unsatisfiable cover property must fail closed!
        bad_cover = copy.deepcopy(valid)
        bad_cover["verification_results"]["results"][0]["checks"][2]["status"] = "Unreachable"
        ok_cov, errs_cov = kani_gate.verify_kani_stdout(
            REAL_KANI_TERSE_STDOUT, json_report=bad_cover
        )
        self.assertFalse(ok_cov)
        self.assertTrue(any("cover" in e.lower() for e in errs_cov), errs_cov)

        # error_details[*].has_errors == True must fail closed!
        has_err = copy.deepcopy(valid)
        has_err["error_details"][0]["has_errors"] = True
        ok_he, errs_he = kani_gate.verify_kani_stdout(REAL_KANI_TERSE_STDOUT, json_report=has_err)
        self.assertFalse(ok_he)
        self.assertTrue(any("has_errors" in e for e in errs_he), errs_he)

        # property_details counts > 0 for failed/unsatisfiable/undetermined/solver_error/uncovered fail closed!
        for bad_key in ("failed", "unsatisfiable", "undetermined", "solver_error", "uncovered"):
            bad_pd = copy.deepcopy(valid)
            bad_pd["property_details"][0]["property_details"][bad_key] = 1
            ok_pd, errs_pd = kani_gate.verify_kani_stdout(
                REAL_KANI_TERSE_STDOUT, json_report=bad_pd
            )
            self.assertFalse(ok_pd, f"expected property_details.{bad_key}=1 to fail")
            self.assertTrue(any(bad_key in e for e in errs_pd), errs_pd)

        # Zero satisfied covers in property_details must fail closed!
        zero_sat = copy.deepcopy(valid)
        zero_sat["property_details"][0]["property_details"]["satisfied"] = 0
        ok_zs, errs_zs = kani_gate.verify_kani_stdout(REAL_KANI_TERSE_STDOUT, json_report=zero_sat)
        self.assertFalse(ok_zs)
        self.assertTrue(any("satisfied" in e for e in errs_zs), errs_zs)

    # Regression caught: Legacy {"properties": [...]} test fixtures stay supported.
    def test_validates_legacy_export_json_properties(self) -> None:
        good_json = {
            "properties": [
                {"name": "assert.1", "status": "SUCCESS"},
                {"name": "cover.1", "status": "SATISFIED"},
            ]
        }
        ok, errors = kani_gate.verify_kani_stdout(
            VALID_KANI_STDOUT, json_report=good_json
        )
        self.assertTrue(ok, errors)

        for bad_status in ("UNSATISFIABLE", "UNREACHABLE", "UNDETERMINED", "FAILURE"):
            bad_json = {
                "properties": [
                    {"name": "assert.1", "status": "SUCCESS"},
                    {"name": "cover.1", "status": bad_status},
                ]
            }
            ok_bad, errors_bad = kani_gate.verify_kani_stdout(
                VALID_KANI_STDOUT, json_report=bad_json
            )
            self.assertFalse(ok_bad, f"expected JSON status {bad_status} to fail")
            self.assertTrue(any(bad_status in e for e in errors_bad), errors_bad)


class KaniGateRunnerAndVacuityTests(unittest.TestCase):
    # Regression caught (F-001): run_harness_gate MUST pass `-Z unstable-options --export-json`
    # (never invalid `-Z export-json`) and fail closed if the JSON report file is missing.
    def test_run_harness_gate_uses_unstable_options_and_requires_written_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "kani_out.json"
            recorded_cmds: list[list[str]] = []

            def fake_run_missing_json(args, extra_env=None):
                recorded_cmds.append(list(args))
                return subprocess.CompletedProcess(
                    ["cargo", "kani", *args], 0, stdout=REAL_KANI_TERSE_STDOUT, stderr=""
                )

            with mock.patch.object(kani_gate, "_run_kani", side_effect=fake_run_missing_json):
                ok_missing, errs_missing = kani_gate.run_harness_gate(
                    "prove_fail_closed_capacity_overflow", export_json_path=json_path
                )

            self.assertFalse(ok_missing, "missing requested JSON file must fail closed")
            self.assertTrue(any("not written" in e for e in errs_missing), errs_missing)
            self.assertEqual(len(recorded_cmds), 1)
            cmd = recorded_cmds[0]
            self.assertIn("-Z", cmd)
            z_idx = cmd.index("-Z")
            self.assertEqual(cmd[z_idx + 1], "unstable-options")
            self.assertIn("--export-json", cmd)

            # Now simulate Kani writing valid 0.68 JSON + failing vacuity probe -> PASS.
            recorded_cmds.clear()

            def fake_run_ok(args, extra_env=None):
                recorded_cmds.append(list(args))
                if extra_env and "vacuity_probe" in extra_env.get("RUSTFLAGS", ""):
                    return subprocess.CompletedProcess(
                        ["cargo", "kani", *args], 1, stdout=VALID_VACUITY_STDOUT, stderr=""
                    )
                json_path.write_text(json.dumps(make_real_kani_068_json()), encoding="utf-8")
                return subprocess.CompletedProcess(
                    ["cargo", "kani", *args], 0, stdout=REAL_KANI_TERSE_STDOUT, stderr=""
                )

            with mock.patch.object(kani_gate, "_run_kani", side_effect=fake_run_ok):
                ok_pass, errs_pass = kani_gate.run_harness_gate(
                    "prove_fail_closed_capacity_overflow", export_json_path=json_path
                )
            self.assertTrue(ok_pass, f"expected valid run_harness_gate to pass: {errs_pass}")
            self.assertEqual(len(recorded_cmds), 2)

    # Regression caught: KaPilot vacuity probe must fail with non-zero exit AND
    # VERIFICATION:- FAILED; a passing vacuity probe proves contradictory assumes.
    def test_vacuity_probe_accepts_expected_failure(self) -> None:
        ok, errors = kani_gate.verify_vacuity_probe(1, VALID_VACUITY_STDOUT)
        self.assertTrue(ok, errors)
        self.assertEqual(errors, [])

    def test_vacuity_probe_rejects_passing_or_ambiguous_runs(self) -> None:
        ok_zero, errs_zero = kani_gate.verify_vacuity_probe(0, VALID_KANI_STDOUT)
        self.assertFalse(ok_zero)
        self.assertTrue(
            any("vacuous" in e.lower() or "exit" in e.lower() for e in errs_zero), errs_zero
        )

        ok_missing, errs_missing = kani_gate.verify_vacuity_probe(1, "compiler error: syntax\n")
        self.assertFalse(ok_missing)
        self.assertTrue(any("VERIFICATION:- FAILED" in e for e in errs_missing), errs_missing)

        ok_succ, errs_succ = kani_gate.verify_vacuity_probe(1, VALID_KANI_STDOUT)
        self.assertFalse(ok_succ)
        self.assertTrue(errs_succ)


class KaniGateCliTests(unittest.TestCase):
    # Regression caught: CLI offline file-parsing mode (--parse-stdout,
    # --parse-json, --vacuity-stdout) must exit 0 only when all gates pass and
    # exit non-zero with explicit diagnostics otherwise.
    def test_cli_parse_mode_passes_and_fails_with_explicit_diagnostics(self) -> None:
        script = REPO_ROOT / "scripts" / "kani_gate.py"
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            good_out = td / "good.out"
            good_json = td / "good.json"
            vac_out = td / "vac.out"
            bad_out = td / "bad.out"
            unreach_json = td / "unreach.json"

            good_out.write_text(REAL_KANI_TERSE_STDOUT, encoding="utf-8")
            good_json.write_text(json.dumps(make_real_kani_068_json()), encoding="utf-8")
            vac_out.write_text(VALID_VACUITY_STDOUT, encoding="utf-8")
            bad_out.write_text(
                "** 1 of 3 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n",
                encoding="utf-8",
            )
            bad_doc = make_real_kani_068_json()
            bad_doc["verification_results"]["results"][0]["checks"][0]["status"] = "Unreachable"
            bad_doc["verification_results"]["results"][0]["checks"][0]["description"] = (
                "assertion failed: x == 42"
            )
            unreach_json.write_text(json.dumps(bad_doc), encoding="utf-8")

            pass_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script),
                    "--parse-stdout",
                    str(good_out),
                    "--parse-json",
                    str(good_json),
                    "--vacuity-stdout",
                    str(vac_out),
                    "--vacuity-exit-code",
                    "1",
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(
                pass_proc.returncode,
                0,
                f"expected exit 0, got {pass_proc.returncode}:\n{pass_proc.stdout}\n{pass_proc.stderr}",
            )

            # Real Kani 0.68 terse stdout + JSON containing unreachable user assert MUST fail!
            unreach_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script),
                    "--parse-stdout",
                    str(good_out),
                    "--parse-json",
                    str(unreach_json),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(unreach_proc.returncode, 0)
            self.assertIn("UNREACHABLE", unreach_proc.stdout + unreach_proc.stderr)

            fail_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script),
                    "--parse-stdout",
                    str(bad_out),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(fail_proc.returncode, 0)
            self.assertIn("1 of 3", fail_proc.stdout + fail_proc.stderr)

            vac_fail_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script),
                    "--parse-stdout",
                    str(good_out),
                    "--vacuity-stdout",
                    str(good_out),
                    "--vacuity-exit-code",
                    "0",
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(vac_fail_proc.returncode, 0)
            self.assertIn("vacuity", (vac_fail_proc.stdout + vac_fail_proc.stderr).lower())


if __name__ == "__main__":
    unittest.main()
