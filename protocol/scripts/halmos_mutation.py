#!/usr/bin/env python3
"""Mutation test for Halmos checks.

Each mutant removes one guarded check in a real contract. The matching Halmos
check must then fail. A mutant that still passes means the check is tautological
or does not call the guard.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

MUTANTS = [
    {
        "name": "setKey_default_code",
        "file": "CodelessPQKeystore.sol",
        "old": "        if (!ctx.verifyRanDefaultCode()) revert NotDefaultCodeVerify();\n",
        "new": "        // mutated: default-code VERIFY guard removed\n",
        "function": "check_setKey_reverts_without_default_code_verify",
    },
    {
        "name": "r0_v",
        "file": "EcrecoverR0Shim.sol",
        "old": "        if (v != 27) return address(0);\n",
        "new": "        // mutated: v == 27 guard removed\n",
        "function": "check_r0_rejects_v_other_than_27",
    },
    {
        "name": "r0_s",
        "file": "EcrecoverR0Shim.sol",
        "old": "        if (uint256(s) >= 2 ** 160) return address(0);\n",
        "new": "        // mutated: s < 2**160 guard removed\n",
        "function": "check_r0_rejects_s_at_least_2_160",
    },
    {
        "name": "threshold_t_gt_n",
        "file": "ThresholdVerifier.sol",
        "old": "        if (t == 0 || n == 0 || t > n) revert BadInput();\n",
        "new": "        if (t == 0 || n == 0) revert BadInput();\n",
        "function": "check_threshold_rejects_t_above_n",
    },
    {
        "name": "plain_set_delegate_proof",
        "file": "EIP8586Dispatcher.sol",
        "old": "        if (!ctx.provesKey(verifierOf[account], keyOf[account])) revert NotProven();\n",
        "new": "        // mutated: key proof guard removed\n",
        "function": "check_plain_set_delegate_reverts_without_key_proof",
    },
    {
        "name": "r0_derivation",
        "file": "EcrecoverR0Shim.sol",
        "old": "            if (AddressDerivation.derive(verifier, key) != account) return address(0);\n",
        "new": "            // mutated: derivation guard removed\n",
        "function": "check_r0_rejects_key_that_does_not_derive",
    },
]


def run_halmos(function: str) -> int:
    cmd = [
        "halmos",
        "--contract",
        "HalmosChecks",
        "--function",
        function,
        "--loop",
        "64",
        "--solver-timeout-assertion",
        "20000",
    ]
    env = os.environ.copy()
    env["FOUNDRY_PROFILE"] = "halmos"
    proc = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, env=env)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    return proc.returncode


def main() -> None:
    backup = ROOT / "out" / "mutation-src"
    if backup.exists():
        shutil.rmtree(backup)
    shutil.copytree(SRC, backup)
    results = []
    try:
        for mutant in MUTANTS:
            path = SRC / mutant["file"]
            original = path.read_text()
            if mutant["old"] not in original:
                raise SystemExit(f"guard text missing in {mutant['file']}")
            path.write_text(original.replace(mutant["old"], mutant["new"], 1))
            code = run_halmos(mutant["function"])
            path.write_text(original)
            # A failing Halmos run is the expected outcome of a broken guard.
            ok = code != 0
            results.append((mutant["name"], ok, code))
            print(f"mutant {mutant['name']}: halmos_exit={code} failed_as_expected={ok}")
            if not ok:
                raise SystemExit(f"mutation {mutant['name']} did not fail")
    finally:
        if backup.exists():
            for mutant in MUTANTS:
                src = backup / mutant["file"]
                if src.exists():
                    (SRC / mutant["file"]).write_text(src.read_text())
    print("all mutants failed their Halmos checks")


if __name__ == "__main__":
    main()
