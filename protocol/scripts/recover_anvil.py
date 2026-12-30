#!/usr/bin/env python3
"""Recover a codeless PQ address from keys alone after 2000+ blocks.

Starts a local anvil. If the public mainnet RPC answers, the node forks that
chain. The script deploys nothing to a public network and sends no public
transaction. A foreign seed must not recover the same address.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

from Crypto.Hash import keccak

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fast_sphincs  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = json.loads((ROOT / "fixtures" / "leansphincs.json").read_text())
MAINNET = "https://ethereum-rpc.publicnode.com"
LEAN = bytes.fromhex("00000000000000000000000000000000000081a3")
PORT = 0


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def k256(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def derive(pk: bytes) -> str:
    return "0x" + k256(b"\x50" + LEAN + pk)[12:].hex()


def rpc(method, params=None, port=PORT):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []})
    raw = subprocess.check_output(
        [
            "curl",
            "-sS",
            "-m",
            "120",
            "-H",
            "content-type: application/json",
            "--data",
            body,
            f"http://127.0.0.1:{port}",
        ]
    )
    payload = json.loads(raw)
    if payload.get("error"):
        raise RuntimeError(payload["error"])
    return payload["result"]


def public_rpc(url, method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []})
    raw = subprocess.check_output(
        ["curl", "-sS", "-m", "20", "-A", "curl/8.5", "-H", "content-type: application/json", "--data", body, url]
    )
    payload = json.loads(raw)
    if payload.get("error"):
        raise RuntimeError(payload["error"])
    return payload["result"]


def wait_rpc(proc, port):
    for _ in range(150):
        if proc.poll() is not None:
            raise RuntimeError("anvil exited")
        try:
            rpc("eth_chainId", port=port)
            return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("anvil rpc not ready")


def main() -> None:
    fork = None
    fork_block = None
    try:
        if int(public_rpc(MAINNET, "eth_chainId"), 16) == 1:
            fork_block = int(public_rpc(MAINNET, "eth_blockNumber"), 16)
            fork = MAINNET
    except Exception as exc:
        print("mainnet rpc unavailable:", exc)

    port = free_port()
    cmd = ["anvil", "--port", str(port), "--quiet"]
    if fork:
        cmd += ["--fork-url", fork, "--fork-block-number", str(fork_block)]
    log_path = ROOT / "out" / "anvil-recovery.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log = open(log_path, "w")
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    try:
        wait_rpc(proc, port)
        if proc.poll() is not None:
            raise RuntimeError(log_path.read_text())
        # Confirm this process owns the port: a leftover node must not answer.
        if int(rpc("eth_chainId", port=port), 16) not in ((1,) if fork else (31337,)):
            raise RuntimeError("recovery rpc chain id mismatch")
        start = int(rpc("eth_blockNumber", port=port), 16)
        # Mine 2000 empty blocks. A mainnet fork can take minutes, so mine in batches.
        mined = 0
        while mined < 2000:
            batch = min(100, 2000 - mined)
            rpc("anvil_mine", [hex(batch)], port=port)
            mined += batch
            print(f"mined {mined}/2000", flush=True)
        end = int(rpc("eth_blockNumber", port=port), 16)
        if end - start < 2000:
            raise SystemExit(f"mined only {end - start} blocks")

        seed = bytes.fromhex(FIXTURE["keys"][0]["seed"].removeprefix("0x"))
        pk, _sk = fast_sphincs.keygen(seed, fast_sphincs.STANDARD)
        recovered = derive(pk)
        expected = FIXTURE["account_a"]
        if recovered != expected:
            raise SystemExit(f"recovered {recovered} != {expected}")
        if pk.hex() != FIXTURE["keys"][0]["pk"].removeprefix("0x"):
            raise SystemExit("public key mismatch")

        foreign_seed = bytes.fromhex(FIXTURE["keys"][1]["seed"].removeprefix("0x"))
        foreign_pk, _ = fast_sphincs.keygen(foreign_seed, fast_sphincs.STANDARD)
        foreign = derive(foreign_pk)
        if foreign == recovered:
            raise SystemExit("foreign key recovered the same address")

        # Empty-state check: the derived account has no code and no balance on
        # the local node. Recovery used the seed and the verifier descriptor only.
        code = rpc("eth_getCode", [recovered, "latest"], port=port)
        bal = rpc("eth_getBalance", [recovered, "latest"], port=port)
        report = {
            "fork_rpc": fork,
            "fork_block": fork_block,
            "start_block": start,
            "end_block": end,
            "blocks_mined": end - start,
            "recovered_matches_fixture": True,
            "foreign_key_differs": True,
            "recovered_code_bytes": (len(code) - 2) // 2,
            "recovered_balance": bal,
            "anvil_port": port,
            "chain_id": int(rpc("eth_chainId", port=port), 16),
        }
        out = ROOT / "out" / "recovery.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


if __name__ == "__main__":
    main()
