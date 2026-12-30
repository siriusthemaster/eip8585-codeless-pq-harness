#!/usr/bin/env python3
"""Read-only check of hegota-devnet-1 and a local 0x06 encoder.

Sends no transaction and deploys nothing. urllib is avoided because the public
RPC rejects that client; requests use curl with a User-Agent.

The public RPC is a load balancer. Some upstreams omit frames and
frameReceipts, so those reads retry until the fields appear.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from frame_tx import (  # noqa: E402
    LEANSPHINCS_VERIFIER,
    MODE_PROOF,
    MODE_SENDER,
    MODE_VERIFY,
    encode_claim,
    encode_frame,
    encode_payload,
    encode_typed,
    public_mempool_proof_targets_ok,
)

RPC = "https://rpc.hegota-devnet-1.ethpandaops.io/"
EXPECTED_CHAIN = 702633016
SET_KEY_TX = "0x360bc21df9d25a47e598b20af250dba942dc7de89cc825e637da470d6eddf8a7"
OUT = Path(__file__).resolve().parents[1] / "out" / "live-hegota.json"


def rpc(method: str, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []})
    raw = subprocess.check_output(
        [
            "curl",
            "-sS",
            "-m",
            "30",
            "-A",
            "curl/8.5",
            "-H",
            "content-type: application/json",
            "--data",
            body,
            RPC,
        ]
    )
    payload = json.loads(raw)
    if payload.get("error"):
        raise RuntimeError(payload["error"])
    return payload["result"]


def rpc_until(method: str, params, pred, tries: int = 12):
    last = None
    for _ in range(tries):
        last = rpc(method, params)
        if pred(last):
            return last
        time.sleep(0.35)
    raise RuntimeError(f"{method} did not return the required frame fields")


def hex_int(value) -> int:
    if value is None:
        raise RuntimeError("missing hex int")
    return int(value, 16)


def frame_summary(tx, receipt) -> list[dict]:
    frames = tx.get("frames") or []
    receipts = receipt.get("frameReceipts") or []
    out = []
    for i, frame in enumerate(frames):
        rec = receipts[i] if i < len(receipts) else {}
        out.append(
            {
                "mode": frame.get("mode"),
                "flags": frame.get("flags"),
                "target": frame.get("target"),
                "execution_limit": hex_int(frame.get("executionGas")),
                "execution_used": hex_int(rec.get("executionGasUsed") or rec.get("gasUsed")),
                "state_used": hex_int(rec.get("stateGasUsed") or "0x0"),
                "frame_gas_used": hex_int(rec.get("gasUsed")),
                "data_bytes": (len(frame.get("data") or "0x") - 2) // 2,
            }
        )
    return out


def load_tx(tx_hash: str):
    tx = rpc_until("eth_getTransactionByHash", [tx_hash], lambda t: t and t.get("frames"))
    receipt = rpc_until("eth_getTransactionReceipt", [tx_hash], lambda t: t and t.get("frameReceipts"))
    return tx, receipt


def find_spend(head: int) -> dict:
    for number in range(head, max(head - 40, 0), -1):
        block = rpc_until(
            "eth_getBlockByNumber",
            [hex(number), True],
            lambda b: b
            and all(
                (not isinstance(tx, dict))
                or tx.get("type") not in ("0x6", "0x06")
                or tx.get("frames")
                for tx in (b.get("transactions") or [])
            ),
        )
        for tx in block.get("transactions") or []:
            if not isinstance(tx, dict) or tx.get("type") not in ("0x6", "0x06"):
                continue
            frames = tx.get("frames") or []
            targets = [f.get("target") for f in frames]
            if "0x00000000000000000000000000000000000081a3" not in targets:
                continue
            if any(f.get("mode") in ("0x1", "0x01") for f in frames) and not any(
                (f.get("data") or "").startswith("0x01") and f.get("mode") in ("0x2", "0x02") for f in frames
            ):
                receipt = rpc_until(
                    "eth_getTransactionReceipt", [tx["hash"]], lambda t: t and t.get("frameReceipts")
                )
                code = rpc("eth_getCode", [tx["from"], hex(number)])
                return {
                    "hash": tx["hash"],
                    "block": number,
                    "from": tx["from"],
                    "sender_code_bytes": (len(code) - 2) // 2,
                    "sender_code": code,
                    "frames": frame_summary(tx, receipt),
                    "receipt_gas_used": hex_int(receipt["gasUsed"]),
                }
    raise RuntimeError("no lean spend with a VERIFY frame in the recent head")


def main() -> None:
    chain_hex = rpc("eth_chainId")
    chain_id = int(chain_hex, 16)
    if chain_id != EXPECTED_CHAIN:
        raise SystemExit(f"chain id {chain_id} != {EXPECTED_CHAIN}; not printing addresses")

    block_hex = rpc("eth_blockNumber")
    block_number = int(block_hex, 16)
    latest = rpc_until(
        "eth_getBlockByNumber",
        ["latest", True],
        lambda b: b
        and all(
            (not isinstance(tx, dict)) or tx.get("type") not in ("0x6", "0x06") or tx.get("frames")
            for tx in (b.get("transactions") or [])
        ),
    )
    codes = {}
    for addr in (
        "0x00000000000000000000000000000000000081a1",
        "0x00000000000000000000000000000000000081a3",
        "0x0000000000000000000000000000000000008141",
    ):
        code = rpc("eth_getCode", [addr, "latest"])
        codes[addr] = (len(code) - 2) // 2

    sample = None
    for tx in latest.get("transactions") or []:
        if isinstance(tx, dict) and tx.get("type") in ("0x6", "0x06"):
            sample = tx
            break
    if sample is None:
        raise SystemExit("no type 0x06 transaction in the latest block")

    frames = sample.get("frames") or []
    proof = next((f for f in frames if f.get("mode") in ("0x3", "0x03")), None)

    set_tx, set_receipt = load_tx(SET_KEY_TX)
    set_frames = frame_summary(set_tx, set_receipt)
    set_code = rpc("eth_getCode", [set_tx["from"], "latest"])
    spend = find_spend(block_number)

    sender = bytes.fromhex(sample["from"][2:])
    modeled = [
        encode_frame(
            MODE_PROOF,
            0,
            LEANSPHINCS_VERIFIER,
            23600,
            0,
            0,
            encode_claim(bytes([1]) + bytes(39), bytes(40)) + bytes(6772),
        ),
        encode_frame(MODE_VERIFY, 0x3, sender, 25000, 0, 0, b""),
        encode_frame(MODE_SENDER, 0, sender, 30000, 0, 0, b""),
    ]
    typed = encode_typed(encode_payload(chain_id, 0, sender, modeled, 10**15, 1))
    threshold_frames = [
        encode_frame(MODE_PROOF, 0, bytes.fromhex("11" * 20), 50000, 0, 0, encode_claim(bytes([1]) + bytes(31), bytes(40))),
        encode_frame(MODE_VERIFY, 0x3, sender, 25000, 0, 0, b""),
    ]

    report = {
        "rpc": RPC,
        "chain_id": chain_id,
        "block_number": block_number,
        "block_hash": latest["hash"],
        "latest_tx_count": len(latest.get("transactions") or []),
        "verifier_code_bytes": codes,
        "sample_type06": {
            "hash": sample["hash"],
            "from": sample["from"],
            "nonce": sample["nonce"],
            "frame_count": len(frames),
            "proof_target": None if proof is None else proof.get("target"),
            "proof_execution_gas": None if proof is None else proof.get("executionGas"),
            "verify_flags": next((f.get("flags") for f in frames if f.get("mode") in ("0x1", "0x01")), None),
        },
        "set_key": {
            "hash": SET_KEY_TX,
            "block": hex_int(set_tx["blockNumber"]),
            "from": set_tx["from"],
            "sender_code": set_code,
            "frames": set_frames,
            "receipt_gas_used": hex_int(set_receipt["gasUsed"]),
        },
        "lean_spend": spend,
        "local_typed_prefix": "0x" + typed[:1].hex(),
        "local_typed_bytes": len(typed),
        "modeled_protocol_proofs_admitted_by_rule_1": public_mempool_proof_targets_ok(modeled),
        "contract_verifier_admitted_by_rule_1": public_mempool_proof_targets_ok(threshold_frames),
        "sent_transaction": False,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
