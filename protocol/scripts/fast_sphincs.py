"""Fast Keccak/SHAKE wrappers around the vendored leanSPHINCS reference signer.

The reference file protocol/vendor/lean-sphincs/sphincs.py is the ethereum/lean-sphincs
Python signer. Its pure-Python Keccak is correct and slow. This module replaces
keccak256 and shake256 with hashlib / pycryptodome after checking they match the
reference on the empty input, then re-exports keygen, sign and verify.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

from Crypto.Hash import keccak as _keccak

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vendor" / "lean-sphincs"))
import sphincs as _sphincs  # noqa: E402


def keccak256(data: bytes) -> bytes:
    h = _keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def shake256(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)


if keccak256(b"") != _sphincs.keccak256(b""):
    raise RuntimeError("pycryptodome keccak256 does not match the reference signer")
if shake256(b"", 4) != _sphincs.shake256(b"", 4):
    raise RuntimeError("hashlib shake256 does not match the reference signer")

_sphincs.keccak256 = keccak256
_sphincs.shake256 = shake256

keygen = _sphincs.keygen
sign = _sphincs.sign
verify = _sphincs.verify
STANDARD = _sphincs.STANDARD
SIG = _sphincs.SIG
MSG_LEN = _sphincs.MSG_LEN
