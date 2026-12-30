# leanSPHINCS verifier and signer

Vendored from the public repository `ethereum/lean-sphincs`.

- `sphincs.py`: reference Python signer
- `leansphincs.hex`: EVM verifier runtime
- `leansphincs_initcode.hex`: deploy initcode
- `LICENSE-MIT` and `LICENSE-APACHE`: upstream licenses

Runtime codehash checked by `LeanSphincs.requireValidVerifier`:
`0x7f4f01064748f915da5d2761162d0899c90e50e4071630be24cde7e2200375ba`.

`fixtures/official_leansphincs.json` is the upstream vector `key0_0` from
`evm/test/LeanSphincs.t.sol`. The Foundry test verifies it on the EVM and
rejects a one-byte mutation of the signature.

`scripts/fast_sphincs.py` replaces the reference Keccak and SHAKE with
pycryptodome and hashlib only after both match the reference on the empty
input. hashlib `sha3_256` is NIST SHA3 and is not used.
