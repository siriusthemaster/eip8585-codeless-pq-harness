# Permit2 runtime code

`permit2.runtime.hex` is the runtime code of Permit2 as deployed on Ethereum
mainnet at `0x000000000022D473030F116dDEE9F6B43aC78BA3`. It was read with
`eth_getCode`. Length 9152 bytes. keccak256
`0xc67d1657868aa5146eaf24fb879fb1fdec3d2d493b3683a61c9c2f4fb2851131`.

The same runtime bytes were reused from the public repository
`siriusthemaster/ecrecover-lockout-harness`, which recorded that hash. This
harness etches those bytes locally and checks the hash in
`test_permit2CodeHash_isTheMainnetOne`. The etched code is not called for a
permit. Prague `ecrecover` still returns zero for `r = 0`, which
`test_mainnetPermit2_r0_failsOnPragueEcrecover` checks directly.

The EIP-2612, EIP-3009 and Permit2-style contracts in `src/permits/` are
fixtures. They rebuild the EIP-712 digest and recover the signer through
`EcrecoverR0Shim`. They are not the deployed Permit2 bytecode.
