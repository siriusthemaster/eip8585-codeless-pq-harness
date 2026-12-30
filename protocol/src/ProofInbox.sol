// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FrameContext} from "./FrameContext.sol";
import {ILeanSphincs} from "./vendor/ILeanSphincs.sol";
import {LeanSphincs} from "./vendor/LeanSphincs.sol";

/// @notice Verifies real secp256k1 and leanSPHINCS proofs, then records the claim.
///         This stands in for an EIP-8141 PROOF frame. Verification is real.
///         Recording the claim is the modeled HASCLAIM table.
contract ProofInbox {
    address public constant SECP256K1_VERIFIER = address(0x81a1);
    address public constant LEANSPHINCS_VERIFIER = address(0x81a3);

    FrameContext public immutable ctx;
    ILeanSphincs public immutable lean;

    error BadProof();
    error BadKey();

    constructor(FrameContext ctx_, address leanVerifier) {
        ctx = ctx_;
        lean = LeanSphincs.requireValidVerifier(leanVerifier);
    }

    /// @param key 32-byte left-padded signer address.
    /// @param msgData 32-byte message, or 32 zero bytes for the signature hash.
    /// @param proof v (1) || r (32) || s (32), recovery id 0 or 1, low-s.
    function proveSecp(bytes calldata key, bytes calldata msgData, bytes calldata proof) external {
        if (key.length != 32 || msgData.length != 32 || proof.length != 65) revert BadProof();
        bytes32 digest = _resolve32(msgData);
        uint8 v = uint8(proof[0]);
        bytes32 r;
        bytes32 s;
        assembly {
            r := calldataload(add(proof.offset, 1))
            s := calldataload(add(proof.offset, 33))
        }
        if (v > 1) revert BadProof();
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) revert BadProof();
        address signer = ecrecover(digest, v + 27, r, s);
        if (signer == address(0)) revert BadProof();
        if (address(uint160(uint256(bytes32(key)))) != signer) revert BadKey();
        // high 12 bytes of a secp key must be zero
        for (uint256 i = 0; i < 12; i++) {
            if (key[i] != 0) revert BadKey();
        }
        ctx.recordClaim(SECP256K1_VERIFIER, key, msgData);
    }

    function proveLean(bytes calldata key, bytes calldata msgData, bytes calldata proof) external {
        if (key.length != 40 || msgData.length != 40 || proof.length != 6772) revert BadProof();
        bytes memory resolved = msgData;
        if (_allZero(msgData)) {
            resolved = ctx.sigHash40();
        }
        if (!lean.verify(key, resolved, proof)) revert BadProof();
        ctx.recordClaim(LEANSPHINCS_VERIFIER, key, msgData);
    }

    /// @notice Modeled contract-verifier proof frame. The verifier is called with
    ///         claim || proof. A successful call records the claim. This is not a
    ///         public-mempool admission: EIP-8141 structural rule 1 admits only
    ///         protocol verifiers in PROOF frames.
    function proveContract(address verifier, bytes calldata data) external {
        if (data.length < 2) revert BadProof();
        uint8 klen = uint8(data[0]);
        uint8 mlen = uint8(data[1]);
        if (klen < 32 || klen > 64 || mlen < 32 || mlen > 64) revert BadProof();
        if (data.length < 2 + uint256(klen) + uint256(mlen)) revert BadProof();
        (bool ok,) = verifier.call(data);
        if (!ok) revert BadProof();
        ctx.recordClaim(verifier, data[2:2 + klen], data[2 + klen:2 + klen + mlen]);
    }

    function _resolve32(bytes calldata msgData) internal view returns (bytes32 digest) {
        if (_allZeroCalldata(msgData)) return ctx.sigHash32();
        assembly {
            digest := calldataload(msgData.offset)
        }
    }

    function _allZero(bytes memory data) internal pure returns (bool) {
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] != 0) return false;
        }
        return true;
    }

    function _allZeroCalldata(bytes calldata data) internal pure returns (bool) {
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] != 0) return false;
        }
        return true;
    }
}
