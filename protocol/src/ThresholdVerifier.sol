// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FrameContext} from "./FrameContext.sol";

/// @notice Contract verifier for EIP-8585 threshold keys.
///         Member encoding, labeled as the harness encoding because the draft
///         requires a uniquely decodable list and does not pin the bytes:
///           t (1) || n (1) || n * (verifier (20) || k (1) || key (k))
///         virtual_key = keccak256(t || members), members including the n byte.
///         The claim holds if HASCLAIM finds t distinct members over the claim message.
///         Failure reverts. A return of false would accept every proof.
contract ThresholdVerifier {
    FrameContext public immutable ctx;

    error BadInput();
    error BadKey();
    error Threshold();
    error Duplicate();

    constructor(FrameContext ctx_) {
        ctx = ctx_;
    }

    /// @dev Proof-frame calldata is claim || proof. The protocol calls this in the
    ///      pure context. HASCLAIM is modeled by FrameContext.
    fallback() external {
        _verify(msg.data);
    }

    function verifyCalldata(bytes calldata data) external view {
        _verify(data);
    }

    function virtualKey(bytes calldata proof) public pure returns (bytes32) {
        if (proof.length < 2) revert BadInput();
        return keccak256(proof);
    }

    function _verify(bytes calldata data) internal view {
        if (data.length < 2) revert BadInput();
        uint8 klen = uint8(data[0]);
        uint8 mlen = uint8(data[1]);
        if (klen < 32 || klen > 64 || mlen < 32 || mlen > 64) revert BadInput();
        if (data.length < 2 + uint256(klen) + uint256(mlen)) revert BadInput();
        bytes calldata key = data[2:2 + klen];
        bytes calldata msgData = data[2 + klen:2 + klen + mlen];
        bytes calldata proof = data[2 + klen + mlen:];
        if (proof.length < 2) revert BadInput();
        if (key.length != 32 || bytes32(key) != keccak256(proof)) revert BadKey();

        uint8 t = uint8(proof[0]);
        uint8 n = uint8(proof[1]);
        if (t == 0 || n == 0 || t > n) revert BadInput();

        uint256 offset = 2;
        uint256 found = 0;
        bytes32[] memory seen = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            (found, offset) = _countMember(proof, msgData, seen, i, found, offset);
        }
        if (offset != proof.length) revert BadInput();
        if (found < t) revert Threshold();
    }

    function _countMember(
        bytes calldata proof,
        bytes calldata msgData,
        bytes32[] memory seen,
        uint256 i,
        uint256 found,
        uint256 offset
    ) internal view returns (uint256, uint256) {
        if (offset + 21 > proof.length) revert BadInput();
        address verifier = address(bytes20(proof[offset:offset + 20]));
        uint8 mk = uint8(proof[offset + 20]);
        offset += 21;
        if (mk < 32 || mk > 64 || offset + mk > proof.length) revert BadInput();
        bytes memory member = proof[offset:offset + mk];
        offset += mk;
        bytes32 id = keccak256(abi.encodePacked(verifier, member));
        for (uint256 j = 0; j < i; j++) {
            if (seen[j] == id) revert Duplicate();
        }
        seen[i] = id;
        bytes memory message = msgData;
        if (ctx.hasClaim(verifier, member, message)) {
            found++;
        }
        return (found, offset);
    }
}
