// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Pure-context threshold verifier for an EIP-8141 proof frame.
///         No storage, no constructor, no external calls. The proof-frame
///         entry is the fallback. Calldata is the resolved claim followed by
///         the proof: klen || mlen || key || msg || proof.
///
///         Member encoding, labeled as the harness encoding because EIP-8585
///         requires a uniquely decodable list and does not pin the bytes:
///           t (1) || n (1) || n * (verifier (20) || k (1) || key (k))
///         virtual_key = keccak256(proof).
///
///         EIP-8585 allows HASCLAIM in the pure context of a proof frame.
///         Foundry has no 0xb4, so this contract uses a stand-in that writes
///         the claim with assembly and returns true. Gas reports add the
///         EIP-8141 HASCLAIM opcode cost. The stand-in does not read a claim
///         table. Rejection of a missing claim is tested on
///         PureThresholdChecked, which is not the gas subject.
///
///         A successful call is the claim. Returning false would accept every
///         proof, so failure reverts.
contract PureThresholdVerifier {
    error BadInput();
    error BadKey();
    error Threshold();
    error Duplicate();

    fallback() external {
        _verify(msg.data);
    }

    function _verify(bytes calldata data) internal {
        if (data.length < 2) revert BadInput();
        uint8 klen = uint8(data[0]);
        uint8 mlen = uint8(data[1]);
        if (klen != 32 || mlen < 32 || mlen > 64) revert BadInput();
        if (data.length < 2 + uint256(klen) + uint256(mlen) + 2) revert BadInput();

        bytes calldata key = data[2:34];
        bytes calldata msgData = data[34:34 + mlen];
        bytes calldata proof = data[34 + mlen:];
        if (bytes32(key) != keccak256(proof)) revert BadKey();

        uint8 t = uint8(proof[0]);
        uint8 n = uint8(proof[1]);
        if (t == 0 || n == 0 || t > n) revert BadInput();

        uint256 offset = 2;
        uint256 found = 0;
        bytes32[] memory seen = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            if (offset + 21 > proof.length) revert BadInput();
            address verifier = address(bytes20(proof[offset:offset + 20]));
            uint8 mk = uint8(proof[offset + 20]);
            offset += 21;
            if (mk < 32 || mk > 64 || offset + mk > proof.length) revert BadInput();
            bytes calldata member = proof[offset:offset + mk];
            offset += mk;

            bytes32 id = keccak256(abi.encodePacked(verifier, member));
            for (uint256 j = 0; j < i; j++) {
                if (seen[j] == id) revert Duplicate();
            }
            seen[i] = id;

            if (_hasClaim(verifier, member, msgData)) found++;
        }
        if (offset != proof.length) revert BadInput();
        if (found < t) revert Threshold();
    }

    /// @dev Stand-in for HASCLAIM. Writes the claim slice in assembly so the
    ///      call pays memory expansion without a Solidity bytes allocation.
    ///      Returns true: the gas subject measures a success path in which
    ///      the member claims were already proved.
    function _hasClaim(address verifier, bytes calldata member, bytes calldata msgData)
        internal
        virtual
        returns (bool)
    {
        assembly {
            let ptr := mload(0x40)
            let klen := member.length
            let mlen := msgData.length
            mstore8(ptr, klen)
            mstore8(add(ptr, 1), mlen)
            calldatacopy(add(ptr, 2), member.offset, klen)
            calldatacopy(add(add(ptr, 2), klen), msgData.offset, mlen)
            mstore(0x40, add(ptr, add(2, add(klen, mlen))))
        }
        verifier;
        return true;
    }
}
