// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Optimized pure-context threshold verifier.
///         Same proof-frame fallback entry as PureThresholdVerifier.
///         Differences, all still uniquely decodable:
///           - HASCLAIM stops once t distinct member claims are found
///           - remaining members are still parsed, so trailing bytes and
///             duplicates anywhere in the list still revert
///           - compact members: verifier (20) || key, with key length 40 for
///             0x81a3 and 32 otherwise
///           - member addresses and keys are loaded with assembly
///         virtual_key = keccak256(proof).
///         Foundry HASCLAIM stand-in matches PureThresholdVerifier.
contract OptThresholdVerifier {
    error BadInput();
    error BadKey();
    error Threshold();
    error Duplicate();

    address internal constant LEAN = address(0x81a3);

    fallback() external {
        _verify(msg.data);
    }

    function _verify(bytes calldata data) internal {
        if (data.length < 76) revert BadInput();
        uint8 klen = uint8(data[0]);
        uint8 mlen = uint8(data[1]);
        if (klen != 32 || mlen < 32 || mlen > 64) revert BadInput();
        uint256 proofAt = 34 + uint256(mlen);
        if (data.length < proofAt + 2) revert BadInput();

        bytes32 key;
        assembly {
            key := calldataload(2)
        }
        if (key != keccak256(data[proofAt:])) revert BadKey();

        uint8 t = uint8(data[proofAt]);
        uint8 n = uint8(data[proofAt + 1]);
        if (t == 0 || n == 0 || t > n) revert BadInput();

        uint256 found = 0;
        uint256 offset = proofAt + 2;
        bytes32[] memory seen = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            if (offset + 20 > data.length) revert BadInput();
            address verifier;
            assembly {
                verifier := shr(96, calldataload(offset))
            }
            uint256 mk = verifier == LEAN ? 40 : 32;
            offset += 20;
            if (offset + mk > data.length) revert BadInput();

            bytes32 id;
            assembly {
                let ptr := mload(0x40)
                mstore(ptr, shl(96, verifier))
                calldatacopy(add(ptr, 20), offset, mk)
                id := keccak256(ptr, add(20, mk))
            }
            for (uint256 j = 0; j < i; j++) {
                if (seen[j] == id) revert Duplicate();
            }
            seen[i] = id;

            if (found < t) {
                if (_hasClaimCalldata(verifier, data, offset, mk, 34, mlen)) found++;
            }
            offset += mk;
        }
        if (offset != data.length) revert BadInput();
        if (found < t) revert Threshold();
    }

    function _hasClaimCalldata(
        address verifier,
        bytes calldata,
        uint256 keyAt,
        uint256 keyLen,
        uint256 msgAt,
        uint256 msgLen
    ) internal virtual returns (bool) {
        assembly {
            let ptr := mload(0x40)
            mstore8(ptr, keyLen)
            mstore8(add(ptr, 1), msgLen)
            calldatacopy(add(ptr, 2), keyAt, keyLen)
            calldatacopy(add(add(ptr, 2), keyLen), msgAt, msgLen)
            mstore(0x40, add(ptr, add(2, add(keyLen, msgLen))))
        }
        verifier;
        return true;
    }
}
