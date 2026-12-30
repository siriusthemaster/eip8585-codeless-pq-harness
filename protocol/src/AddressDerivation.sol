// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice EIP-8585 address derivation: keccak256(0x50 || verifier || key)[12:].
library AddressDerivation {
    bytes1 internal constant MAGIC = 0x50;

    function derive(address verifier, bytes memory key) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(MAGIC, verifier, key)))));
    }

    function preimage(address verifier, bytes memory key) internal pure returns (bytes memory) {
        return abi.encodePacked(MAGIC, verifier, key);
    }
}
