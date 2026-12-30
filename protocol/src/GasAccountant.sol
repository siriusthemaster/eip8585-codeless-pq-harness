// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice EIP-8141 prefix and floor arithmetic. Protocol charges are the
///         constants in EIP-8141. Execution numbers passed in are measured
///         elsewhere and labeled by the caller.
library GasAccountant {
    uint256 internal constant MAX_VERIFY_GAS = 100_000;
    uint256 internal constant SECP_GAS = 3_000;
    uint256 internal constant LEAN_GAS = 23_500;
    uint256 internal constant WARM_ACCESS = 100;
    uint256 internal constant COLD_ACCESS = 3_000;
    uint256 internal constant LEAN_PROOF_BYTES = 6_772;
    uint256 internal constant SECP_PROOF_BYTES = 65;
    uint256 internal constant PROOF_FLOOR_GAS_PER_BYTE = 48;
    uint256 internal constant FLOOR_GAS_PER_BYTE = 64;
    uint256 internal constant FRAME_TX_INTRINSIC = 9_000;

    function protocolProofLimit(uint256 verifierGas, bool cold) internal pure returns (uint256) {
        return verifierGas + (cold ? COLD_ACCESS : WARM_ACCESS);
    }

    function leftUnderCap(uint256 prefixGas) internal pure returns (uint256) {
        if (prefixGas >= MAX_VERIFY_GAS) return 0;
        return MAX_VERIFY_GAS - prefixGas;
    }

    function exceedsCap(uint256 prefixGas) internal pure returns (bool) {
        return prefixGas > MAX_VERIFY_GAS;
    }
}
