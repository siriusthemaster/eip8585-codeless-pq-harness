// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Vm.sol";

/// @notice Looks up a precomputed leanSPHINCS signature. forge test reads this
///         table and does not call the Python signer.
library SignTable {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function load(string memory seed, bytes memory message) internal view returns (bytes memory sig, bytes memory pk) {
        string memory table = vm.readFile("fixtures/sign_table.json");
        uint256 n = vm.parseJsonArrayLength(table, ".sigs");
        bytes32 seedHash = keccak256(bytes(seed));
        bytes32 msgHash = keccak256(message);
        for (uint256 i = 0; i < n; i++) {
            string memory idx = vm.toString(i);
            string memory rowSeed = vm.parseJsonString(table, string.concat(".sigs[", idx, "].seed"));
            bytes memory rowMsg = vm.parseJsonBytes(table, string.concat(".sigs[", idx, "].msg"));
            if (keccak256(bytes(rowSeed)) == seedHash && keccak256(rowMsg) == msgHash) {
                sig = vm.parseJsonBytes(table, string.concat(".sigs[", idx, "].sig"));
                pk = vm.parseJsonBytes(table, string.concat(".sigs[", idx, "].pk"));
                return (sig, pk);
            }
        }
        revert("missing sign_table entry");
    }
}
