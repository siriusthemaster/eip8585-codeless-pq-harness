// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PureThresholdVerifier} from "../src/PureThresholdVerifier.sol";
import {OptThresholdVerifier} from "../src/OptThresholdVerifier.sol";

/// @dev Lower bound: the HASCLAIM stand-in is removed. The loop still calls
///      the hook, and the hook returns true without building a claim.
contract PlainNoStandIn is PureThresholdVerifier {
    function _hasClaim(address, bytes calldata, bytes calldata) internal pure override returns (bool) {
        return true;
    }
}

contract OptNoStandIn is OptThresholdVerifier {
    function _hasClaimCalldata(address, bytes calldata, uint256, uint256, uint256, uint256)
        internal
        pure
        override
        returns (bool)
    {
        return true;
    }
}

/// @dev OptThresholdVerifier with one stand-in change: a member key whose
///      first byte is 0xff returns false. Fixture keys do not start with
///      0xff. The miss-first proofs put that member first.
contract OptThresholdMissFirst is OptThresholdVerifier {
    function _hasClaimCalldata(
        address verifier,
        bytes calldata data,
        uint256 keyAt,
        uint256 keyLen,
        uint256 msgAt,
        uint256 msgLen
    ) internal override returns (bool) {
        super._hasClaimCalldata(verifier, data, keyAt, keyLen, msgAt, msgLen);
        return data[keyAt] != 0xff;
    }
}

contract OptMissFirstNoStandIn is OptThresholdVerifier {
    function _hasClaimCalldata(address, bytes calldata data, uint256 keyAt, uint256, uint256, uint256)
        internal
        pure
        override
        returns (bool)
    {
        return data[keyAt] != 0xff;
    }
}

/// @notice Measures the proof-frame fallback of the pure verifiers.
///         Foundry cannot execute HASCLAIM. The minimal stand-in writes the
///         claim in assembly. The lower bound removes that stand-in. Each
///         charged figure adds the EIP-8141 opcode cost 3 + 3*ceil(len/32).
///         Isolate is disabled so lastFrameGas is the callee execution cost.
contract PureGasTest is Test {
    address constant LEAN = address(0x81a3);
    bytes sigHash40;
    string fixture;
    mapping(uint256 => bytes) leanPk;

    function setUp() public {
        sigHash40 = abi.encodePacked(keccak256("sig-hash-32"), bytes8(uint64(1)));
        fixture = vm.readFile("fixtures/leansphincs.json");
        for (uint256 i = 0; i < 4; i++) {
            leanPk[i] = vm.parseJsonBytes(fixture, string.concat(".keys[", vm.toString(i), "].pk"));
        }
    }

    function test_measurePureFallbackGas() public {
        require(!vm.isIsolateMode(), "measure with isolate disabled");
        string memory report = "";
        uint8[5] memory ts = [uint8(1), 2, 2, 3, 4];
        uint8[5] memory ns = [uint8(1), 2, 3, 4, 4];
        for (uint256 i = 0; i < 5; i++) {
            report = string.concat(
                report,
                "plain_",
                vm.toString(ts[i]),
                "of",
                vm.toString(ns[i]),
                "=",
                vm.toString(_measurePlain(ts[i], ns[i], 0, false)),
                "\nplain_bare_",
                vm.toString(ts[i]),
                "of",
                vm.toString(ns[i]),
                "=",
                vm.toString(_measurePlain(ts[i], ns[i], 0, true)),
                "\nopt_",
                vm.toString(ts[i]),
                "of",
                vm.toString(ns[i]),
                "=",
                vm.toString(_measureOpt(ts[i], ns[i], 0, false)),
                "\nopt_bare_",
                vm.toString(ts[i]),
                "of",
                vm.toString(ns[i]),
                "=",
                vm.toString(_measureOpt(ts[i], ns[i], 0, true)),
                "\n"
            );
        }
        report = string.concat(report, "plain_guardian_2of3=", vm.toString(_measurePlain(2, 3, 1, false)), "\n");
        report = string.concat(report, "plain_bare_guardian_2of3=", vm.toString(_measurePlain(2, 3, 1, true)), "\n");
        report = string.concat(report, "opt_guardian_2of3=", vm.toString(_measureOpt(2, 3, 1, false)), "\n");
        report = string.concat(report, "opt_bare_guardian_2of3=", vm.toString(_measureOpt(2, 3, 1, true)), "\n");
        report = string.concat(report, "opt_guardian_2of3_miss_first=", vm.toString(_measureOptMissFirst(false)), "\n");
        report = string.concat(report, "opt_bare_guardian_2of3_miss_first=", vm.toString(_measureOptMissFirst(true)), "\n");
        report = string.concat(report, "plain_1of2_owner_first=", vm.toString(_measurePlainVirtual(true, false)), "\n");
        report = string.concat(report, "plain_1of2_guardian_first=", vm.toString(_measurePlainVirtual(false, false)), "\n");
        report = string.concat(report, "plain_bare_1of2_owner_first=", vm.toString(_measurePlainVirtual(true, true)), "\n");
        report = string.concat(report, "plain_bare_1of2_guardian_first=", vm.toString(_measurePlainVirtual(false, true)), "\n");
        report = string.concat(report, "opt_1of2_owner_first=", vm.toString(_measureOptVirtual(true, false)), "\n");
        report = string.concat(report, "opt_1of2_guardian_first=", vm.toString(_measureOptVirtual(false, false)), "\n");
        report = string.concat(report, "opt_bare_1of2_owner_first=", vm.toString(_measureOptVirtual(true, true)), "\n");
        report = string.concat(report, "opt_bare_1of2_guardian_first=", vm.toString(_measureOptVirtual(false, true)), "\n");
        report = string.concat(report, "opt_1of2_miss_first=", vm.toString(_measureOptVirtualMissFirst(false)), "\n");
        report = string.concat(report, "opt_bare_1of2_miss_first=", vm.toString(_measureOptVirtualMissFirst(true)), "\n");
        vm.writeFile("out/gas-pure.txt", report);

        assertEq(_hasClaimCost(82), 12);
        assertEq(_hasClaimCost(74), 12);
        assertEq(_hasClaimCost(66), 12);
        assertEq(_hasClaimCost(65), 3);

        uint256 plain2 = _measurePlain(2, 2, 0, false);
        uint256 plain2Bare = _measurePlain(2, 2, 0, true);
        uint256 plain23 = _measurePlain(2, 3, 0, false);
        uint256 plain23Bare = _measurePlain(2, 3, 0, true);
        uint256 plainVirtual = _measurePlainVirtual(true, false);
        uint256 plainVirtualBare = _measurePlainVirtual(true, true);
        uint256 opt1 = _measureOpt(1, 1, 0, false);
        uint256 opt1Bare = _measureOpt(1, 1, 0, true);
        uint256 opt23worst = _measureOptMissFirst(false);
        uint256 opt23worstBare = _measureOptMissFirst(true);
        uint256 optVirtualWorst = _measureOptVirtualMissFirst(false);
        uint256 optVirtualWorstBare = _measureOptVirtualMissFirst(true);

        assertEq(plain2, 5916);
        assertEq(plain2Bare, 3978);
        assertEq(plain23, 8028);
        assertEq(plain23Bare, 5468);
        assertEq(plainVirtual, 5907);
        assertEq(plainVirtualBare, 3975);
        assertEq(opt1, 2773);
        assertEq(opt1Bare, 2602);
        assertEq(opt23worst, 5368);
        assertEq(opt23worstBare, 4790);
        assertEq(optVirtualWorst, 3993);
        assertEq(optVirtualWorstBare, 3639);

        uint256 verifyRecord = 100 + 2 * 2_100;
        assertEq(verifyRecord, 4_300);
        uint256 fourProofs = 4 * 23_600;
        assertEq(fourProofs, 94_400);
        assertEq(100_000 - fourProofs, 5_600);
        assertGt(3_000 + verifyRecord, 5_600);
        assertGt(3_000 + opt1Bare, 5_600);

        uint256 twoFactor = 2 * 23_600 + 3_000 + plain2 + verifyRecord;
        uint256 twoFactorBare = 2 * 23_600 + 3_000 + plain2Bare + verifyRecord;
        assertEq(twoFactor, 60_416);
        assertLt(twoFactor, 100_000);
        assertLt(twoFactorBare, 100_000);

        uint256 socialPlain = 3 * 23_600 + 3 * 3_000 + plain23 + 2 * plainVirtual + verifyRecord;
        uint256 socialPlainBare = 3 * 23_600 + 3 * 3_000 + plain23Bare + 2 * plainVirtualBare + verifyRecord;
        assertEq(socialPlain, 103_942);
        assertEq(socialPlainBare, 97_518);
        assertGt(socialPlain, 100_000);
        assertLt(socialPlainBare, 100_000);

        uint256 socialOpt = 3 * 23_600 + 3 * 3_000 + opt23worst + 2 * optVirtualWorst + verifyRecord;
        uint256 socialOptBare = 3 * 23_600 + 3 * 3_000 + opt23worstBare + 2 * optVirtualWorstBare + verifyRecord;
        assertEq(socialOpt, 97_454);
        assertEq(socialOptBare, 96_168);
        assertLt(socialOpt, 100_000);
        assertLt(socialOptBare, 100_000);
    }

    function _measurePlain(uint8 t, uint8 n, uint256 start, bool bare) internal returns (uint256 charged) {
        bytes memory proof = abi.encodePacked(t, n);
        for (uint256 i = 0; i < n; i++) {
            proof = bytes.concat(proof, abi.encodePacked(LEAN, uint8(40), leanPk[start + i]));
        }
        bytes memory data = bytes.concat(abi.encodePacked(uint8(32), uint8(40), keccak256(proof), sigHash40), proof);
        address v = bare ? address(new PlainNoStandIn()) : address(new PureThresholdVerifier());
        (bool ok,) = v.call(data);
        require(ok, "plain fallback");
        charged = vm.lastFrameGas().gasTotalUsed + uint256(n) * _hasClaimCost(82);
    }

    function _measureOpt(uint8 t, uint8 n, uint256 start, bool bare) internal returns (uint256 charged) {
        bytes memory proof = _optProof(t, n, start);
        bytes memory data = bytes.concat(abi.encodePacked(uint8(32), uint8(40), keccak256(proof), sigHash40), proof);
        address v = bare ? address(new OptNoStandIn()) : address(new OptThresholdVerifier());
        (bool ok, bytes memory err) = v.call(data);
        if (!ok) revert(string.concat("opt fallback ", vm.toString(err)));
        charged = vm.lastFrameGas().gasTotalUsed + uint256(t) * _hasClaimCost(82);
    }

    function _measureOptMissFirst(bool bare) internal returns (uint256 charged) {
        bytes memory proof = abi.encodePacked(uint8(2), uint8(3), LEAN, bytes.concat(hex"ff", new bytes(39)));
        proof = bytes.concat(proof, abi.encodePacked(LEAN, leanPk[2], LEAN, leanPk[3]));
        bytes memory data = bytes.concat(abi.encodePacked(uint8(32), uint8(40), keccak256(proof), sigHash40), proof);
        address v = bare ? address(new OptMissFirstNoStandIn()) : address(new OptThresholdMissFirst());
        (bool ok,) = v.call(data);
        require(ok, "opt miss first");
        charged = vm.lastFrameGas().gasTotalUsed + 3 * _hasClaimCost(82);
    }

    function _optProof(uint8 t, uint8 n, uint256 start) internal view returns (bytes memory proof) {
        proof = abi.encodePacked(t, n);
        for (uint256 i = 0; i < n; i++) {
            proof = bytes.concat(proof, abi.encodePacked(LEAN, leanPk[start + i]));
        }
    }

    function _measurePlainVirtual(bool ownerFirst, bool bare) internal returns (uint256 charged) {
        bytes memory proof = _plainVirtualProof(ownerFirst);
        bytes memory data = bytes.concat(abi.encodePacked(uint8(32), uint8(40), keccak256(proof), sigHash40), proof);
        address v = bare ? address(new PlainNoStandIn()) : address(new PureThresholdVerifier());
        (bool ok,) = v.call(data);
        require(ok, "plain virtual");
        charged = vm.lastFrameGas().gasTotalUsed + 2 * 12;
    }

    function _measureOptVirtual(bool ownerFirst, bool bare) internal returns (uint256 charged) {
        bytes memory proof = _optVirtualProof(ownerFirst);
        bytes memory data = bytes.concat(abi.encodePacked(uint8(32), uint8(40), keccak256(proof), sigHash40), proof);
        address v = bare ? address(new OptNoStandIn()) : address(new OptThresholdVerifier());
        (bool ok,) = v.call(data);
        require(ok, "opt virtual");
        charged = vm.lastFrameGas().gasTotalUsed + 12;
    }

    function _measureOptVirtualMissFirst(bool bare) internal returns (uint256 charged) {
        bytes32 guardianKey = keccak256("guardian-virtual-key");
        bytes memory ownerMiss = abi.encodePacked(
            uint8(1), uint8(2), LEAN, bytes.concat(hex"ff", new bytes(39)), address(0xBEEF), guardianKey
        );
        bytes memory guardianMiss = abi.encodePacked(
            uint8(1), uint8(2), address(0xBEEF), bytes32(uint256(0xff) << 248), LEAN, leanPk[0]
        );
        uint256 ownerGas = _chargeOptMiss(ownerMiss, bare);
        uint256 guardianGas = _chargeOptMiss(guardianMiss, bare);
        charged = ownerGas > guardianGas ? ownerGas : guardianGas;
    }

    function _chargeOptMiss(bytes memory proof, bool bare) internal returns (uint256) {
        bytes memory data = bytes.concat(abi.encodePacked(uint8(32), uint8(40), keccak256(proof), sigHash40), proof);
        address v = bare ? address(new OptMissFirstNoStandIn()) : address(new OptThresholdMissFirst());
        (bool ok,) = v.call(data);
        require(ok, "opt virtual miss first");
        return vm.lastFrameGas().gasTotalUsed + 24;
    }

    function _plainVirtualProof(bool ownerFirst) internal view returns (bytes memory) {
        bytes32 guardianKey = keccak256("guardian-virtual-key");
        address contractVerifier = address(0xBEEF);
        if (ownerFirst) {
            return abi.encodePacked(
                uint8(1), uint8(2), LEAN, uint8(40), leanPk[0], contractVerifier, uint8(32), guardianKey
            );
        }
        return abi.encodePacked(
            uint8(1), uint8(2), contractVerifier, uint8(32), guardianKey, LEAN, uint8(40), leanPk[0]
        );
    }

    function _optVirtualProof(bool ownerFirst) internal view returns (bytes memory) {
        bytes32 guardianKey = keccak256("guardian-virtual-key");
        address contractVerifier = address(0xBEEF);
        if (ownerFirst) {
            return abi.encodePacked(uint8(1), uint8(2), LEAN, leanPk[0], contractVerifier, guardianKey);
        }
        return abi.encodePacked(uint8(1), uint8(2), contractVerifier, guardianKey, LEAN, leanPk[0]);
    }

    function _hasClaimCost(uint256 length) internal pure returns (uint256) {
        if (length < 66 || length > 130) return 3;
        return 3 + 3 * ((length + 31) / 32);
    }
}
