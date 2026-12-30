// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {FrameContext} from "../src/FrameContext.sol";
import {ProofInbox} from "../src/ProofInbox.sol";
import {PureThresholdVerifier} from "../src/PureThresholdVerifier.sol";
import {PureThresholdChecked} from "../src/PureThresholdChecked.sol";
import {OptThresholdVerifier} from "../src/OptThresholdVerifier.sol";
import {LeanSphincs} from "../src/vendor/LeanSphincs.sol";
import {ILeanSphincs} from "../src/vendor/ILeanSphincs.sol";
import {SignTable} from "./SignTable.sol";

contract PureThresholdTest is Test {
    FrameContext ctx;
    ProofInbox inbox;
    PureThresholdVerifier plain;
    PureThresholdChecked checked;
    OptThresholdVerifier opt;
    ILeanSphincs lean;

    address constant LEAN = address(0x81a3);
    bytes32 sigHash32 = keccak256("sig-hash-32");
    bytes sigHash40;
    string fixture;
    mapping(uint256 => bytes) leanPk;

    function setUp() public {
        ctx = new FrameContext();
        address leanAddr = _deployLean();
        lean = LeanSphincs.requireValidVerifier(leanAddr);
        inbox = new ProofInbox(ctx, leanAddr);
        ctx.setInbox(address(inbox));
        plain = new PureThresholdVerifier();
        checked = new PureThresholdChecked(ctx);
        opt = new OptThresholdVerifier();
        sigHash40 = abi.encodePacked(sigHash32, bytes8(uint64(1)));
        fixture = vm.readFile("fixtures/leansphincs.json");
        for (uint256 i = 0; i < 4; i++) {
            leanPk[i] = vm.parseJsonBytes(fixture, string.concat(".keys[", vm.toString(i), "].pk"));
        }
        ctx.begin(address(this), block.chainid, sigHash32, sigHash40);
    }

    function test_plainAndOpt_acceptFallback() public view {
        _callOk(address(plain), _plainData(2, 2, 0));
        _callOk(address(opt), _optData(2, 2, 0));
        _callOk(address(plain), _plainData(1, 1, 0));
        _callOk(address(opt), _optData(3, 4, 0));
    }

    function test_plain_rejectsBadKeyDuplicateAndThreshold() public {
        bytes memory proof = _plainProof(2, 2, 0);
        bytes memory bad = bytes.concat(abi.encodePacked(uint8(32), uint8(40), bytes32(uint256(1)), sigHash40), proof);
        vm.expectRevert(PureThresholdVerifier.BadKey.selector);
        this.callExternal(address(plain), bad);

        bytes memory dup = abi.encodePacked(
            uint8(2), uint8(2), LEAN, uint8(40), leanPk[0], LEAN, uint8(40), leanPk[0]
        );
        vm.expectRevert(PureThresholdVerifier.Duplicate.selector);
        this.callExternal(address(plain), _wrap(dup));

        bytes memory highT = _plainProof(3, 2, 0);
        vm.expectRevert(PureThresholdVerifier.BadInput.selector);
        this.callExternal(address(plain), _wrap(highT));
    }

    function test_opt_rejectsBadKeyDuplicateAndThreshold() public {
        bytes memory proof = _optProof(2, 2, 0);
        bytes memory bad = bytes.concat(abi.encodePacked(uint8(32), uint8(40), bytes32(uint256(1)), sigHash40), proof);
        vm.expectRevert(OptThresholdVerifier.BadKey.selector);
        this.callExternal(address(opt), bad);

        bytes memory dup = abi.encodePacked(uint8(2), uint8(2), LEAN, leanPk[0], LEAN, leanPk[0]);
        vm.expectRevert(OptThresholdVerifier.Duplicate.selector);
        this.callExternal(address(opt), _wrap(dup));

        bytes memory highT = _optProof(3, 2, 0);
        vm.expectRevert(OptThresholdVerifier.BadInput.selector);
        this.callExternal(address(opt), _wrap(highT));
    }

    function test_checked_rejectsMissingClaim() public {
        inbox.proveLean(leanPk[0], new bytes(40), _sign(0));
        bytes memory proof = _plainProof(2, 2, 0);
        vm.expectRevert(PureThresholdVerifier.Threshold.selector);
        this.callExternal(address(checked), _wrap(proof));
    }

    function test_checked_acceptsProvedMembers() public {
        inbox.proveLean(leanPk[0], new bytes(40), _sign(0));
        inbox.proveLean(leanPk[1], new bytes(40), _sign(1));
        _callOk(address(checked), _plainData(2, 2, 0));
    }

    function test_plainRuntime_hasNoPureContextHaltOpcode() public view {
        _assertPure(address(plain).code);
        _assertPure(address(opt).code);
    }

    function test_checkedRuntime_usesStaticcall() public view {
        assertTrue(_hasOpcode(address(checked).code, 0xfa));
        assertTrue(_hasOpcode(address(checked).code, 0x54) || _hasOpcode(address(checked).code, 0xfa));
    }

    function callExternal(address target, bytes calldata data) external {
        (bool ok, bytes memory err) = target.call(data);
        if (!ok) {
            assembly {
                revert(add(err, 32), mload(err))
            }
        }
    }

    function _callOk(address target, bytes memory data) internal view {
        (bool ok,) = target.staticcall(data);
        require(ok, "fallback");
    }

    function _plainData(uint8 t, uint8 n, uint256 start) internal view returns (bytes memory) {
        return _wrap(_plainProof(t, n, start));
    }

    function _optData(uint8 t, uint8 n, uint256 start) internal view returns (bytes memory) {
        return _wrap(_optProof(t, n, start));
    }

    function _wrap(bytes memory proof) internal view returns (bytes memory) {
        return bytes.concat(abi.encodePacked(uint8(32), uint8(40), keccak256(proof), sigHash40), proof);
    }

    function _plainProof(uint8 t, uint8 n, uint256 start) internal view returns (bytes memory proof) {
        proof = abi.encodePacked(t, n);
        for (uint256 i = 0; i < n; i++) {
            proof = bytes.concat(proof, abi.encodePacked(LEAN, uint8(40), leanPk[start + i]));
        }
    }

    function _optProof(uint8 t, uint8 n, uint256 start) internal view returns (bytes memory proof) {
        proof = abi.encodePacked(t, n);
        for (uint256 i = 0; i < n; i++) {
            proof = bytes.concat(proof, abi.encodePacked(LEAN, leanPk[start + i]));
        }
    }

    function _sign(uint256 i) internal view returns (bytes memory) {
        string memory seed = vm.parseJsonString(fixture, string.concat(".keys[", vm.toString(i), "].seed"));
        (bytes memory sig, bytes memory pk) = SignTable.load(seed, sigHash40);
        require(keccak256(pk) == keccak256(leanPk[i]), "pk");
        return sig;
    }

    function _deployLean() internal returns (address addr) {
        bytes memory initcode = vm.parseBytes(vm.readFile("vendor/lean-sphincs/leansphincs_initcode.hex"));
        assembly {
            addr := create(0, add(initcode, 32), mload(initcode))
        }
        require(addr != address(0), "lean deploy");
    }

    function _assertPure(bytes memory code) internal pure {
        bytes memory runtime = _stripMetadata(code);
        uint256 i = 0;
        while (i < runtime.length) {
            uint8 op = uint8(runtime[i]);
            require(!_forbidden(op), "pure context opcode");
            if (op >= 0x60 && op <= 0x7f) i += uint256(op) - 0x5e;
            else i += 1;
        }
    }

    function _hasOpcode(bytes memory code, uint8 want) internal pure returns (bool) {
        bytes memory runtime = _stripMetadata(code);
        uint256 i = 0;
        while (i < runtime.length) {
            uint8 op = uint8(runtime[i]);
            if (op == want) return true;
            if (op >= 0x60 && op <= 0x7f) i += uint256(op) - 0x5e;
            else i += 1;
        }
        return false;
    }

    function _stripMetadata(bytes memory code) internal pure returns (bytes memory runtime) {
        if (code.length < 2) return code;
        uint256 metaLen = (uint256(uint8(code[code.length - 2])) << 8) | uint8(code[code.length - 1]);
        if (metaLen + 2 > code.length) return code;
        uint256 end = code.length - 2 - metaLen;
        runtime = new bytes(end);
        for (uint256 i = 0; i < end; i++) runtime[i] = code[i];
    }

    function _forbidden(uint8 op) internal pure returns (bool) {
        if (op >= 0x30 && op <= 0x33) return true;
        if (op >= 0x3a && op <= 0x3c) return true;
        if (op == 0x3f) return true;
        if (op >= 0x40 && op <= 0x4b) return true;
        if (op == 0x54 || op == 0x55 || op == 0x5c || op == 0x5d) return true;
        if (op >= 0xa0 && op <= 0xa4) return true;
        if (op == 0xaa || (op >= 0xb0 && op <= 0xb4)) return true;
        if (op == 0xf0 || op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xf5 || op == 0xfa || op == 0xff) {
            return true;
        }
        return false;
    }
}
