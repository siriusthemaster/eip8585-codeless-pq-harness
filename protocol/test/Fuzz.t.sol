// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AddressDerivation} from "../src/AddressDerivation.sol";
import {CodelessPQKeystore} from "../src/CodelessPQKeystore.sol";
import {FrameContext} from "../src/FrameContext.sol";
import {EcrecoverR0Shim} from "../src/EcrecoverR0Shim.sol";

contract FuzzTest is Test {
    FrameContext ctx;
    CodelessPQKeystore keystore;
    EcrecoverR0Shim shim;

    function setUp() public {
        ctx = new FrameContext();
        keystore = new CodelessPQKeystore(ctx);
        shim = new EcrecoverR0Shim(ctx, keystore, true);
        ctx.begin(address(this), block.chainid, bytes32(uint256(1)), new bytes(40));
    }

    function testFuzz_derivationBindsVerifierAndKey(address verifier, bytes32 key) public pure {
        vm.assume(key != bytes32(0));
        address a = AddressDerivation.derive(verifier, abi.encodePacked(key));
        address b = AddressDerivation.derive(verifier, abi.encodePacked(key));
        assertEq(a, b);
        assertTrue(a != AddressDerivation.derive(verifier, abi.encodePacked(bytes32(uint256(key) ^ 1))));
    }

    function testFuzz_r0RejectsHighS(bytes32 hash, uint256 s) public view {
        vm.assume(s >= 2 ** 160);
        address got = shim.recover(hash, 27, bytes32(0), bytes32(s));
        assertEq(got, address(0));
    }

    function testFuzz_r0RejectsWrongV(bytes32 hash, uint8 v, address account) public view {
        vm.assume(v != 27);
        address got = shim.recover(hash, v, bytes32(0), bytes32(uint256(uint160(account))));
        assertEq(got, address(0));
    }

    function testFuzz_ecrecoverMsgBindsAccount(address a, address b, bytes32 hash) public view {
        vm.assume(a != b);
        (bytes32 ma,) = keystore.ecrecoverMsgs(a, hash);
        (bytes32 mb,) = keystore.ecrecoverMsgs(b, hash);
        assertTrue(ma != mb);
    }
}
