// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {FrameContext} from "../src/FrameContext.sol";
import {CodelessPQKeystore} from "../src/CodelessPQKeystore.sol";

contract KeystoreHandler is Test {
    FrameContext public ctx;
    CodelessPQKeystore public keystore;
    address public account;
    bytes public lastKey;
    bool public everSet;

    constructor(FrameContext ctx_, CodelessPQKeystore keystore_, address account_) {
        ctx = ctx_;
        keystore = keystore_;
        account = account_;
    }

    function setKey(bytes32 key) external {
        if (key == bytes32(0)) return;
        ctx.begin(account, block.chainid, bytes32(uint256(7)), new bytes(40));
        // Invariant handler is the modeled inbox. Claims here are not signatures.
        ctx.recordClaim(address(0x81a3), abi.encodePacked(key), new bytes(40));
        ctx.setMode(ctx.MODE_VERIFY());
        ctx.markDefaultCodeVerify();
        ctx.setMode(ctx.MODE_SENDER());
        vm.prank(account);
        keystore.setKey(address(0x81a3), abi.encodePacked(key));
        lastKey = abi.encodePacked(key);
        everSet = true;
    }
}

contract KeystoreInvariantTest is StdInvariant, Test {
    FrameContext ctx;
    CodelessPQKeystore keystore;
    KeystoreHandler handler;
    address account = address(0xACC0);

    function setUp() public {
        ctx = new FrameContext();
        keystore = new CodelessPQKeystore(ctx);
        handler = new KeystoreHandler(ctx, keystore, account);
        ctx.setInbox(address(handler));
        targetContract(address(handler));
    }

    function invariant_recordNeverClears() public view {
        if (handler.everSet()) {
            assertTrue(keystore.hasRecord(account));
            (, bytes memory key) = keystore.recordOf(account);
            assertEq(key.length, 32);
        }
    }
}
