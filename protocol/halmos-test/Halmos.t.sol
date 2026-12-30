// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FrameContext} from "../src/FrameContext.sol";
import {CodelessPQKeystore} from "../src/CodelessPQKeystore.sol";
import {EcrecoverR0Shim} from "../src/EcrecoverR0Shim.sol";
import {ThresholdVerifier} from "../src/ThresholdVerifier.sol";
import {EIP8586Dispatcher} from "../src/EIP8586Dispatcher.sol";
import {AddressDerivation} from "../src/AddressDerivation.sol";

interface Vm {
    function assume(bool) external;
    function prank(address) external;
}

/// @notice Symbolic checks. Each check calls the real contract.
///         This file does not inherit forge-std, because Halmos rejects the
///         deployCode cheat that forge-std pulls in under this compiler.
///         Each r = 0 check records a claim that would succeed if the guarded
///         predicate were removed, so a missing guard fails the check.
contract HalmosChecks {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    FrameContext ctx;
    CodelessPQKeystore keystore;
    EcrecoverR0Shim shim;
    ThresholdVerifier threshold;
    EIP8586Dispatcher keyed;

    address constant ACCOUNT = address(0xA11CE);
    address constant LEAN = address(0x81a3);
    address constant SECP = address(0x81a1);

    constructor() {
        ctx = new FrameContext();
        keystore = new CodelessPQKeystore(ctx);
        shim = new EcrecoverR0Shim(ctx, keystore, true);
        threshold = new ThresholdVerifier(ctx);
        keyed = new EIP8586Dispatcher(ctx);
        ctx.setInbox(address(this));
        ctx.begin(ACCOUNT, 1, bytes32(uint256(1)), new bytes(40));
    }

    function check_setKey_reverts_without_default_code_verify(bytes32 key) public {
        vm.assume(key != bytes32(0));
        ctx.begin(ACCOUNT, 1, bytes32(uint256(1)), new bytes(40));
        // A signature-hash claim is present, so the remaining guard is the
        // earlier default-code VERIFY. Removing that guard must make this fail.
        ctx.recordClaim(LEAN, abi.encodePacked(key), new bytes(40));
        ctx.setMode(ctx.MODE_SENDER());
        vm.prank(ACCOUNT);
        try keystore.setKey(LEAN, abi.encodePacked(key)) {
            assert(false);
        } catch {
            assert(!keystore.hasRecord(ACCOUNT));
        }
    }

    function check_r0_rejects_v_other_than_27(bytes32 hash, uint8 v) public {
        vm.assume(v != 27);
        ctx.begin(ACCOUNT, 1, bytes32(uint256(1)), new bytes(40));
        _claimSecp(ACCOUNT, hash);
        address got = shim.recover(hash, v, bytes32(0), bytes32(uint256(uint160(ACCOUNT))));
        assert(got == address(0));
    }

    function check_r0_rejects_s_at_least_2_160(bytes32 hash, uint256 s) public {
        vm.assume(s >= 2 ** 160);
        address account = address(uint160(s));
        vm.assume(account != address(0));
        ctx.begin(account, 1, bytes32(uint256(1)), new bytes(40));
        _claimSecp(account, hash);
        address got = shim.recover(hash, 27, bytes32(0), bytes32(s));
        assert(got == address(0));
    }

    function check_threshold_rejects_t_above_n() public {
        ctx.begin(ACCOUNT, 1, bytes32(uint256(1)), new bytes(40));
        bytes memory m0 = abi.encodePacked(bytes32(uint256(1)));
        bytes memory m1 = abi.encodePacked(bytes32(uint256(2)));
        ctx.recordClaim(LEAN, m0, new bytes(40));
        ctx.recordClaim(LEAN, m1, new bytes(40));
        // Complete member list, t = 3, n = 2. Both members have claims, so
        // removing the t > n guard leaves a Threshold revert, not BadInput.
        bytes memory proof = abi.encodePacked(uint8(3), uint8(2), LEAN, uint8(32), m0, LEAN, uint8(32), m1);
        bytes memory claim = abi.encodePacked(uint8(32), uint8(40), keccak256(proof), new bytes(40));
        try threshold.verifyCalldata(bytes.concat(claim, proof)) {
            assert(false);
        } catch (bytes memory err) {
            assert(err.length >= 4);
            assert(bytes4(err) == ThresholdVerifier.BadInput.selector);
        }
    }

    function check_plain_set_delegate_reverts_without_key_proof(address delegate) public {
        vm.assume(delegate != address(0) && delegate != keyed.DEFAULT_ACCOUNT());
        bytes memory key = abi.encodePacked(bytes32(uint256(7)));
        keyed.makeKeyed(ACCOUNT, LEAN, key);
        ctx.setMode(ctx.MODE_SENDER());
        try keyed.plainSetDelegate(ACCOUNT, delegate) {
            assert(false);
        } catch {
            assert(keyed.appOf(ACCOUNT) == address(0));
        }
    }

    function check_r0_rejects_key_that_does_not_derive(bytes32 hash, bytes32 key) public {
        vm.assume(key != bytes32(0));
        vm.assume(AddressDerivation.derive(LEAN, abi.encodePacked(key)) != ACCOUNT);
        ctx.begin(ACCOUNT, 1, bytes32(uint256(1)), new bytes(40));
        (bytes32 msg32,) = keystore.ecrecoverMsgs(ACCOUNT, hash);
        ctx.recordClaim(LEAN, abi.encodePacked(key), abi.encodePacked(msg32));
        address got = shim.recoverWithKey(
            hash, 27, bytes32(0), bytes32(uint256(uint160(ACCOUNT))), LEAN, abi.encodePacked(key)
        );
        assert(got == address(0));
    }

    function _claimSecp(address account, bytes32 hash) internal {
        (bytes32 msg32,) = keystore.ecrecoverMsgs(account, hash);
        ctx.recordClaim(SECP, abi.encodePacked(bytes32(uint256(uint160(account)))), abi.encodePacked(msg32));
    }
}
