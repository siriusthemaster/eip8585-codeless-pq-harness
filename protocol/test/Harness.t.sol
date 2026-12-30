// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {FrameContext} from "../src/FrameContext.sol";
import {ProofInbox} from "../src/ProofInbox.sol";
import {CodelessPQKeystore} from "../src/CodelessPQKeystore.sol";
import {EcrecoverR0Shim} from "../src/EcrecoverR0Shim.sol";
import {ThresholdVerifier} from "../src/ThresholdVerifier.sol";
import {EIP8586Dispatcher} from "../src/EIP8586Dispatcher.sol";
import {DefaultCodeAuth} from "../src/DefaultCodeAuth.sol";
import {AddressDerivation} from "../src/AddressDerivation.sol";
import {Permit2612, Auth3009, Permit2Like} from "../src/permits/PermitFixtures.sol";
import {LeanSphincs} from "../src/vendor/LeanSphincs.sol";
import {ILeanSphincs} from "../src/vendor/ILeanSphincs.sol";
import {SignTable} from "./SignTable.sol";

contract HarnessTest is Test {
    FrameContext ctx;
    ProofInbox inbox;
    CodelessPQKeystore keystore;
    EcrecoverR0Shim shim;
    EcrecoverR0Shim shimSpec;
    ThresholdVerifier threshold;
    EIP8586Dispatcher keyed;
    DefaultCodeAuth auth;
    Permit2612 permit;
    Auth3009 auth3009;
    Permit2Like permit2;
    ILeanSphincs lean;

    address constant LEAN_VERIFIER = address(0x81a3);
    uint256 constant ECDSA_PK = 0xA11CE;
    address ecdsaAccount;

    bytes32 sigHash32 = keccak256("sig-hash-32");
    bytes sigHash40;

    string fixture;
    string official;

    mapping(bytes32 => bytes) leanSig;
    mapping(uint256 => bytes) leanPk;

    function setUp() public {
        ctx = new FrameContext();
        address leanAddr = _deployLean();
        lean = LeanSphincs.requireValidVerifier(leanAddr);
        inbox = new ProofInbox(ctx, leanAddr);
        ctx.setInbox(address(inbox));
        keystore = new CodelessPQKeystore(ctx);
        shim = new EcrecoverR0Shim(ctx, keystore, true);
        shimSpec = new EcrecoverR0Shim(ctx, keystore, false);
        threshold = new ThresholdVerifier(ctx);
        keyed = new EIP8586Dispatcher(ctx);
        auth = new DefaultCodeAuth(ctx, keystore);
        permit = new Permit2612(shim);
        auth3009 = new Auth3009(shim);
        permit2 = new Permit2Like(shim);
        ecdsaAccount = vm.addr(ECDSA_PK);
        sigHash40 = abi.encodePacked(sigHash32, bytes8(uint64(1)));
        fixture = vm.readFile("fixtures/leansphincs.json");
        official = vm.readFile("fixtures/official_leansphincs.json");
        for (uint256 i = 0; i < 4; i++) {
            leanPk[i] = vm.parseJsonBytes(fixture, string.concat(".keys[", vm.toString(i), "].pk"));
        }
        _begin(ecdsaAccount);
    }

    function test_officialLeanVector_verifiesOnEvm() public view {
        bytes memory pk = vm.parseJsonBytes(official, ".pk");
        bytes memory message = vm.parseJsonBytes(official, ".msg");
        bytes memory sig = vm.parseJsonBytes(official, ".sig");
        assertTrue(lean.verify(pk, message, sig));
        sig[0] = bytes1(uint8(sig[0]) ^ 1);
        assertFalse(lean.verify(pk, message, sig));
    }

    function test_generatedLeanSig_verifiesOnEvm() public {
        bytes memory pk = leanPk[0];
        bytes memory message = vm.parseJsonBytes(fixture, ".sigs[0].msg");
        bytes memory sig = vm.parseJsonBytes(fixture, ".sigs[0].sig");
        assertEq(pk.length, 40);
        assertEq(sig.length, 6772);
        assertTrue(lean.verify(pk, message, sig));
    }

    function test_addressDerivation_matchesFixture() public view {
        address derived = AddressDerivation.derive(LEAN_VERIFIER, leanPk[0]);
        assertEq(derived, vm.parseJsonAddress(fixture, ".account_a"));
    }

    function test_ecrecoverR0_permit2612_newPqAccount() public {
        address account = AddressDerivation.derive(LEAN_VERIFIER, leanPk[0]);
        permit.mint(account, 100);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = _permitDigest(account, address(this), 10, 0, deadline);
        _proveLeanEcrecover(0, account, digest);
        permit.permit(account, address(this), 10, deadline, 27, bytes32(0), bytes32(uint256(uint160(account))));
        permit.transferFrom(account, address(0xBEEF), 10);
        assertEq(permit.balanceOf(address(0xBEEF)), 10);
    }

    function test_ecrecoverR0_eip3009_and_permit2like() public {
        address account = AddressDerivation.derive(LEAN_VERIFIER, leanPk[0]);
        auth3009.mint(account, 50);
        permit2.mint(account, 50);

        bytes32 nonce = keccak256("n1");
        uint256 validBefore = block.timestamp + 1 days;
        bytes32 d3009 = keccak256(
            abi.encodePacked(
                "\x19\x01",
                auth3009.DOMAIN_SEPARATOR(),
                keccak256(
                    abi.encode(
                        auth3009.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(),
                        account,
                        address(0xBEEF),
                        uint256(7),
                        uint256(0),
                        validBefore,
                        nonce
                    )
                )
            )
        );
        _proveLeanEcrecover(0, account, d3009);
        auth3009.transferWithAuthorization(
            account,
            address(0xBEEF),
            7,
            0,
            validBefore,
            nonce,
            27,
            bytes32(0),
            bytes32(uint256(uint160(account))),
            address(0),
            ""
        );
        assertEq(auth3009.balanceOf(address(0xBEEF)), 7);

        uint256 deadline = block.timestamp + 1 days;
        bytes32 d2 = keccak256(
            abi.encodePacked(
                "\x19\x01",
                permit2.DOMAIN_SEPARATOR(),
                keccak256(
                    abi.encode(
                        permit2.PERMIT_TRANSFER_FROM_TYPEHASH(),
                        keccak256(abi.encode(permit2.TOKEN_PERMISSIONS_TYPEHASH(), address(permit2), uint256(5))),
                        address(this),
                        uint256(1),
                        deadline
                    )
                )
            )
        );
        _proveLeanEcrecover(0, account, d2);
        permit2.permitTransferFrom(
            address(permit2),
            5,
            1,
            deadline,
            account,
            address(0xBEEF),
            27,
            bytes32(0),
            bytes32(uint256(uint160(account))),
            address(0),
            ""
        );
        assertEq(permit2.balanceOf(address(0xBEEF)), 5);
    }

    function test_ecrecoverR0_crossAccountReplayFails() public {
        address accountA = AddressDerivation.derive(LEAN_VERIFIER, leanPk[0]);
        address accountB = AddressDerivation.derive(LEAN_VERIFIER, leanPk[1]);
        bytes32 digest = keccak256("same-permit");
        _proveLeanEcrecover(0, accountA, digest);
        address got = shim.recoverWithKey(
            digest, 27, bytes32(0), bytes32(uint256(uint160(accountB))), LEAN_VERIFIER, leanPk[0]
        );
        assertEq(got, address(0));
        // The claim is bound to account A. Account B's own key still fails,
        // because the signed message includes the account.
        address replay = shim.recoverWithKey(
            digest, 27, bytes32(0), bytes32(uint256(uint160(accountB))), LEAN_VERIFIER, leanPk[1]
        );
        assertEq(replay, address(0));
        assertEq(shim.recover(digest, 27, bytes32(0), bytes32(uint256(uint160(accountB)))), address(0));
    }

    function test_ecrecoverR0_rawHashClaimDoesNotPass() public {
        address account = AddressDerivation.derive(LEAN_VERIFIER, leanPk[0]);
        bytes32 digest = keccak256("raw");
        bytes memory raw40 = abi.encodePacked(digest, bytes8(0));
        bytes memory sig = _sign(0, raw40);
        _begin(account);
        inbox.proveLean(leanPk[0], raw40, sig);
        ctx.setMode(ctx.MODE_DEFAULT());
        address got = shim.recoverWithKey(
            digest, 27, bytes32(0), bytes32(uint256(uint160(account))), LEAN_VERIFIER, leanPk[0]
        );
        assertEq(got, address(0));
    }

    function test_ecrecoverR0_insideVerify_blockedByReviewRule() public {
        address account = AddressDerivation.derive(LEAN_VERIFIER, leanPk[0]);
        bytes32 digest = keccak256("v");
        _proveLeanEcrecover(0, account, digest);
        ctx.setMode(ctx.MODE_VERIFY());
        address blocked = shim.recoverWithKey(
            digest, 27, bytes32(0), bytes32(uint256(uint160(account))), LEAN_VERIFIER, leanPk[0]
        );
        assertEq(blocked, address(0));
        address spec = shimSpec.recoverWithKey(
            digest, 27, bytes32(0), bytes32(uint256(uint160(account))), LEAN_VERIFIER, leanPk[0]
        );
        assertEq(spec, account);
    }

    function test_legacyEcdsaRejectedAfterSetKey() public {
        _migrateEcdsaToLean(0);
        bytes32 digest = keccak256("after");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ECDSA_PK, digest);
        assertEq(shim.recover(digest, v, r, s), address(0));
        assertEq(ecrecover(digest, v, r, s), ecdsaAccount);
    }

    function test_setKey_requiresDefaultCodeAndClaim() public {
        ctx.setMode(ctx.MODE_SENDER());
        vm.prank(ecdsaAccount);
        vm.expectRevert(CodelessPQKeystore.NotDefaultCodeVerify.selector);
        keystore.setKey(LEAN_VERIFIER, leanPk[0]);
    }

    function test_8586_verifyUsesDefaultCode_senderUsesApp_setDelegateKeepsKey() public {
        address account = address(0x8586);
        keyed.makeKeyed(account, LEAN_VERIFIER, leanPk[0]);
        _begin(account);
        inbox.proveLean(leanPk[0], new bytes(40), _sign(0, sigHash40));
        assertTrue(keyed.authenticateVerify(account));
        address app = address(0xA99);
        ctx.setMode(ctx.MODE_SENDER());
        keyed.plainSetDelegate(account, app);
        assertEq(keyed.executionTarget(account, ctx.MODE_VERIFY()), keyed.DEFAULT_ACCOUNT());
        assertEq(keyed.executionTarget(account, ctx.MODE_SENDER()), app);
        (address verifier, bytes memory key) = keyed.storedKey(account);
        assertEq(verifier, LEAN_VERIFIER);
        assertEq(keccak256(key), keccak256(leanPk[0]));
        bytes memory code = keyed.codeOf(account);
        assertEq(code.length, 23);
        assertEq(uint8(code[0]), 0xef);
        assertEq(uint8(code[2]), 0x02);
    }

    function test_8586_appCanWriteKeySlot_asSpecStates() public {
        address account = address(0x8586);
        address app = address(0xA99);
        keyed.makeKeyed(account, LEAN_VERIFIER, leanPk[0]);
        _begin(account);
        inbox.proveLean(leanPk[0], new bytes(40), _sign(0, sigHash40));
        ctx.setMode(ctx.MODE_SENDER());
        keyed.plainSetDelegate(account, app);
        vm.prank(app);
        keyed.appWriteKey(account, LEAN_VERIFIER, leanPk[1]);
        (, bytes memory key) = keyed.storedKey(account);
        assertEq(keccak256(key), keccak256(leanPk[1]));
    }

    function test_8585_isEoa_rejects8586Indicator() public {
        // Foundry refuses to etch 0xef0102 ("Unsupported Eip7702 version").
        // The predicate is the EIP-8585 is_eoa rule, tested on the code bytes.
        bytes memory indicator = abi.encodePacked(bytes3(0xef0102), address(0xA99));
        assertEq(indicator.length, 23);
        assertFalse(shim.isEoa8585Code(indicator));
        assertTrue(shim.isEoa8585Code(""));
        assertTrue(shim.isEoa8585Code(abi.encodePacked(bytes3(0xef0100), address(0xA99))));
        assertFalse(shim.isEoa8585Code(abi.encodePacked(bytes3(0xef0101), address(0x8141))));
    }

    function test_threshold_1of1_2of2_2of3_3of4() public {
        _proveMembers(4);
        _expectThreshold(1, 1);
        _expectThreshold(2, 2);
        _expectThreshold(2, 3);
        _expectThreshold(3, 4);
    }

    function test_threshold_duplicateMemberReverts() public {
        _proveMembers(1);
        bytes memory proof =
            abi.encodePacked(uint8(2), uint8(2), LEAN_VERIFIER, uint8(40), leanPk[0], LEAN_VERIFIER, uint8(40), leanPk[0]);
        bytes memory claim = abi.encodePacked(uint8(32), uint8(40), keccak256(proof), new bytes(40));
        vm.expectRevert(ThresholdVerifier.Duplicate.selector);
        threshold.verifyCalldata(bytes.concat(claim, proof));
    }

    function test_threshold_shortOfTReverts() public {
        _proveMembers(1);
        bytes memory proof = _memberProof(2, 2);
        bytes memory claim = abi.encodePacked(uint8(32), uint8(40), keccak256(proof), new bytes(40));
        vm.expectRevert(ThresholdVerifier.Threshold.selector);
        threshold.verifyCalldata(bytes.concat(claim, proof));
    }

    function test_socialRecovery_ownerOrTwoGuardians() public {
        address account = address(0x51C1);
        _begin(account);
        // Guardians are keys 1 and 2. Owner is key 0.
        inbox.proveLean(leanPk[1], new bytes(40), _sign(1, sigHash40));
        inbox.proveLean(leanPk[2], new bytes(40), _sign(2, sigHash40));
        bytes memory guardianProof = _memberProof(2, 3);
        // _memberProof lists keys 0..n-1. Build guardians 1,2,3 explicitly.
        guardianProof = abi.encodePacked(
            uint8(2),
            uint8(3),
            LEAN_VERIFIER,
            uint8(40),
            leanPk[1],
            LEAN_VERIFIER,
            uint8(40),
            leanPk[2],
            LEAN_VERIFIER,
            uint8(40),
            leanPk[3]
        );
        bytes32 guardianKey = keccak256(guardianProof);
        bytes memory gClaim = abi.encodePacked(uint8(32), uint8(40), guardianKey, new bytes(40));
        inbox.proveContract(address(threshold), bytes.concat(gClaim, guardianProof));

        bytes memory members = abi.encodePacked(
            uint8(1),
            uint8(2),
            LEAN_VERIFIER,
            uint8(40),
            leanPk[0],
            address(threshold),
            uint8(32),
            guardianKey
        );
        bytes32 virtualKey = keccak256(members);
        bytes memory vClaim = abi.encodePacked(uint8(32), uint8(40), virtualKey, new bytes(40));
        inbox.proveContract(address(threshold), bytes.concat(vClaim, members));
        assertTrue(ctx.provesKey(address(threshold), abi.encodePacked(virtualKey)));
    }

    function test_ownerPath_oneOfVirtualMembers() public {
        _begin(address(0x51C1));
        inbox.proveLean(leanPk[0], new bytes(40), _sign(0, sigHash40));
        bytes memory guardianProof = abi.encodePacked(
            uint8(2),
            uint8(3),
            LEAN_VERIFIER,
            uint8(40),
            leanPk[1],
            LEAN_VERIFIER,
            uint8(40),
            leanPk[2],
            LEAN_VERIFIER,
            uint8(40),
            leanPk[3]
        );
        bytes32 guardianKey = keccak256(guardianProof);
        bytes memory members = abi.encodePacked(
            uint8(1),
            uint8(2),
            LEAN_VERIFIER,
            uint8(40),
            leanPk[0],
            address(threshold),
            uint8(32),
            guardianKey
        );
        bytes32 virtualKey = keccak256(members);
        bytes memory vClaim = abi.encodePacked(uint8(32), uint8(40), virtualKey, new bytes(40));
        inbox.proveContract(address(threshold), bytes.concat(vClaim, members));
        assertTrue(ctx.provesKey(address(threshold), abi.encodePacked(virtualKey)));
    }

    function test_8586_verifyDoesNotRunApp() public {
        address account = address(0x8586);
        keyed.makeKeyed(account, LEAN_VERIFIER, leanPk[0]);
        _begin(account);
        inbox.proveLean(leanPk[0], new bytes(40), _sign(0, sigHash40));
        ctx.setMode(ctx.MODE_SENDER());
        keyed.plainSetDelegate(account, address(0xA99));
        assertEq(keyed.executionTarget(account, ctx.MODE_VERIFY()), keyed.DEFAULT_ACCOUNT());
        assertEq(keyed.executionTarget(account, ctx.MODE_SENDER()), address(0xA99));
        assertEq(keyed.executionTarget(account, ctx.MODE_DEFAULT()), address(0xA99));
    }

    function test_setKey_withoutNewKeyClaimReverts() public {
        _begin(ecdsaAccount);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ECDSA_PK, sigHash32);
        inbox.proveSecp(
            abi.encodePacked(bytes32(uint256(uint160(ecdsaAccount)))), new bytes(32), abi.encodePacked(uint8(v - 27), r, s)
        );
        require(auth.authenticate(ecdsaAccount, address(0), ""), "auth");
        ctx.setMode(ctx.MODE_SENDER());
        vm.prank(ecdsaAccount);
        vm.expectRevert(CodelessPQKeystore.MissingClaim.selector);
        keystore.setKey(LEAN_VERIFIER, leanPk[0]);
    }

    function test_mainnetPermit2_r0_failsOnPragueEcrecover() public {
        bytes memory runtime = vm.parseBytes(vm.readFile("vendor/permit2/permit2.runtime.hex"));
        address permit2Addr = 0x000000000022D473030F116dDEE9F6B43aC78BA3;
        vm.etch(permit2Addr, runtime);
        assertEq(permit2Addr.codehash, keccak256(runtime));
        address account = AddressDerivation.derive(LEAN_VERIFIER, leanPk[0]);
        // Prague ecrecover returns zero for r = 0. Mainnet Permit2 calls that
        // precompile when the signer has no code, so an r = 0 permit cannot
        // settle until a client ships the EIP-8585 rule.
        assertEq(ecrecover(keccak256("permit2"), 27, bytes32(0), bytes32(uint256(uint160(account)))), address(0));
    }

    function test_permit2CodeHash_isTheMainnetOne() public view {
        bytes memory runtime = vm.parseBytes(vm.readFile("vendor/permit2/permit2.runtime.hex"));
        assertEq(runtime.length, 9152);
        assertEq(keccak256(runtime), 0xc67d1657868aa5146eaf24fb879fb1fdec3d2d493b3683a61c9c2f4fb2851131);
    }

    function test_todayEcrecover_r0_returnsZero() public view {
        assertEq(ecrecover(keccak256("x"), 27, bytes32(0), bytes32(uint256(1))), address(0));
    }

    function _begin(address sender) internal {
        ctx.begin(sender, block.chainid, sigHash32, sigHash40);
    }

    function _deployLean() internal returns (address addr) {
        bytes memory initcode = vm.parseBytes(vm.readFile("vendor/lean-sphincs/leansphincs_initcode.hex"));
        assembly {
            addr := create(0, add(initcode, 32), mload(initcode))
        }
        require(addr != address(0), "lean deploy");
    }

    function _msg40(address account, bytes32 digest) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(bytes2(0x1900), account, digest)), bytes8(0));
    }

    function _seed(uint256 i) internal view returns (string memory) {
        return vm.parseJsonString(fixture, string.concat(".keys[", vm.toString(i), "].seed"));
    }

    function _sign(uint256 i, bytes memory message) internal returns (bytes memory) {
        bytes32 id = keccak256(abi.encodePacked(address(this), i, message));
        if (leanSig[id].length != 0) return leanSig[id];
        (bytes memory sig, bytes memory pk) = SignTable.load(_seed(i), message);
        require(keccak256(pk) == keccak256(leanPk[i]), "pk mismatch");
        require(lean.verify(pk, message, sig), "evm verify");
        leanSig[id] = sig;
        return sig;
    }

    function _proveLeanEcrecover(uint256 i, address account, bytes32 digest) internal {
        bytes memory msg40 = _msg40(account, digest);
        bytes memory sig = _sign(i, msg40);
        _begin(account);
        inbox.proveLean(leanPk[i], msg40, sig);
        ctx.setMode(ctx.MODE_DEFAULT());
    }

    function _permitDigest(address owner, address spender, uint256 value, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                "\x19\x01",
                permit.DOMAIN_SEPARATOR(),
                keccak256(abi.encode(permit.PERMIT_TYPEHASH(), owner, spender, value, nonce, deadline))
            )
        );
    }

    function _migrateEcdsaToLean(uint256 keyIndex) internal {
        _begin(ecdsaAccount);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ECDSA_PK, sigHash32);
        inbox.proveSecp(
            abi.encodePacked(bytes32(uint256(uint160(ecdsaAccount)))), new bytes(32), abi.encodePacked(uint8(v - 27), r, s)
        );
        inbox.proveLean(leanPk[keyIndex], new bytes(40), _sign(keyIndex, sigHash40));
        require(auth.authenticate(ecdsaAccount, address(0), ""), "auth");
        ctx.setMode(ctx.MODE_SENDER());
        vm.prank(ecdsaAccount);
        keystore.setKey(LEAN_VERIFIER, leanPk[keyIndex]);
    }

    function _proveMembers(uint256 n) internal {
        _begin(address(this));
        for (uint256 i = 0; i < n; i++) {
            inbox.proveLean(leanPk[i], new bytes(40), _sign(i, sigHash40));
        }
    }

    function _memberProof(uint8 t, uint8 n) internal view returns (bytes memory proof) {
        proof = abi.encodePacked(t, n);
        for (uint256 i = 0; i < n; i++) {
            proof = bytes.concat(proof, abi.encodePacked(LEAN_VERIFIER, uint8(40), leanPk[i]));
        }
    }

    function _expectThreshold(uint8 t, uint8 n) internal {
        bytes memory proof = _memberProof(t, n);
        bytes memory claim = abi.encodePacked(uint8(32), uint8(40), keccak256(proof), new bytes(40));
        threshold.verifyCalldata(bytes.concat(claim, proof));
    }
}
