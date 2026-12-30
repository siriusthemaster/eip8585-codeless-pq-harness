// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FrameContext} from "./FrameContext.sol";
import {CodelessPQKeystore} from "./CodelessPQKeystore.sol";
import {AddressDerivation} from "./AddressDerivation.sol";

/// @notice Modeled EIP-8585 ECRECOVER. Foundry still runs the Prague precompile at
///         address 1, so permit fixtures call this shim. The r = 0 path follows the
///         merged EIP-8585 text: v = 27, s = account, message binds the account.
contract EcrecoverR0Shim {
    address public constant SECP256K1_VERIFIER = address(0x81a1);

    FrameContext public immutable ctx;
    CodelessPQKeystore public immutable keystore;

    /// @notice When true, r = 0 is refused in a VERIFY frame. This is the CruzMolina
    ///         review proposal, not a rule in the merged EIP-8585 text.
    bool public immutable blockR0InVerify;

    constructor(FrameContext ctx_, CodelessPQKeystore keystore_, bool blockR0InVerify_) {
        ctx = ctx_;
        keystore = keystore_;
        blockR0InVerify = blockR0InVerify_;
    }

    function recover(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external view returns (address) {
        if (r == bytes32(0)) {
            return _recoverR0(hash, v, s);
        }
        address signer = ecrecover(hash, v, r, s);
        if (signer == address(0)) return address(0);
        if (keystore.hasRecord(signer) && _isEoa8585(signer)) return address(0);
        return signer;
    }

    function _recoverR0(bytes32 hash, uint8 v, bytes32 s) internal view returns (address) {
        if (blockR0InVerify && ctx.mode() == ctx.MODE_VERIFY()) return address(0);
        if (v != 27) return address(0);
        if (uint256(s) >= 2 ** 160) return address(0);
        address account = address(uint160(uint256(s)));
        if (!_isEoa8585(account)) return address(0);
        if (!_authenticates(account, hash)) return address(0);
        return account;
    }

    function _authenticates(address account, bytes32 hash) internal view returns (bool) {
        (bytes32 msg32, bytes memory msg40) = keystore.ecrecoverMsgs(account, hash);
        if (keystore.hasRecord(account)) {
            (address verifier, bytes memory key) = keystore.recordOf(account);
            return _claim(verifier, key, msg32, msg40);
        }
        bytes memory padded = abi.encodePacked(bytes32(uint256(uint160(account))));
        if (_claim(SECP256K1_VERIFIER, padded, msg32, msg40)) return true;
        // New codeless PQ account: native authenticates() scans claims and checks
        // keccak256(0x50 || verifier || key)[12:] == account.
        uint256 n = ctx.claimCount();
        for (uint256 i = 0; i < n; i++) {
            (address verifier, bytes memory key, bytes memory msgData) = ctx.claimAt(i);
            if (keccak256(msgData) != keccak256(abi.encodePacked(msg32)) && keccak256(msgData) != keccak256(msg40)) {
                continue;
            }
            if (AddressDerivation.derive(verifier, key) == account) return true;
        }
        return false;
    }

    /// @notice r = 0 recovery for a new account that has no keystore record.
    ///         The caller supplies the verifier and key; the shim checks the
    ///         EIP-8585 derivation and the bound claim.
    function recoverWithKey(bytes32 hash, uint8 v, bytes32 r, bytes32 s, address verifier, bytes calldata key)
        external
        view
        returns (address)
    {
        if (r != bytes32(0)) return address(0);
        if (blockR0InVerify && ctx.mode() == ctx.MODE_VERIFY()) return address(0);
        if (v != 27) return address(0);
        if (uint256(s) >= 2 ** 160) return address(0);
        address account = address(uint160(uint256(s)));
        if (!_isEoa8585(account)) return address(0);
        if (keystore.hasRecord(account)) {
            (address curV, bytes memory curK) = keystore.recordOf(account);
            if (curV != verifier || keccak256(curK) != keccak256(key)) return address(0);
        } else if (!(verifier == SECP256K1_VERIFIER && key.length == 32 && address(uint160(uint256(bytes32(key)))) == account))
        {
            if (AddressDerivation.derive(verifier, key) != account) return address(0);
        }
        (bytes32 msg32, bytes memory msg40) = keystore.ecrecoverMsgs(account, hash);
        if (_claim(verifier, key, msg32, msg40)) return account;
        return address(0);
    }

    function _claim(address verifier, bytes memory key, bytes32 msg32, bytes memory msg40) internal view returns (bool) {
        if (ctx.hasClaim(verifier, key, abi.encodePacked(msg32))) return true;
        if (ctx.hasClaim(verifier, key, msg40)) return true;
        return false;
    }

    function isEoa8585Code(bytes memory code) public pure returns (bool) {
        if (code.length == 0) return true;
        return code.length == 23 && code[0] == 0xef && code[1] == 0x01 && code[2] == 0x00;
    }

    function _isEoa8585(address account) internal view returns (bool) {
        return isEoa8585Code(account.code);
    }
}
