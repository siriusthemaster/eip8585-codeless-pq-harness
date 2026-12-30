// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FrameContext} from "./FrameContext.sol";
import {CodelessPQKeystore} from "./CodelessPQKeystore.sol";
import {AddressDerivation} from "./AddressDerivation.sol";

/// @notice Modeled EIP-8585 default-code authentication. Reads the keystore
///         record, then checks a signature-hash claim. This is a model of the
///         default-code path. Live keystore and VERIFY costs come from
///         hegota-devnet-1 receipts, not from this Foundry call.
contract DefaultCodeAuth {
    address public constant SECP256K1_VERIFIER = address(0x81a1);

    FrameContext public immutable ctx;
    CodelessPQKeystore public immutable keystore;

    constructor(FrameContext ctx_, CodelessPQKeystore keystore_) {
        ctx = ctx_;
        keystore = keystore_;
    }

    function authenticate(address account, address verifierHint, bytes calldata keyHint) external returns (bool) {
        ctx.setMode(ctx.MODE_VERIFY());
        bool ok = false;
        if (keystore.hasRecord(account)) {
            (address verifier, bytes memory key) = keystore.recordOf(account);
            ok = ctx.provesKey(verifier, key);
        } else {
            bytes memory padded = abi.encodePacked(bytes32(uint256(uint160(account))));
            if (ctx.provesKey(SECP256K1_VERIFIER, padded)) {
                ok = true;
            } else if (verifierHint != address(0) && AddressDerivation.derive(verifierHint, keyHint) == account) {
                ok = ctx.provesKey(verifierHint, keyHint);
            }
        }
        if (ok) ctx.markDefaultCodeVerify();
        return ok;
    }
}
