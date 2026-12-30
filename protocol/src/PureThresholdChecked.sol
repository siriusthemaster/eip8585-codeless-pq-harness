// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FrameContext} from "./FrameContext.sol";
import {PureThresholdVerifier} from "./PureThresholdVerifier.sol";

/// @notice Same parser as PureThresholdVerifier, with HASCLAIM modeled by
///         FrameContext. The lookup is an external call, so this contract is
///         not valid in the pure context and is not the gas subject. It exists
///         so tests can reject a missing member claim.
contract PureThresholdChecked is PureThresholdVerifier {
    FrameContext public immutable ctx;

    constructor(FrameContext ctx_) {
        ctx = ctx_;
    }

    function _hasClaim(address verifier, bytes calldata member, bytes calldata msgData)
        internal
        override
        returns (bool)
    {
        return ctx.hasClaim(verifier, member, msgData);
    }
}
