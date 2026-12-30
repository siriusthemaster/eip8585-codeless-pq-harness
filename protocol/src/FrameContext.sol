// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Modeled EIP-8141 transaction context. Foundry has no frame transaction,
///         HASCLAIM, or FRAMEPARAM. Tests record a claim only after a real
///         signature check in ProofInbox. This contract does not verify signatures.
contract FrameContext {
    uint8 public constant MODE_DEFAULT = 0;
    uint8 public constant MODE_VERIFY = 1;
    uint8 public constant MODE_SENDER = 2;
    uint8 public constant MODE_PROOF = 3;

    uint8 public mode;
    address public sender;
    uint256 public chainId;
    bytes32 public sigHash32;
    bytes public sigHash40;
    bool public verifyRanDefaultCode;

    struct Claim {
        address verifier;
        bytes key;
        bytes msgData;
    }

    Claim[] private _claims;
    address public inbox;

    event ClaimRecorded(address indexed verifier, bytes key, bytes msgData);

    function setInbox(address inbox_) external {
        require(inbox == address(0), "inbox set");
        inbox = inbox_;
    }

    function begin(address sender_, uint256 chainId_, bytes32 sigHash32_, bytes memory sigHash40_) external {
        require(sigHash40_.length == 40, "sighash40");
        sender = sender_;
        chainId = chainId_;
        sigHash32 = sigHash32_;
        sigHash40 = sigHash40_;
        mode = MODE_PROOF;
        verifyRanDefaultCode = false;
        delete _claims;
    }

    function setMode(uint8 mode_) external {
        mode = mode_;
    }

    function markDefaultCodeVerify() external {
        require(mode == MODE_VERIFY, "not verify");
        verifyRanDefaultCode = true;
    }

    /// @dev Records a resolved claim. Only ProofInbox may call this, and only
    ///      after a real signature check or a successful contract-verifier call.
    function recordClaim(address verifier, bytes memory key, bytes memory msgData) external {
        require(msg.sender == inbox, "not inbox");
        require(key.length >= 32 && key.length <= 64, "key len");
        require(msgData.length >= 32 && msgData.length <= 64, "msg len");
        _claims.push(Claim({verifier: verifier, key: key, msgData: _resolve(msgData)}));
        emit ClaimRecorded(verifier, key, msgData);
    }

    function claimCount() external view returns (uint256) {
        return _claims.length;
    }

    function claimAt(uint256 i) external view returns (address verifier, bytes memory key, bytes memory msgData) {
        Claim storage c = _claims[i];
        return (c.verifier, c.key, c.msgData);
    }

    function hasClaim(address verifier, bytes memory key, bytes memory msgData) public view returns (bool) {
        bytes memory resolved = _resolve(msgData);
        for (uint256 i = 0; i < _claims.length; i++) {
            Claim storage c = _claims[i];
            if (c.verifier == verifier && keccak256(c.key) == keccak256(key) && keccak256(c.msgData) == keccak256(resolved))
            {
                return true;
            }
        }
        return false;
    }

    function provesKey(address verifier, bytes memory key) external view returns (bool) {
        if (hasClaim(verifier, key, new bytes(32))) return true;
        if (hasClaim(verifier, key, new bytes(40))) return true;
        return false;
    }

    function _resolve(bytes memory msgData) internal view returns (bytes memory) {
        if (msgData.length == 32 && _isZero(msgData)) {
            return abi.encodePacked(sigHash32);
        }
        if (msgData.length == 40 && _isZero(msgData)) {
            return sigHash40;
        }
        return msgData;
    }

    function _isZero(bytes memory data) internal pure returns (bool) {
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] != 0) return false;
        }
        return true;
    }
}
