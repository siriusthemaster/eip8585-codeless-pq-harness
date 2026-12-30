// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FrameContext} from "./FrameContext.sol";
import {AddressDerivation} from "./AddressDerivation.sol";

/// @notice Modeled EIP-8585 keystore. KEYSTORE_ADDRESS is TBD in the draft, so this
///         contract is deployed at a test address. Storage layout follows the spec:
///         base = keccak256(leftpad32(account)), record = verifier || len(key) || key.
contract CodelessPQKeystore {
    address public constant SECP256K1_VERIFIER = address(0x81a1);
    bytes2 public constant ECRECOVER_DOMAIN = 0x1900;

    FrameContext public immutable ctx;

    event KeyChanged(address indexed account, address verifier, bytes key);

    error NotSenderFrame();
    error NotDefaultCodeVerify();
    error BadKey();
    error MissingClaim();

    constructor(FrameContext ctx_) {
        ctx = ctx_;
    }

    function recordBase(address account) public pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(bytes32(uint256(uint160(account))))));
    }

    function hasRecord(address account) public view returns (bool) {
        uint256 base = recordBase(account);
        bytes32 word;
        assembly {
            word := sload(base)
        }
        return word != bytes32(0);
    }

    function recordOf(address account) public view returns (address verifier, bytes memory key) {
        if (!hasRecord(account)) return (address(0), bytes(""));
        uint256 base = recordBase(account);
        bytes32 w0;
        bytes32 w1;
        bytes32 w2;
        assembly {
            w0 := sload(base)
            w1 := sload(add(base, 1))
        }
        bytes memory data = abi.encodePacked(w0, w1);
        uint8 klen = uint8(data[20]);
        if (klen > 43) {
            assembly {
                w2 := sload(add(base, 2))
            }
            data = abi.encodePacked(data, w2);
        }
        verifier = address(bytes20(data));
        key = new bytes(klen);
        for (uint256 i = 0; i < klen; i++) {
            key[i] = data[21 + i];
        }
    }

    /// @notice Modeled setKey. The caller is treated as the frame sender.
    function setKey(address verifier, bytes calldata key) external {
        if (ctx.mode() != ctx.MODE_SENDER()) revert NotSenderFrame();
        if (!ctx.verifyRanDefaultCode()) revert NotDefaultCodeVerify();
        if (key.length < 32 || key.length > 64) revert BadKey();
        if (!_nonzero(key)) revert BadKey();
        if (!ctx.provesKey(verifier, key)) revert MissingClaim();

        address account = msg.sender;
        _writeRecord(account, verifier, key);
        emit KeyChanged(account, verifier, key);
    }

    function isAuthenticated(address account, bytes calldata message) external view returns (bool) {
        if (!_isEoa8585(account)) return false;
        if (hasRecord(account)) {
            (address verifier, bytes memory key) = recordOf(account);
            return _hasEcrecoverClaim(account, verifier, key, message);
        }
        bytes memory padded = abi.encodePacked(bytes32(uint256(uint160(account))));
        return _hasEcrecoverClaim(account, SECP256K1_VERIFIER, padded, message);
    }

    function isAuthenticated(address account, bytes calldata message, address verifier, bytes calldata key)
        external
        view
        returns (bool)
    {
        if (!_isEoa8585(account)) return false;
        if (hasRecord(account)) {
            (address curV, bytes memory curK) = recordOf(account);
            if (curV != verifier || keccak256(curK) != keccak256(key)) return false;
        } else if (verifier == SECP256K1_VERIFIER && key.length == 32 && address(uint160(uint256(bytes32(key)))) == account)
        {
            // ECDSA key of an unmigrated account
        } else if (AddressDerivation.derive(verifier, key) != account) {
            return false;
        }
        return _hasEcrecoverClaim(account, verifier, key, message);
    }

    function ecrecoverMsgs(address account, bytes32 hash) public pure returns (bytes32 msg32, bytes memory msg40) {
        msg32 = keccak256(abi.encodePacked(ECRECOVER_DOMAIN, account, hash));
        msg40 = abi.encodePacked(msg32, bytes8(0));
    }

    function _hasEcrecoverClaim(address account, address verifier, bytes memory key, bytes calldata message)
        internal
        view
        returns (bool)
    {
        (bytes32 msg32, bytes memory msg40) = ecrecoverMsgs(account, bytes32(message));
        if (ctx.hasClaim(verifier, key, abi.encodePacked(msg32))) return true;
        if (ctx.hasClaim(verifier, key, msg40)) return true;
        return false;
    }

    function _writeRecord(address account, address verifier, bytes calldata key) internal {
        uint256 base = recordBase(account);
        bytes memory rec = abi.encodePacked(verifier, uint8(key.length), key);
        bytes32 w0;
        bytes32 w1;
        assembly {
            w0 := mload(add(rec, 32))
            w1 := mload(add(rec, 64))
        }
        assembly {
            sstore(base, w0)
            sstore(add(base, 1), w1)
        }
        if (key.length > 43) {
            bytes32 w2;
            assembly {
                w2 := mload(add(rec, 96))
            }
            assembly {
                sstore(add(base, 2), w2)
            }
        }
    }

    /// @dev EIP-8585 is_eoa: empty code, or EIP-7702 indicator 0xef0100.
    function _isEoa8585(address account) internal view returns (bool) {
        bytes memory code = account.code;
        if (code.length == 0) return true;
        return code.length == 23 && code[0] == 0xef && code[1] == 0x01 && code[2] == 0x00;
    }

    function _nonzero(bytes calldata key) internal pure returns (bool) {
        for (uint256 i = 0; i < key.length; i++) {
            if (key[i] != 0) return true;
        }
        return false;
    }
}
