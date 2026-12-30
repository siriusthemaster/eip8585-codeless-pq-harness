// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FrameContext} from "./FrameContext.sol";

/// @notice Modeled EIP-8586 keyed account. VERIFY runs the default code against
///         KEY_SLOT. Calls and SENDER/DEFAULT frames run app. Plain set-delegate
///         (0x03 || delegate) swaps app and leaves the key unchanged.
///         EIP-8586 security considerations say app can write KEY_SLOT. This
///         model records that write instead of pretending the protocol stops it.
contract EIP8586Dispatcher {
    address public constant DEFAULT_ACCOUNT = address(0x8141);
    bytes3 public constant APP_PREFIX = 0xef0102;
    bytes3 public constant KEYED_PREFIX = 0xef0101;
    bytes32 public constant KEY_SLOT = 0x4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500;
    uint8 public constant SET_PLAIN_DELEGATE = 0x03;

    FrameContext public immutable ctx;

    mapping(address => bytes) public codeOf;
    mapping(address => address) public appOf;
    mapping(address => address) public verifierOf;
    mapping(address => bytes) public keyOf;

    error BadDelegate();
    error NotProven();
    error NotKeyed();

    constructor(FrameContext ctx_) {
        ctx = ctx_;
    }

    function makeKeyed(address account, address verifier, bytes calldata key) external {
        verifierOf[account] = verifier;
        keyOf[account] = key;
        appOf[account] = address(0);
        codeOf[account] = abi.encodePacked(KEYED_PREFIX, DEFAULT_ACCOUNT);
        _storeKey(account, verifier, key);
    }

    function plainSetDelegate(address account, address delegate) external {
        if (ctx.mode() != ctx.MODE_SENDER()) revert NotKeyed();
        _plainSetDelegate(account, delegate);
    }

    /// @notice Modeled plain set-delegate calldata: 0x03 || delegate, length 21.
    function plainSetDelegateData(address account, bytes calldata data) external {
        if (ctx.mode() != ctx.MODE_SENDER()) revert NotKeyed();
        if (data.length != 21 || uint8(data[0]) != SET_PLAIN_DELEGATE) revert BadDelegate();
        _plainSetDelegate(account, address(bytes20(data[1:])));
    }

    function _plainSetDelegate(address account, address delegate) internal {
        if (delegate == DEFAULT_ACCOUNT) revert BadDelegate();
        if (verifierOf[account] == address(0)) revert NotKeyed();
        if (!ctx.provesKey(verifierOf[account], keyOf[account])) revert NotProven();
        if (delegate == address(0)) {
            appOf[account] = address(0);
            codeOf[account] = abi.encodePacked(KEYED_PREFIX, DEFAULT_ACCOUNT);
        } else {
            appOf[account] = delegate;
            codeOf[account] = abi.encodePacked(APP_PREFIX, delegate);
        }
    }

    /// @notice Which code a frame or call executes. VERIFY never follows app.
    function executionTarget(address account, uint8 mode) public view returns (address) {
        bytes memory code = codeOf[account];
        bool hasApp = code.length == 23 && code[0] == 0xef && code[1] == 0x01 && code[2] == 0x02;
        if (mode == ctx.MODE_VERIFY()) {
            return DEFAULT_ACCOUNT;
        }
        if (hasApp) return appOf[account];
        return DEFAULT_ACCOUNT;
    }

    function authenticateVerify(address account) external returns (bool) {
        if (executionTarget(account, ctx.MODE_VERIFY()) != DEFAULT_ACCOUNT) return false;
        ctx.setMode(ctx.MODE_VERIFY());
        bool ok = ctx.provesKey(verifierOf[account], keyOf[account]);
        if (ok) ctx.markDefaultCodeVerify();
        return ok;
    }

    /// @notice App runs in the account context and can write KEY_SLOT, as EIP-8586 says.
    function appWriteKey(address account, address verifier, bytes calldata key) external {
        require(msg.sender == appOf[account], "not app");
        verifierOf[account] = verifier;
        keyOf[account] = key;
        _storeKey(account, verifier, key);
    }

    function storedKey(address account) external view returns (address, bytes memory) {
        return (verifierOf[account], keyOf[account]);
    }

    function _storeKey(address account, address verifier, bytes calldata key) internal {
        bytes memory rec = abi.encodePacked(verifier, uint8(key.length), key);
        bytes32 w0;
        bytes32 w1;
        assembly {
            w0 := mload(add(rec, 32))
            w1 := mload(add(rec, 64))
        }
        // Model KEY_SLOT in this contract's storage, keyed by account, because
        // Foundry cannot place 0xef0102 code on an EOA.
        bytes32 slot0 = keccak256(abi.encodePacked(KEY_SLOT, account, uint256(0)));
        bytes32 slot1 = keccak256(abi.encodePacked(KEY_SLOT, account, uint256(1)));
        assembly {
            sstore(slot0, w0)
            sstore(slot1, w1)
        }
    }
}
