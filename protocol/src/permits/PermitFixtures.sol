// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EcrecoverR0Shim} from "../EcrecoverR0Shim.sol";

/// @notice EIP-2612, EIP-3009 and a Permit2-style SignatureTransfer that recover
///         the signer through EcrecoverR0Shim. The shim is required because
///         Foundry's address-1 precompile is still Prague ECRECOVER.
///         Digest construction matches the lockout-harness fixtures: hand-built
///         EIP-712, no ERC-1271 branch.

contract Permit2612 {
    EcrecoverR0Shim public immutable shim;
    string public constant name = "Permit Fixture";
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public nonces;

    bytes32 public constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    constructor(EcrecoverR0Shim shim_) {
        shim = shim_;
    }

    function mint(address to, uint256 v) external {
        balanceOf[to] += v;
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
    }

    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external
    {
        require(block.timestamp <= deadline, "expired");
        bytes32 digest = _permitDigest(owner, spender, value, deadline);
        address rec = shim.recover(digest, v, r, s);
        require(rec != address(0) && rec == owner, "bad permit");
        allowance[owner][spender] = value;
    }

    function permitWithKey(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s,
        address verifier,
        bytes calldata key
    ) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 digest = _permitDigest(owner, spender, value, deadline);
        address rec = shim.recoverWithKey(digest, v, r, s, verifier, key);
        require(rec != address(0) && rec == owner, "bad permit");
        allowance[owner][spender] = value;
    }

    function _permitDigest(address owner, address spender, uint256 value, uint256 deadline) internal returns (bytes32) {
        uint256 nonce = nonces[owner]++;
        bytes32 structHash = keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonce, deadline));
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
    }

    function transferFrom(address from, address to, uint256 v) external returns (bool) {
        uint256 a = allowance[from][msg.sender];
        if (a != type(uint256).max) allowance[from][msg.sender] = a - v;
        balanceOf[from] -= v;
        balanceOf[to] += v;
        return true;
    }
}

contract Auth3009 {
    EcrecoverR0Shim public immutable shim;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;

    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );

    constructor(EcrecoverR0Shim shim_) {
        shim = shim_;
    }

    function mint(address to, uint256 v) external {
        balanceOf[to] += v;
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Auth Fixture"),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
    }

    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s,
        address verifier,
        bytes calldata key
    ) external {
        require(block.timestamp > validAfter, "not yet");
        require(block.timestamp < validBefore, "expired");
        require(!authorizationState[from][nonce], "used");
        bytes32 digest = _authDigest(from, to, value, validAfter, validBefore, nonce);
        address rec = r == bytes32(0)
            ? shim.recover(digest, v, r, s)
            : shim.recoverWithKey(digest, v, r, s, verifier, key);
        require(rec == from, "bad signer");
        authorizationState[from][nonce] = true;
        balanceOf[from] -= value;
        balanceOf[to] += value;
    }

    function _authDigest(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal view returns (bytes32) {
        bytes32 structHash =
            keccak256(abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce));
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
    }
}

/// @dev Permit2 SignatureTransfer shape: nonce bitmap, EIP-712, ecrecover only.
///      Not the mainnet runtime. The mainnet runtime is checked separately for
///      its code hash; this fixture is the ecrecover path Permit2 uses when the
///      signer has no code.
contract Permit2Like {
    EcrecoverR0Shim public immutable shim;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(uint256 => uint256)) public nonceBitmap;

    bytes32 public constant TOKEN_PERMISSIONS_TYPEHASH = keccak256("TokenPermissions(address token,uint256 amount)");
    bytes32 public constant PERMIT_TRANSFER_FROM_TYPEHASH = keccak256(
        "PermitTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline)TokenPermissions(address token,uint256 amount)"
    );

    constructor(EcrecoverR0Shim shim_) {
        shim = shim_;
    }

    function mint(address to, uint256 v) external {
        balanceOf[to] += v;
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,uint256 chainId,address verifyingContract)"),
                keccak256("Permit2"),
                block.chainid,
                address(this)
            )
        );
    }

    function permitTransferFrom(
        address token,
        uint256 amount,
        uint256 nonce,
        uint256 deadline,
        address owner,
        address to,
        uint8 v,
        bytes32 r,
        bytes32 s,
        address verifier,
        bytes calldata key
    ) external {
        require(block.timestamp <= deadline, "expired");
        uint256 word = nonce >> 8;
        uint256 bit = 1 << (nonce & 0xff);
        require(nonceBitmap[owner][word] & bit == 0, "nonce");
        nonceBitmap[owner][word] |= bit;
        bytes32 digest = _transferDigest(token, amount, nonce, deadline);
        address rec = r == bytes32(0)
            ? shim.recover(digest, v, r, s)
            : shim.recoverWithKey(digest, v, r, s, verifier, key);
        require(rec == owner, "bad signer");
        balanceOf[owner] -= amount;
        balanceOf[to] += amount;
    }

    function _transferDigest(address token, uint256 amount, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        bytes32 permitted = keccak256(abi.encode(TOKEN_PERMISSIONS_TYPEHASH, token, amount));
        bytes32 structHash = keccak256(abi.encode(PERMIT_TRANSFER_FROM_TYPEHASH, permitted, msg.sender, nonce, deadline));
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
    }
}
