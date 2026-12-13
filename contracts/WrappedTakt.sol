// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title WrappedTakt (wTAKT)
 * @notice 1:1 EVM representation of Takt (TAKT) on Base with 12 decimals (1 wTAKT = 10^12 pulse).
 *         Zero owner minting, zero blacklist, zero pause, zero fee-on-transfer.
 *         Supply can ONLY enter via quorum relayer signatures proving a locked Takt L1 txHash,
 *         and anyone can burn wTAKT back to a Takt L1 Bech32m / 32-byte address hash.
 */
contract WrappedTakt {
    string public constant name = "Wrapped Takt";
    string public constant symbol = "wTAKT";
    uint8 public constant decimals = 12;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    uint256 public immutable quorum;
    address[] public relayers;
    mapping(address => bool) public isRelayer;
    mapping(bytes32 => bool) public processedL1Deposits;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event MintedFromTaktL1(address indexed to, uint256 amountPulse, bytes32 indexed taktL1TxHash);
    event BurnedToTaktL1(
        address indexed from,
        uint256 amountPulse,
        bytes32 indexed taktRecipientHash32,
        string taktBech32
    );

    error ZeroAddress();
    error ZeroAmount();
    error InsufficientBalance();
    error InsufficientAllowance();
    error InvalidQuorum();
    error DuplicateRelayer();
    error AlreadyProcessed();
    error InvalidSignature();
    error SignaturesNotSorted();

    constructor(address[] memory initialRelayers, uint256 _quorum) {
        if (_quorum == 0 || _quorum > initialRelayers.length) revert InvalidQuorum();
        quorum = _quorum;
        for (uint256 i = 0; i < initialRelayers.length; i++) {
            address r = initialRelayers[i];
            if (r == address(0)) revert ZeroAddress();
            if (isRelayer[r]) revert DuplicateRelayer();
            isRelayer[r] = true;
            relayers.push(r);
        }
    }

    function relayerCount() external view returns (uint256) {
        return relayers.length;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        if (spender == address(0)) revert ZeroAddress();
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function transfer(address to, uint256 value) external returns (bool) {
        _transfer(msg.sender, to, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            if (allowed < value) revert InsufficientAllowance();
            unchecked {
                allowance[from][msg.sender] = allowed - value;
            }
        }
        _transfer(from, to, value);
        return true;
    }

    /**
     * @notice Mints bridged wTAKT after verifying `quorum` sorted unique relayer ECDSA signatures.
     */
    function mintFromTaktL1(
        address to,
        uint256 amountPulse,
        bytes32 taktL1TxHash,
        bytes[] calldata relayerSigs
    ) external {
        if (to == address(0)) revert ZeroAddress();
        if (amountPulse == 0) revert ZeroAmount();
        if (processedL1Deposits[taktL1TxHash]) revert AlreadyProcessed();
        if (relayerSigs.length < quorum) revert InvalidQuorum();

        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19Ethereum Signed Message:\n32",
                keccak256(abi.encode("TAKT_BRIDGE_MINT_V1", block.chainid, address(this), to, amountPulse, taktL1TxHash))
            )
        );

        address prevSigner = address(0);
        for (uint256 i = 0; i < quorum; i++) {
            address signer = _recover(digest, relayerSigs[i]);
            if (!isRelayer[signer]) revert InvalidSignature();
            if (signer <= prevSigner) revert SignaturesNotSorted();
            prevSigner = signer;
        }

        processedL1Deposits[taktL1TxHash] = true;
        totalSupply += amountPulse;
        balanceOf[to] += amountPulse;

        emit Transfer(address(0), to, amountPulse);
        emit MintedFromTaktL1(to, amountPulse, taktL1TxHash);
    }

    /**
     * @notice Trustlessly burns wTAKT to release native TAKT on Takt L1 to `taktRecipientHash32`.
     */
    function burnToTaktL1(
        uint256 amountPulse,
        bytes32 taktRecipientHash32,
        string calldata taktBech32
    ) external {
        if (amountPulse == 0) revert ZeroAmount();
        if (taktRecipientHash32 == bytes32(0)) revert ZeroAddress();
        uint256 bal = balanceOf[msg.sender];
        if (bal < amountPulse) revert InsufficientBalance();

        unchecked {
            balanceOf[msg.sender] = bal - amountPulse;
            totalSupply -= amountPulse;
        }

        emit Transfer(msg.sender, address(0), amountPulse);
        emit BurnedToTaktL1(msg.sender, amountPulse, taktRecipientHash32, taktBech32);
    }

    function _transfer(address from, address to, uint256 value) internal {
        if (to == address(0)) revert ZeroAddress();
        uint256 bal = balanceOf[from];
        if (bal < value) revert InsufficientBalance();
        unchecked {
            balanceOf[from] = bal - value;
            balanceOf[to] += value;
        }
        emit Transfer(from, to, value);
    }

    function _recover(bytes32 digest, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) revert InvalidSignature();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) revert InvalidSignature();
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0)) revert InvalidSignature();
        return recovered;
    }
}
