// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title TaktHashchainChannel
 * @notice Non-custodial, zero-admin ERC-20 escrow for Takt L2 keccak_256 pay-per-chunk streams
 *         on Base (supports USDC, wTAKT, or any standard ERC-20).
 *         Verified 1:1 against the Takt hashchain (keccak_256^steps(finalPreimage) == rootHash).
 */
contract TaktHashchainChannel {
    enum ChannelStatus {
        NONE,
        OPEN,
        CLOSED,
        REFUNDED
    }

    struct Channel {
        address token;
        address sender;
        address recipient;
        uint128 deposit;
        bytes32 rootHash;
        uint32 maxSteps;
        uint128 unitPrice;
        uint64 expiresAt;
        ChannelStatus status;
        uint128 settledAmount;
        uint32 stepsSettled;
    }

    mapping(address => uint64) public nonces;
    mapping(bytes32 => Channel) public channels;

    uint256 private _lock = 1;

    event ChannelOpened(
        bytes32 indexed channelId,
        address indexed token,
        address indexed sender,
        address recipient,
        uint64 nonce,
        uint128 deposit,
        bytes32 rootHash,
        uint32 maxSteps,
        uint128 unitPrice,
        uint64 expiresAt
    );

    event ChannelClosed(
        bytes32 indexed channelId,
        address indexed recipient,
        uint32 steps,
        uint128 settledAmount,
        uint128 changeAmount,
        bytes32 finalPreimage
    );

    event ChannelRefunded(bytes32 indexed channelId, address indexed sender, uint128 deposit);

    error ReentrantCall();
    error InvalidParticipants();
    error InvalidChannelEconomics();
    error InvalidExpiry();
    error ChannelNotOpen();
    error UnauthorizedCaller();
    error InvalidSteps();
    error InvalidHashchainProof();
    error NotExpiredYet();
    error TokenTransferFailed();

    modifier nonReentrant() {
        if (_lock != 1) revert ReentrantCall();
        _lock = 2;
        _;
        _lock = 1;
    }

    function openChannel(
        address token,
        address recipient,
        uint128 deposit,
        bytes32 rootHash,
        uint32 maxSteps,
        uint128 unitPrice,
        uint64 expiresAt
    ) external nonReentrant returns (bytes32 channelId) {
        if (token == address(0) || recipient == address(0) || recipient == msg.sender) {
            revert InvalidParticipants();
        }
        if (maxSteps == 0 || unitPrice == 0 || deposit == 0 || rootHash == bytes32(0)) {
            revert InvalidChannelEconomics();
        }
        if (uint256(deposit) < uint256(maxSteps) * uint256(unitPrice)) {
            revert InvalidChannelEconomics();
        }
        if (expiresAt <= block.timestamp) {
            revert InvalidExpiry();
        }

        uint64 nonce = nonces[msg.sender];
        unchecked {
            nonces[msg.sender] = nonce + 1;
        }

        channelId = keccak256(
            abi.encode(block.chainid, address(this), msg.sender, recipient, nonce, token, rootHash)
        );
        if (channels[channelId].status != ChannelStatus.NONE) {
            revert ChannelNotOpen();
        }

        channels[channelId] = Channel({
            token: token,
            sender: msg.sender,
            recipient: recipient,
            deposit: deposit,
            rootHash: rootHash,
            maxSteps: maxSteps,
            unitPrice: unitPrice,
            expiresAt: expiresAt,
            status: ChannelStatus.OPEN,
            settledAmount: 0,
            stepsSettled: 0
        });

        _safeTransferFrom(token, msg.sender, address(this), deposit);

        emit ChannelOpened(
            channelId,
            token,
            msg.sender,
            recipient,
            nonce,
            deposit,
            rootHash,
            maxSteps,
            unitPrice,
            expiresAt
        );
    }

    function closeChannel(
        bytes32 channelId,
        bytes32 finalPreimage,
        uint32 steps
    ) external nonReentrant returns (uint128 settledAmount, uint128 changeAmount) {
        Channel storage ch = channels[channelId];
        if (ch.status != ChannelStatus.OPEN) revert ChannelNotOpen();
        if (msg.sender != ch.recipient) revert UnauthorizedCaller();
        if (steps == 0 || steps > ch.maxSteps) revert InvalidSteps();

        bytes32 cur = finalPreimage;
        assembly {
            for { let i := 0 } lt(i, steps) { i := add(i, 1) } {
                mstore(0x00, cur)
                cur := keccak256(0x00, 0x20)
            }
        }
        if (cur != ch.rootHash) revert InvalidHashchainProof();

        uint256 rawDue = uint256(steps) * uint256(ch.unitPrice);
        settledAmount = rawDue > ch.deposit ? ch.deposit : uint128(rawDue);
        changeAmount = ch.deposit - settledAmount;

        ch.status = ChannelStatus.CLOSED;
        ch.settledAmount = settledAmount;
        ch.stepsSettled = steps;

        if (settledAmount > 0) {
            _safeTransfer(ch.token, ch.recipient, settledAmount);
        }
        if (changeAmount > 0) {
            _safeTransfer(ch.token, ch.sender, changeAmount);
        }

        emit ChannelClosed(channelId, ch.recipient, steps, settledAmount, changeAmount, finalPreimage);
    }

    function refundExpiredChannel(bytes32 channelId) external nonReentrant {
        Channel storage ch = channels[channelId];
        if (ch.status != ChannelStatus.OPEN) revert ChannelNotOpen();
        if (msg.sender != ch.sender) revert UnauthorizedCaller();
        if (block.timestamp < ch.expiresAt) revert NotExpiredYet();

        ch.status = ChannelStatus.REFUNDED;
        uint128 amount = ch.deposit;
        _safeTransfer(ch.token, ch.sender, amount);

        emit ChannelRefunded(channelId, ch.sender, amount);
    }

    function _safeTransfer(address token, address to, uint256 value) internal {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, value));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert TokenTransferFailed();
        }
    }

    function _safeTransferFrom(address token, address from, address to, uint256 value) internal {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, value));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert TokenTransferFailed();
        }
    }
}
