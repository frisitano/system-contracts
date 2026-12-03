// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title IBlockHashHistory — selectorless deployed call surface
/// @notice https://eips.ethereum.org/EIPS/eip-2935
/// @dev Descriptive interface; this file did not generate runtime.hex.
/// The fallback receives full msg.data and returns unwrapped raw bytes.
/// Public callers must use low-level call/staticcall with the documented
/// payload; no selector-bearing Solidity methods are invented here.
/// Public lookup: target.staticcall(abi.encode(uint256(blockNumber))).
/// Input is exactly 32 big-endian block-number bytes, without a selector.
/// Success returns a raw 32-byte hash; current/future/out-of-window reads revert.
/// Public reads permit attached ETH via call; staticcall sends none.
/// System caller 0xfffffffffffffffffffffffffffffffffffffffe stores the first
/// padded input word as the parent hash at execution block number minus one.
/// Low-level calls return (success, returndata); check success before
/// decoding. Documented return widths refer to raw returndata.
interface IBlockHashHistory {
    fallback(bytes calldata input)
        external
        payable
        returns (bytes memory output);
}
