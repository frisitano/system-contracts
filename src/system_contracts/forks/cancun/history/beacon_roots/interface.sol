// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title IBeaconRoots — selectorless deployed call surface
/// @notice https://eips.ethereum.org/EIPS/eip-4788
/// @dev Descriptive interface; this file did not generate runtime.hex.
/// The fallback receives full msg.data and returns unwrapped raw bytes.
/// Public callers must use low-level call/staticcall with the documented
/// payload; no selector-bearing Solidity methods are invented here.
/// Public lookup: target.staticcall(abi.encode(uint256(timestamp))).
/// Input is exactly 32 big-endian timestamp bytes, without a selector.
/// Success returns the raw 32-byte root. Missing/overwritten or zero keys revert.
/// Public reads permit attached ETH via call; staticcall sends none.
/// System caller 0xfffffffffffffffffffffffffffffffffffffffe writes the parent
/// root from the first padded input word under the execution timestamp.
/// Low-level calls return (success, returndata); check success before
/// decoding. Documented return widths refer to raw returndata.
interface IBeaconRoots {
    fallback(bytes calldata input)
        external
        payable
        returns (bytes memory output);
}
