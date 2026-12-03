// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title IBuilderExits — selectorless deployed call surface
/// @notice https://eips.ethereum.org/EIPS/eip-8282
/// @dev Descriptive interface; this file did not generate runtime.hex.
/// The fallback receives full msg.data and returns unwrapped raw bytes.
/// Public callers must use low-level call/staticcall with the documented
/// payload; no selector-bearing Solidity methods are invented here.
/// Fee query: target.staticcall(hex"") with zero value; returns raw uint256 BE.
/// Admission: target.call{value: fee}(pubkey), where pubkey is exactly 48 bytes.
/// No selector, offsets or padding. Value covers fee; overpayment is retained.
/// Success returns empty data. CL separately checks caller authority/eligibility.
/// System caller 0xfffffffffffffffffffffffffffffffffffffffe drains at most 16
/// records: caller20 ++ pubkey48. Nonempty system input inhibits admission;
/// empty input can re-enable an inhibited queue. Initial excess is inhibited.
/// Deployed account presence does not establish mainnet system-hook activation.
/// Low-level calls return (success, returndata); check success before
/// decoding. Documented return widths refer to raw returndata.
interface IBuilderExits {
    fallback(bytes calldata input)
        external
        payable
        returns (bytes memory output);
}
