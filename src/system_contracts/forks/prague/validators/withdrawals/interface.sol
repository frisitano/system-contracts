// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title IWithdrawalRequests — selectorless deployed call surface
/// @notice https://eips.ethereum.org/EIPS/eip-7002
/// @dev Descriptive interface; this file did not generate runtime.hex.
/// The fallback receives full msg.data and returns unwrapped raw bytes.
/// Public callers must use low-level call/staticcall with the documented
/// payload; no selector-bearing Solidity methods are invented here.
/// Fee query: target.staticcall(hex"") with zero value; returns raw uint256 BE.
/// Admission: target.call{value: fee}(abi.encodePacked(pubkey, amountGwei)).
/// pubkey must be bytes of length 48; amountGwei must be a uint64 (8 BE bytes).
/// The complete input is exactly 56 bytes, with no function selector or padding.
/// Value must cover the current fee; overpayment is retained. Success is empty.
/// Caller is recorded, but CL authority and eligibility checks remain separate.
/// System caller 0xfffffffffffffffffffffffffffffffffffffffe drains at most 16
/// records: caller20 ++ pubkey48 ++ amount8 LE. System input is ignored.
/// Low-level calls return (success, returndata); check success before
/// decoding. Documented return widths refer to raw returndata.
interface IWithdrawalRequests {
    fallback(bytes calldata input)
        external
        payable
        returns (bytes memory output);
}
