// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title IConsolidationRequests — selectorless deployed call surface
/// @notice https://eips.ethereum.org/EIPS/eip-7251
/// @dev Descriptive interface; this file did not generate runtime.hex.
/// The fallback receives full msg.data and returns unwrapped raw bytes.
/// Public callers must use low-level call/staticcall with the documented
/// payload; no selector-bearing Solidity methods are invented here.
/// Fee query: target.staticcall(hex"") with zero value; returns raw uint256 BE.
/// Admission: target.call{value: fee}(abi.encodePacked(sourceKey, targetKey)).
/// Each key is bytes of length 48. Complete input is exactly 96 raw bytes.
/// Value must cover the current fee; overpayment is retained. Success is empty.
/// There is no function selector, ABI offset table or ABI padding.
/// CL separately validates caller authority, consolidation or compounding switch.
/// System caller 0xfffffffffffffffffffffffffffffffffffffffe drains at most two
/// records: caller20 ++ sourceKey48 ++ targetKey48. System input is ignored.
/// Low-level calls return (success, returndata); check success before
/// decoding. Documented return widths refer to raw returndata.
interface IConsolidationRequests {
    fallback(bytes calldata input)
        external
        payable
        returns (bytes memory output);
}
