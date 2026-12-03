// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title IBuilderDeposits — selectorless deployed call surface
/// @notice https://eips.ethereum.org/EIPS/eip-8282
/// @dev Descriptive interface; this file did not generate runtime.hex.
/// The fallback receives full msg.data and returns unwrapped raw bytes.
/// Public callers must use low-level call/staticcall with the documented
/// payload; no selector-bearing Solidity methods are invented here.
/// Fee query: target.staticcall(hex"") with zero value; returns raw uint256 BE.
/// Admission: target.call{value: fee + uint256(amountGwei) * 1 gwei}(
///     abi.encodePacked(pubkey, credentials, amountGwei, signature)).
/// pubkey is bytes length 48; credentials is bytes32; amountGwei is uint64;
/// signature is bytes length 96. Validate dynamic byte lengths before packing.
/// Input is exactly 184 bytes: key48 ++ credentials32 ++ amount8 BE ++ proof96.
/// No selector or ABI offsets/padding. Minimum credited stake is 1 ETH.
/// Value covers stake plus fee; extra ETH is retained. Success is empty.
/// CL checks the BLS proof/credential policy. EL admission does not verify them.
/// System caller 0xfffffffffffffffffffffffffffffffffffffffe drains at most 64
/// records with the same fields and an 8-byte LITTLE-endian amount.
/// Nonempty system input inhibits public admission; empty input can re-enable.
/// Deployed account presence does not establish mainnet system-hook activation.
/// Low-level calls return (success, returndata); check success before
/// decoding. Documented return widths refer to raw returndata.
interface IBuilderDeposits {
    fallback(bytes calldata input)
        external
        payable
        returns (bytes memory output);
}
