// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title IDeterministicFactory — selectorless deployed call surface
/// @notice https://eips.ethereum.org/EIPS/eip-7997
/// @dev Descriptive interface; this file did not generate runtime.hex.
/// The fallback receives full msg.data and returns unwrapped raw bytes.
/// Public callers must use low-level call/staticcall with the documented
/// payload; no selector-bearing Solidity methods are invented here.
/// Caller: target.call{value: amountWei}(abi.encodePacked(salt, initcode)).
/// salt is bytes32; initcode is all remaining raw bytes, without ABI offsets.
/// No selector. Value is forwarded to the constructor executed by CREATE2.
/// Success returns exactly 20 raw address bytes, not a padded ABI address word.
/// Creation collision or constructor failure reverts with empty output.
/// Inputs shorter than 32 bytes retain the deployed length-wrap/OOG behavior.
/// This is ordinary deployment infrastructure, with no privileged system path.
/// Low-level calls return (success, returndata); check success before
/// decoding. Documented return widths refer to raw returndata.
interface IDeterministicFactory {
    fallback(bytes calldata input)
        external
        payable
        returns (bytes memory output);
}
