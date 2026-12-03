// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title Experimental PR14 PQ voluntary-exit request surface
/// @notice https://github.com/ethereum/leanxmss-evm-verifier/pull/14
/// @dev Draft only: no allocated mainnet address or pinned deployed runtime.
/// Fee query: target.staticcall(hex"") with zero value; returns uint256 BE.
/// Admission: target.call{value: fee}(abi.encodePacked(index, key, proof)).
/// index is uint64 (BE), key is bytes32, proof is bytes of length 2404.
/// Exact input is 2444 bytes, without selector/padding/ABI offsets.
/// Proof starts with leaf index 1 encoded as four LITTLE-endian bytes.
/// Signature binds domain, chain ID, index and key; relayer is not signed.
/// Successful admission returns empty data. CL registered-key/eligibility
/// checks remain separate; request acceptance is not proof of a completed exit.
/// System caller 0xfffffffffffffffffffffffffffffffffffffffe drains at most 16
/// caller20 ++ index8 BE ++ key32 records. Nonempty input inhibits admission;
/// empty input re-enables if inhibited. Public admissions are capped at 16/block.
/// Fallback returns raw bytes, not ABI-encoded bytes; no named method is implied.
/// Low-level calls return (success, returndata); check success before
/// decoding. Documented return widths refer to raw returndata.
interface IPQValidatorExitsDraft {
    fallback(bytes calldata input)
        external
        payable
        returns (bytes memory output);
}
