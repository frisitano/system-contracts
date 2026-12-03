// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title Draft EIP-8483 validator PQ preregistration call surface
/// @notice https://eips.ethereum.org/EIPS/eip-8483
/// @dev Reference: leanxmss-evm-verifier PR14 at 593b5927a228ccc59fcdff11a4934e50e52e0afc.
/// No allocated/deployed address or pinned deployed runtime is asserted.
/// Query: target.staticcall(hex"") with zero value returns uint256 BE fee.
/// Add: target.call{value: fee}(abi.encodePacked(blsKey, pqData, proof)).
/// blsKey and pqData are bytes of exact length 48 and 64; proof is 2404 bytes.
/// Input is exactly 2516 bytes with no selector, offsets or padding.
/// Proof leaf 0 is encoded in its first four bytes LITTLE-endian. The digest
/// binds the domain, chain ID, BLS key and pqData[0:32] (XMSS key), excluding
/// caller and pqData[32:64]. CL checks caller against withdrawal credentials.
/// Admission returns empty bytes, logs caller20 ++ blsKey48 ++ pqData64,
/// and retains the whole payment. At most 256 requests are added per block.
/// System caller 0xfffffffffffffffffffffffffffffffffffffffe drains at most
/// 1024 FIFO records of 132 bytes each, without proofs or request-type prefix.
/// Nonempty system input inhibits admission; empty input re-enables if inhibited.
/// Low-level calls return (success, returndata); check success before decoding.
/// Output is raw returndata, not an ABI-encoded bytes wrapper.
interface IPQValidatorRegistrationDraft {
    fallback(bytes calldata input)
        external
        payable
        returns (bytes memory output);
}
