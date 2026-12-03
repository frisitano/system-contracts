// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title Deployed validator deposit contract ABI
/// @notice Canonical Solidity implementation, not introduced by EIP-6110:
/// https://github.com/ethereum/solidity-deposit-contract/blob/5bf2741b50c58b844225f89018041c5d54726f8e/deposit_contract.sol
/// @dev EIP-6110 consumes its logs: https://eips.ethereum.org/EIPS/eip-6110.
/// This interface preserves selectors/event layout; it did not build the canonical runtime.
interface IValidatorDeposit {
    event DepositEvent(
        bytes pubkey,
        bytes withdrawal_credentials,
        bytes amount,
        bytes signature,
        bytes index
    );

    /// @dev Standard ABI call with selector 0x22895118. Lengths are 48/32/96;
    /// value >= 1 ether, whole gwei, fitting uint64 gwei; root must match SSZ.
    /// BLS signature verification and CL eligibility remain separate.
    function deposit(
        bytes calldata pubkey,
        bytes calldata withdrawal_credentials,
        bytes calldata signature,
        bytes32 deposit_data_root
    ) external payable;

    function get_deposit_root() external view returns (bytes32);

    /// @dev ABI dynamic bytes containing an eight-byte little-endian count.
    function get_deposit_count() external view returns (bytes memory);

    function supportsInterface(bytes4 interfaceId) external pure returns (bool);
}
