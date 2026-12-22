// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

interface IPQRegistry {
    function getValue(bytes calldata key) external view returns (bytes memory);
    function setValue(bytes calldata key, bytes calldata value) external;
    function setAuthority(address authority, bool enabled) external;
}
