"""Draft registry for 40-byte post-quantum validator keys.

Calls use canonical Solidity ABI encoding:
- getValue(bytes) reads one 40-byte key and returns a 40-byte value.
- setValue(bytes,bytes) sets or replaces the value for a 40-byte key.
- setAuthority(address,bool) lets the system grant or revoke write access.

Values zero and one are reserved for unused and occupied, encoded big-endian.
All other values are opaque to the registry. Authorized writers own the
transition policy. Writing zero clears the record.
Deployment initializes the system caller as a writer. All mutations use the
EELS call journal.
"""

from typing import ClassVar

from eth_abi.abi import decode, encode
from eth_abi.exceptions import DecodingError
from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.state_tracker import TransactionState, set_storage
from ethereum.forks.prague.vm import Evm
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import Address
from ethereum_types.bytes import FixedBytes
from ethereum_types.numeric import U256

from ...utils.helpers import (
    SYSTEM_ADDRESS,
    read_storage,
    require,
    write_storage,
)
from ...utils.queue import read_words, write_words

GET_VALUE = keccak256(b"getValue(bytes)")[:4]
SET_VALUE = keccak256(b"setValue(bytes,bytes)")[:4]
SET_AUTHORITY = keccak256(b"setAuthority(address,bool)")[:4]
ENTRY_DOMAIN = keccak256(b"PQ validator registry entry")
AUTHORITY_DOMAIN = keccak256(b"PQ validator registry authority")
# The low two bits select a word within a four-slot group.
SLOT_TAG_MASK = U256(3)


class RegistryKey(FixedBytes):
    """Full public-key bytes, in wire order."""

    LENGTH: ClassVar[int] = 40


class RegistryValue(FixedBytes):
    """A 40-byte registry state or pending commitment."""

    LENGTH: ClassVar[int] = 40


UNUSED = RegistryValue(bytes(40))
OCCUPIED = RegistryValue(bytes(39) + b"\x01")


def initialize_storage(state: TransactionState, address: Address) -> None:
    """Model the init code's storage write to the new registry account."""
    slot = authority_slot(SYSTEM_ADDRESS)
    set_storage(
        state,
        address,
        slot.to_be_bytes32(),
        U256.from_be_bytes(SYSTEM_ADDRESS),
    )


def execute(evm: Evm) -> None:
    """Read or mutate the registry under the current caller's permissions."""
    require(evm.message.value == 0, "registry call cannot receive value")
    data = evm.message.data
    operation, payload = data[:4], data[4:]
    if operation == GET_VALUE:
        (key,) = decode_abi(("bytes",), payload)
        assert isinstance(key, bytes)
        require(len(key) == RegistryKey.LENGTH, "invalid key length")
        _, found = lookup(evm, RegistryKey(key))
        evm.output = encode(("bytes",), (found,))
    elif operation == SET_VALUE:
        key, value = decode_abi(("bytes", "bytes"), payload)
        assert isinstance(key, bytes)
        require(len(key) == RegistryKey.LENGTH, "invalid key length")
        assert isinstance(value, bytes)
        require(len(value) == RegistryValue.LENGTH, "invalid value length")
        set_value(evm, RegistryKey(key), RegistryValue(value))
    elif operation == SET_AUTHORITY:
        authority, enabled = decode_abi(("address", "bool"), payload)
        assert isinstance(authority, str) and isinstance(enabled, bool)
        set_authority(evm, Address(bytes.fromhex(authority[2:])), enabled)
    else:
        raise Revert("unknown registry operation")


def set_value(evm: Evm, key: RegistryKey, value: RegistryValue) -> None:
    """Write a value or clear all three record words for a zero value."""
    require_writer(evm)
    slot, _ = lookup(evm, key)
    record = bytes(RegistryKey.LENGTH + RegistryValue.LENGTH)
    if value != UNUSED:
        record = key + value
    write_words(evm, slot, record, 3)


def set_authority(evm: Evm, authority: Address, enabled: bool) -> None:
    """Set or revoke an address's write access."""
    require(evm.message.caller == SYSTEM_ADDRESS, "system caller required")
    slot = authority_slot(authority)
    value = U256.from_be_bytes(authority) if enabled else U256(0)
    write_storage(evm, slot, value)


def encode_get_value(key: RegistryKey) -> bytes:
    return GET_VALUE + encode(("bytes",), (key,))


def encode_set_value(key: RegistryKey, value: RegistryValue) -> bytes:
    return SET_VALUE + encode(("bytes", "bytes"), (key, value))


def decode_value(data: bytes) -> RegistryValue:
    (value,) = decode_abi(("bytes",), data)
    assert isinstance(value, bytes)
    require(
        len(value) == RegistryValue.LENGTH, "invalid registry return width"
    )
    return RegistryValue(value)


def decode_abi(types: tuple[str, ...], payload: bytes) -> tuple[object, ...]:
    """Accept exactly the canonical encoding for these argument types."""
    try:
        arguments = decode(types, payload)
    except (DecodingError, OverflowError) as exc:
        raise Revert("invalid registry ABI data") from exc
    require(encode(types, arguments) == payload, "noncanonical registry ABI")
    return arguments


def lookup(evm: Evm, key: RegistryKey) -> tuple[U256, RegistryValue]:
    slot = entry_slot(key)
    record = read_words(
        evm, slot, 3, RegistryKey.LENGTH + RegistryValue.LENGTH
    )
    value = RegistryValue(record[RegistryKey.LENGTH :])
    if value != UNUSED:
        require(
            record[: RegistryKey.LENGTH] == key, "registry key slot conflict"
        )
    return slot, value


def require_writer(evm: Evm) -> None:
    caller = evm.message.caller
    slot = authority_slot(caller)
    # Writer calls have nonzero callers, so an empty slot cannot match.
    require(
        read_storage(evm, slot) == U256.from_be_bytes(caller),
        "unauthorized caller",
    )


def entry_slot(key: RegistryKey) -> U256:
    """Derive the four-word-aligned base of a three-word record."""
    slot = U256.from_be_bytes(keccak256(ENTRY_DOMAIN + key))
    return slot & ~SLOT_TAG_MASK


def authority_slot(address: Address) -> U256:
    """Derive an authority slot in the fourth position of a group."""
    slot = U256.from_be_bytes(keccak256(AUTHORITY_DOMAIN + address))
    return slot | SLOT_TAG_MASK
