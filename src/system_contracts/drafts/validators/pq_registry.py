"""Draft registry for 40-byte post-quantum validator keys.

Raw calldata starts with a one-byte operation:
- 0x00 reads one key and returns a 40-byte value.
- 0x01 sets a pending value from a key followed by a 40-byte commitment.
- 0x02 marks one key occupied, or lets the system seed a packed key list.
- 0x03 lets the system set permissions from an address and a one-byte flag.

Values zero and one are reserved for unused and occupied, encoded big-endian.
All other values are opaque commitments. The registry does not compute them.
A deposit authority checks admission and matches a pending commitment before
marking the key occupied. System batches are idempotent for occupied keys.
All mutations use the EELS call journal.
"""

from dataclasses import dataclass
from typing import ClassVar

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import Address
from ethereum_types.bytes import FixedBytes
from ethereum_types.numeric import U256

from ...packed import PackedRecord
from ...utils.helpers import (
    SYSTEM_ADDRESS,
    read_storage,
    require,
    require_writable,
    write_storage,
)
from ...utils.queue import read_words, write_words

GET_VALUE = b"\x00"
SET_VALUE = b"\x01"
SET_OCCUPIED = b"\x02"
SET_AUTHORITY = b"\x03"
ENTRY_DOMAIN = keccak256(b"PQ validator registry entry")
AUTHORITY_DOMAIN = keccak256(b"PQ validator registry authority")


class RegistryBytes(FixedBytes):
    """Full key or commitment bytes, in wire order."""

    LENGTH: ClassVar[int] = 40


UNUSED = RegistryBytes(bytes(40))
OCCUPIED = RegistryBytes(bytes(39) + b"\x01")


class WriteFlag(FixedBytes):
    """One grants write access and zero revokes it."""

    LENGTH: ClassVar[int] = 1


@dataclass(frozen=True)
class SetValueInput(PackedRecord):
    key: RegistryBytes
    value: RegistryBytes


@dataclass(frozen=True)
class SetAuthorityInput(PackedRecord):
    authority: Address
    enabled: WriteFlag


def execute(evm: Evm) -> None:
    """Read or mutate the registry under the current caller's permissions."""
    require(evm.message.value == 0, "registry call cannot receive value")
    data = evm.message.data
    operation, payload = data[:1], data[1:]
    if operation == GET_VALUE:
        require(len(payload) == RegistryBytes.LENGTH, "invalid key length")
        _, evm.output = lookup(evm, RegistryBytes(payload))
        return

    if operation == SET_VALUE:
        set_value(evm, SetValueInput.decode(payload, byteorder="big"))
    elif operation == SET_OCCUPIED:
        set_occupied(evm, payload)
    elif operation == SET_AUTHORITY:
        set_authority(evm, SetAuthorityInput.decode(payload, byteorder="big"))
    else:
        raise Revert("unknown registry operation")


def set_value(evm: Evm, request: SetValueInput) -> None:
    """Reserve an unused key for one pending commitment."""
    require_writer(evm)
    require(request.value not in (UNUSED, OCCUPIED), "reserved registry value")
    slot, value = lookup(evm, request.key)
    require(value == UNUSED, "registry entry already set")
    write_words(evm, slot, request.key + request.value, 3)


def set_occupied(evm: Evm, payload: bytes) -> None:
    """Occupy one key or seed a system batch."""
    require_writer(evm)
    batch = evm.message.caller == SYSTEM_ADDRESS
    width = RegistryBytes.LENGTH
    if batch:
        require(bool(payload) and len(payload) % width == 0, "invalid batch")
    else:
        require(len(payload) == width, "invalid key length")

    require_writable(evm)
    for offset in range(0, len(payload), width):
        key = RegistryBytes(payload[offset : offset + width])
        slot, value = lookup(evm, key)
        if batch and value == OCCUPIED:
            continue
        require(value != OCCUPIED, "key already occupied")
        write_words(evm, slot, key + OCCUPIED, 3)


def set_authority(evm: Evm, request: SetAuthorityInput) -> None:
    """Set or revoke an address's write access."""
    require(evm.message.caller == SYSTEM_ADDRESS, "system caller required")
    require(
        request.authority not in (SYSTEM_ADDRESS, Address(bytes(20))),
        "invalid registry authority",
    )
    enabled = U256.from_be_bytes(request.enabled)
    require(enabled <= U256(1), "invalid writer flag")
    write_storage(
        evm, storage_slot(AUTHORITY_DOMAIN, request.authority), enabled
    )


def lookup(evm: Evm, key: RegistryBytes) -> tuple[U256, RegistryBytes]:
    slot = storage_slot(ENTRY_DOMAIN, key)
    width = RegistryBytes.LENGTH
    record = read_words(evm, slot, 3, 2 * width)
    value = RegistryBytes(record[width:])
    if value != UNUSED:
        require(record[:width] == key, "registry key slot conflict")
    return slot, value


def require_writer(evm: Evm) -> None:
    caller = evm.message.caller
    slot = storage_slot(AUTHORITY_DOMAIN, caller)
    require(
        caller == SYSTEM_ADDRESS or read_storage(evm, slot) == U256(1),
        "unauthorized caller",
    )


def storage_slot(domain: bytes, key: bytes) -> U256:
    return U256.from_be_bytes(keccak256(domain + key))
