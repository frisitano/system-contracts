"""Define call inputs and state access using EELS types and journaling."""

from dataclasses import dataclass, field

from ethereum.forks.prague.blocks import Log
from ethereum.forks.prague.state_tracker import (
    TransactionState,
    get_storage,
    set_storage,
)
from ethereum.state import Address
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U256

SYSTEM_ADDRESS = Address(bytes.fromhex("ff" * 19 + "fe"))
WORD_MODULUS = 2**256


class Revert(Exception):
    """Reject a call without committing state or logs."""


class StaticViolation(Exception):
    """Reject a write in a static execution frame."""


@dataclass(frozen=True)
class Call:
    """Describe one already-selected call frame, not a transaction envelope."""

    address: Address
    caller: Address
    data: bytes = b""
    value: U256 = U256(0)
    block_number: U256 = U256(0)
    timestamp: U256 = U256(0)
    is_static: bool = False


@dataclass
class Context:
    """Expose explicit EELS account storage and the current call frame."""

    state: TransactionState
    call: Call
    logs: list[Log] = field(default_factory=list)

    def sload(self, slot: int) -> int:
        """Read a 256-bit storage word from this contract's account."""
        key = Bytes32((slot % WORD_MODULUS).to_bytes(32, "big"))
        return int(get_storage(self.state, self.call.address, key))

    def sstore(self, slot: int, value: int) -> None:
        """Write a storage word, rejecting writes in a static frame."""
        self.require_writable()
        key = Bytes32((slot % WORD_MODULUS).to_bytes(32, "big"))
        set_storage(
            self.state, self.call.address, key, U256(value % WORD_MODULUS)
        )

    def require_writable(self) -> None:
        """Reject a state-changing operation in a static frame."""
        if self.call.is_static:
            raise StaticViolation

    def log(self, data: bytes) -> None:
        """Append an anonymous EELS log to this call's output."""
        self.require_writable()
        self.logs.append(Log(self.call.address, (), data))


def require(condition: bool, reason: str) -> None:
    """Revert if a contract precondition is not satisfied."""
    if not condition:
        raise Revert(reason)


def calldata_word(data: bytes) -> int:
    """Read the first calldata word with EVM zero-padding semantics."""
    return int.from_bytes(data[:32].ljust(32, b"\x00"), "big")


def word(value: int) -> bytes:
    """Encode an EVM word, preserving modulo-256-bit arithmetic."""
    return (value % WORD_MODULUS).to_bytes(32, "big")
