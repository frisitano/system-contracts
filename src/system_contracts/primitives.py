"""Encoding and semantic state helpers over actual EELS execution frames.

These are high-level specification conveniences, NOT EVM opcode handlers.
Storage helpers call EELS's state tracker and enforce static writes, but do not
charge SLOAD/SSTORE gas, track warm accesses or calculate refunds. Log helpers
append actual EELS logs without LOG opcode memory expansion or gas charges.

The EELS interpreter owns frame value transfer, exceptions and rollback. Word
normalization models 256-bit EVM arithmetic; it is not a native gas schedule.
Canonical bytecode remains the reference for exact opcode execution behavior.
"""

from ethereum.forks.prague.blocks import Log
from ethereum.forks.prague.state_tracker import get_storage, set_storage
from ethereum.forks.prague.vm import Evm
from ethereum.forks.prague.vm.exceptions import Revert, WriteInStaticContext
from ethereum.state import Address
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U256

SYSTEM_ADDRESS = Address(bytes.fromhex("ff" * 19 + "fe"))
WORD_MODULUS = 2**256


def require(condition: bool, reason: str) -> None:
    """Reject an unmet contract condition with the EELS revert exception."""
    if not condition:
        raise Revert(reason)


def require_writable(evm: Evm) -> None:
    """Use the EELS exceptional halt for a static-frame write."""
    if evm.message.is_static:
        raise WriteInStaticContext


def read_storage(evm: Evm, slot: int) -> int:
    """Read the current target's storage, without opcode metering.

    The execution target owns storage; code_address can differ for delegated
    frames. The adapter separately restricts which frames it intercepts.
    """
    return int(
        get_storage(
            evm.message.tx_env.state,
            evm.message.current_target,
            Bytes32(word(slot)),
        )
    )


def write_storage(evm: Evm, slot: int, value: int) -> None:
    """Write the EELS journal; the interpreter owns commit and rollback."""
    require_writable(evm)
    set_storage(
        evm.message.tx_env.state,
        evm.message.current_target,
        Bytes32(word(slot)),
        U256(value % WORD_MODULUS),
    )


def emit_log(evm: Evm, data: bytes, topics: tuple[Bytes32, ...] = ()) -> None:
    """Append an EELS log to the actual execution frame."""
    require_writable(evm)
    evm.logs += (Log(evm.message.current_target, topics, data),)


def calldata_word(data: bytes) -> int:
    """Read the first calldata word with EVM zero-padding."""
    return int.from_bytes(data[:32].ljust(32, b"\0"), "big")


def word(value: int) -> bytes:
    """Encode 32 big-endian bytes, wrapping overflow as an EVM word.

    This also normalizes slot arithmetic before conversion to a storage key.
    """
    return (value % WORD_MODULUS).to_bytes(32, "big")
