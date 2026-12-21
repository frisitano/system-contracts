"""Encoding and semantic state helpers over actual EELS execution frames.

These are high-level specification conveniences, NOT EVM opcode handlers.
Storage helpers call EELS's state tracker and enforce static writes, but do not
charge SLOAD/SSTORE gas, track warm accesses or calculate refunds. Log helpers
append actual EELS logs without LOG opcode memory expansion or gas charges.

The EELS interpreter owns value transfer, exceptions and rollback.
U256 wrapping operations model word arithmetic; serialization does not
normalize unbounded integers or assign a native gas schedule.
Canonical bytecode remains the reference for exact opcode execution behavior.
"""

from ethereum.forks.prague.blocks import Log  # pyright: ignore[reportAny]
from ethereum.forks.prague.state_tracker import get_storage, set_storage
from ethereum.forks.prague.vm import Evm
from ethereum.forks.prague.vm.exceptions import Revert, WriteInStaticContext
from ethereum.state import Address
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U256

SYSTEM_ADDRESS = Address(bytes.fromhex("ff" * 19 + "fe"))


def require(condition: bool, reason: str) -> None:
    """Reject an unmet contract condition with the EELS revert exception."""
    if not condition:
        raise Revert(reason)


def require_writable(evm: Evm) -> None:
    """Use the EELS exceptional halt for a static-frame write."""
    if evm.message.is_static:
        raise WriteInStaticContext


def read_storage(evm: Evm, slot: U256) -> U256:
    """Read the current target's storage, without opcode metering.

    The execution target owns storage; code_address can differ for delegated
    frames. The adapter separately restricts which frames it intercepts.
    """
    return get_storage(
        evm.message.tx_env.state,
        evm.message.current_target,
        slot.to_be_bytes32(),
    )


def write_storage(evm: Evm, slot: U256, value: U256) -> None:
    """Write the EELS journal; the interpreter owns commit and rollback."""
    require_writable(evm)
    set_storage(
        evm.message.tx_env.state,
        evm.message.current_target,
        slot.to_be_bytes32(),
        value,
    )


def emit_log(evm: Evm, data: bytes, topics: tuple[Bytes32, ...] = ()) -> None:
    """Append an EELS log to the actual execution frame."""
    require_writable(evm)
    evm.logs += (Log(evm.message.current_target, topics, data),)


def calldata_word(data: bytes) -> U256:
    """Read the first calldata word with EVM zero-padding."""
    return U256.from_be_bytes(data[:32].ljust(32, b"\0"))


def word(value: U256) -> Bytes32:
    """Serialize an already-bounded EVM word without changing its value."""
    return value.to_be_bytes32()
