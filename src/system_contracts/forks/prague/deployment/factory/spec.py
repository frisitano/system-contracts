"""EIP-7997 deployment factory, separate from privileged system requests.

Reference: https://eips.ethereum.org/EIPS/eip-7997

A caller supplies a 32-byte salt followed by constructor initcode. CREATE2
creates an account at an address derived from factory/salt/initcode hash and
runs that constructor with the attached ETH. The returned runtime belongs to
the newly created account; it is distinct from the factory's own runtime.

Unlike the other high-level references, this executor charges inspected factory
instruction overhead around the actual EELS CREATE2 implementation. Arbitrary
constructor execution remains EELS-owned. Selected differential vectors support
this exact runtime/fork pairing, not universal proof or historical VM coverage.
"""

from ethereum.forks.prague.vm import Evm
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.forks.prague.vm.gas import (
    ExtendMemory,
    calculate_gas_extend_memory,
    charge_gas,
)
from ethereum.forks.prague.vm.instructions.system import create2
from ethereum.state import Address
from ethereum_types.numeric import U256, Uint

from .....bytecode import CODE

ADDRESS = Address(bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c"))
RUNTIME = CODE["factory"]


def execute(evm: Evm) -> None:
    """Execute in a fresh Prague EELS frame, after frame value transfer.

    The interpreter owns error handling, gas exhaustion and frame rollback.
    Arbitrary initcode executes in EELS, not in a parallel constructor model.
    This is an Evm-level operation, not a Context semantic handler.
    """
    if evm.stack or evm.memory:
        raise ValueError("factory executor requires a fresh EELS frame")

    # Separate the CREATE2 salt from initcode, preserving short-input wrapping.
    data: bytes = evm.message.data
    # The deployed ADD wraps for short calldata, producing a huge copy size.
    size: U256 = U256(len(data)).wrapping_sub(U256(32))
    salt: U256 = U256.from_be_bytes(data[:32].ljust(32, b"\x00"))

    # Charge the deployed prefix before copying initcode into EELS memory.
    expansion: ExtendMemory = calculate_gas_extend_memory(
        evm.memory, [(U256(0), size)]
    )
    words: Uint = (Uint(size) + Uint(31)) // Uint(32)
    # Prefix through CALLVALUE: 37 fixed gas, plus CALLDATACOPY word/memory.
    charge_gas(evm, Uint(37) + Uint(3) * words + expansion.cost)
    evm.memory += b"\x00" * expansion.expand_by
    evm.memory[: int(size)] = data[32:]

    # Salt, size, offset and value are popped in reverse order by CREATE2.
    evm.stack.extend([salt, size, U256(0), evm.message.value])
    create2(evm)

    # CREATE2 leaves zero on failure; the factory then reverts with no data.
    address: U256 = evm.stack.pop()
    # DUP1, ISZERO, ISZERO, PUSH1, JUMPI (both outcomes).
    charge_gas(evm, Uint(22))
    if not address:
        charge_gas(evm, Uint(6))  # DUP2, DUP3; empty REVERT costs zero.
        evm.output = b""
        raise Revert

    # Successful return is the raw 20-byte address, without ABI word padding.
    expansion = calculate_gas_extend_memory(evm.memory, [(U256(0), U256(32))])
    # JUMPDEST, DUP1, DUP3, MSTORE, three POPs, two PUSH1s, RETURN.
    charge_gas(evm, Uint(22) + expansion.cost)
    evm.memory += b"\x00" * expansion.expand_by
    evm.memory[:32] = address.to_be_bytes32()
    evm.output = bytes(evm.memory[12:32])
    evm.running = False
