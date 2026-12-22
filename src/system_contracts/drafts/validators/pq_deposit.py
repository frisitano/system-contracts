"""Draft PQ validator deposit and top-up contract.

Public calldata starts with a one-byte selector: 0x00 for a direct deposit,
0x01 for a top-up, 0x02 for preregistration, or 0x03 for finalization.
Funding calls declare principal in gwei and require an exact wei payment.
Accepted principal stays in the contract.
The predeploy must initialize slot 0 to INHIBITOR and bind a deployed key
registry address. An empty system call enables admission and resets the
request counter at block end. The system caller seeds migrated keys in
the registry and authorizes this contract to write before enabling admission.
Each accepted funding call emits one tagged DepositRequest or TopUpRequest
log. A shared counter caps funding at 64 requests per block. EL block
processing must forward every request log in receipt order in that block.
All packed calldata and request integers are little-endian.

A direct deposit requires an unused key and a valid proof. Preregistration
verifies the proof and stores the full signed message as a pending value.
It accepts no ETH and emits no request. Finalization matches the full pending
value and funds the deposit without a second proof. Both funding paths for
new keys mark them occupied and emit the same DepositRequest. Top-ups require
an occupied key. Consensus owns credential validity, validator creation and
balance updates.
"""

from dataclasses import dataclass
from typing import ClassVar

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.state_tracker import get_account, get_code
from ethereum.forks.prague.vm import Evm
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.forks.prague.vm.instructions.system import (
    GenericCall,
    generic_call,
)
from ethereum.state import Address
from ethereum_types.bytes import Bytes32, FixedBytes
from ethereum_types.numeric import U64, U256, Uint

from ...packed import PackedRecord
from ...utils.fees import INHIBITOR
from ...utils.helpers import (
    SYSTEM_ADDRESS,
    emit_log,
    read_storage,
    require,
    word,
    write_storage,
)
from ..leanxmss.spec import XmssMessage, XmssPubkey, XmssSignature
from . import pq_registry

DEPOSIT = b"\x00"
TOP_UP = b"\x01"
PREREGISTER = b"\x02"
FINALIZE_PREREGISTRATION = b"\x03"
INHIBITOR_SLOT = U256(0)
BLOCK_REQUEST_COUNT_SLOT = U256(1)
MAX_REQUESTS_PER_BLOCK = 64
WEI_PER_GWEI = U256(10**9)
DEPOSIT_DOMAIN = keccak256(b"PQ validator deposit v1")


class VrfMaterial(FixedBytes):
    """Opaque 40-byte VRF material carried to consensus."""

    LENGTH: ClassVar[int] = 40


@dataclass(frozen=True)
class ValidatorSettings(PackedRecord):
    public_key: XmssPubkey
    vrf_material: VrfMaterial
    withdrawal_credential: Bytes32
    sweep_threshold_gwei: U64


@dataclass(frozen=True)
class DepositInput(ValidatorSettings):
    amount_gwei: U64
    signature: XmssSignature


@dataclass(frozen=True)
class PreregisterInput(ValidatorSettings):
    signature: XmssSignature


@dataclass(frozen=True)
class FinalizePreregistrationInput(ValidatorSettings):
    amount_gwei: U64


@dataclass(frozen=True)
class DepositRequest(ValidatorSettings):
    amount_gwei: U64


@dataclass(frozen=True)
class TopUpInput(PackedRecord):
    public_key: XmssPubkey
    amount_gwei: U64


@dataclass(frozen=True)
class TopUpRequest(PackedRecord):
    public_key: XmssPubkey
    amount_gwei: U64


def execute(evm: Evm, *, registry_address: Address) -> None:
    """Execute against the registry address configured for this draft."""
    data = evm.message.data
    selector, payload = data[:1], data[1:]
    if evm.message.caller == SYSTEM_ADDRESS:
        require(evm.message.value == 0, "system call cannot receive value")
        require(not data, "system call requires empty calldata")
        write_storage(evm, INHIBITOR_SLOT, U256(0))
        write_storage(evm, BLOCK_REQUEST_COUNT_SLOT, U256(0))
        return

    require(
        read_storage(evm, INHIBITOR_SLOT) != INHIBITOR,
        "deposits disabled",
    )
    if selector == DEPOSIT:
        deposit(
            evm,
            registry_address,
            DepositInput.decode(payload, byteorder="little"),
        )
    elif selector == TOP_UP:
        top_up(
            evm,
            registry_address,
            TopUpInput.decode(payload, byteorder="little"),
        )
    elif selector == PREREGISTER:
        preregister(
            evm,
            registry_address,
            PreregisterInput.decode(payload, byteorder="little"),
        )
    elif selector == FINALIZE_PREREGISTRATION:
        finalize_preregistration(
            evm,
            registry_address,
            FinalizePreregistrationInput.decode(payload, byteorder="little"),
        )
    else:
        raise Revert("unknown public selector")


def deposit(
    evm: Evm, registry_address: Address, request: DepositInput
) -> None:
    """Admit a new key with a valid proof and payment."""
    check_funding(evm, request.amount_gwei)
    key = registry_key(request.public_key)
    require(
        read_registry_value(evm, registry_address, key) == pq_registry.UNUSED,
        "public key already registered",
    )
    message = signed_message(evm, request)
    require(
        request.public_key.verify(message, request.signature),
        "invalid deposit signature",
    )
    fund_deposit(evm, registry_address, key, request, request.amount_gwei)


def preregister(
    evm: Evm, registry_address: Address, request: PreregisterInput
) -> None:
    """Authorize settings and reserve an unused key without funding."""
    require(evm.message.value == 0, "preregistration cannot receive value")
    key = registry_key(request.public_key)
    require(
        read_registry_value(evm, registry_address, key) == pq_registry.UNUSED,
        "public key already registered",
    )
    message = signed_message(evm, request)
    commitment = pq_registry.RegistryValue(message)
    require(
        commitment not in (pq_registry.UNUSED, pq_registry.OCCUPIED),
        "reserved preregistration commitment",
    )
    require(
        request.public_key.verify(message, request.signature),
        "invalid deposit signature",
    )
    write_registry_value(evm, registry_address, key, commitment)


def finalize_preregistration(
    evm: Evm, registry_address: Address, request: FinalizePreregistrationInput
) -> None:
    """Fund a pending key using the settings authorized at preregistration."""
    check_funding(evm, request.amount_gwei)
    key = registry_key(request.public_key)
    pending = read_registry_value(evm, registry_address, key)
    require(
        pending not in (pq_registry.UNUSED, pq_registry.OCCUPIED),
        "public key has no pending preregistration",
    )
    require(
        pending == pq_registry.RegistryValue(signed_message(evm, request)),
        "pending deposit message mismatch",
    )
    fund_deposit(evm, registry_address, key, request, request.amount_gwei)


def fund_deposit(
    evm: Evm,
    registry_address: Address,
    key: pq_registry.RegistryKey,
    settings: ValidatorSettings,
    amount_gwei: U64,
) -> None:
    """Occupy the key and emit the same request for either deposit path."""
    record = DepositRequest(
        settings.public_key,
        settings.vrf_material,
        settings.withdrawal_credential,
        settings.sweep_threshold_gwei,
        amount_gwei,
    )
    write_registry_value(evm, registry_address, key, pq_registry.OCCUPIED)
    emit_request(evm, DEPOSIT + record.encode(byteorder="little"))


def top_up(evm: Evm, registry_address: Address, request: TopUpInput) -> None:
    """Add funds only for an occupied key."""
    check_funding(evm, request.amount_gwei)
    key = registry_key(request.public_key)
    require(
        read_registry_value(evm, registry_address, key)
        == pq_registry.OCCUPIED,
        "public key is not registered",
    )
    record = TopUpRequest(request.public_key, request.amount_gwei)
    emit_request(evm, TOP_UP + record.encode(byteorder="little"))


def signed_message(evm: Evm, settings: ValidatorSettings) -> XmssMessage:
    return deposit_message(
        U256(evm.message.block_env.chain_id),
        evm.message.current_target,
        settings.public_key,
        settings.vrf_material,
        settings.withdrawal_credential,
        settings.sweep_threshold_gwei,
    )


def deposit_message(
    chain_id: U256,
    contract_address: Address,
    public_key: XmssPubkey,
    vrf_material: VrfMaterial,
    withdrawal_credential: Bytes32,
    sweep_threshold_gwei: U64,
) -> XmssMessage:
    """Commit the key and settings while the caller supplies principal."""
    return XmssMessage(
        keccak256(
            DEPOSIT_DOMAIN
            + word(chain_id)
            + contract_address
            + public_key.encode(byteorder="little")
            + vrf_material
            + withdrawal_credential
            + int(sweep_threshold_gwei).to_bytes(8, "little")
        )
        + bytes(8)
    )


def registry_key(key: XmssPubkey) -> pq_registry.RegistryKey:
    return pq_registry.RegistryKey(key.encode(byteorder="little"))


def read_registry_value(
    evm: Evm, registry_address: Address, key: pq_registry.RegistryKey
) -> pq_registry.RegistryValue:
    data = pq_registry.encode_get_value(key)
    output = call_registry(evm, registry_address, data, static=True)
    return pq_registry.decode_value(output)


def write_registry_value(
    evm: Evm,
    registry_address: Address,
    key: pq_registry.RegistryKey,
    value: pq_registry.RegistryValue,
) -> None:
    data = pq_registry.encode_set_value(key, value)
    output = call_registry(evm, registry_address, data, static=False)
    require(not output, "registry write returned unexpected data")


def call_registry(
    evm: Evm, address: Address, data: bytes, *, static: bool
) -> bytes:
    """Run a registry frame on the same journal under the deposit address.

    This models the call boundary and any child opcode execution. The
    semantic deposit handler does not meter CALL overhead or EIP-150.
    """
    state = evm.message.tx_env.state
    code = get_code(
        state,
        get_account(state, address).code_hash,  # pyright: ignore[reportAny]
    )
    require(bool(code), "key registry is not deployed")

    # The semantic handler uses memory as scratch for the ABI call input.
    evm.memory[:] = data
    evm.accessed_addresses.add(address)
    call = GenericCall(
        gas=evm.gas_left,
        value=U256(0),
        caller=evm.message.current_target,
        to=address,
        code_address=address,
        should_transfer_value=False,
        is_staticcall=static,
        memory_input_start_position=U256(0),
        memory_input_size=U256(len(data)),
        memory_output_start_position=U256(0),
        memory_output_size=U256(0),
        code=code,
        disable_precompiles=False,
    )
    evm.gas_left = Uint(0)
    generic_call(evm, call)
    require(bool(evm.stack.pop()), "key registry call failed")
    return evm.return_data


def check_funding(evm: Evm, amount_gwei: U64) -> None:
    """Check principal and block capacity before accepting funds."""
    require(amount_gwei > U64(0), "deposit amount must be positive")
    require(
        evm.message.value == U256(amount_gwei) * WEI_PER_GWEI,
        "payment mismatch",
    )
    count = read_storage(evm, BLOCK_REQUEST_COUNT_SLOT)
    require(
        count < U256(MAX_REQUESTS_PER_BLOCK), "block request limit reached"
    )


def emit_request(evm: Evm, payload: bytes) -> None:
    """Count successful admissions and emit their request in the same frame."""
    count = read_storage(evm, BLOCK_REQUEST_COUNT_SLOT)
    write_storage(evm, BLOCK_REQUEST_COUNT_SLOT, count.wrapping_add(U256(1)))
    emit_log(evm, payload)
