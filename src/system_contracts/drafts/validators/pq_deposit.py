"""Draft PQ validator deposit and top-up contract.

Public calldata starts with a one-byte selector: 0x00 for a deposit or
0x01 for a top-up.
Both declare principal in gwei and require an exact wei payment. Accepted
principal stays in the contract.
The predeploy must initialize slot 0 to INHIBITOR. While inhibited,
SYSTEM_ADDRESS can seed keys with 0x02 followed by one or more packed XMSS
public keys. An empty system call clears the inhibitor after seeding and
resets the request counter at the end of each block.
Each accepted public call emits one tagged DepositRequest or TopUpRequest
log. A shared counter caps the two paths at 64 requests per block. EL block
processing must forward every request log in receipt order in that block.
All packed calldata and request integers are little-endian.

The system caller is responsible for seeding the complete migrated key set
before enabling public calls. EL admission reserves a public key and verifies
its signature over the credential bytes. Consensus owns credential validity,
validator creation and balance updates.
"""

from dataclasses import dataclass
from typing import ClassVar

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import Address
from ethereum_types.bytes import Bytes32, FixedBytes
from ethereum_types.numeric import U64, U256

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

DEPOSIT = b"\x00"
TOP_UP = b"\x01"
SEED = b"\x02"
INHIBITOR_SLOT = U256(0)
BLOCK_REQUEST_COUNT_SLOT = U256(1)
MAX_REQUESTS_PER_BLOCK = 64
WEI_PER_GWEI = U256(10**9)
DEPOSIT_DOMAIN = keccak256(b"PQ validator deposit v1")
OCCUPANCY_SLOT_DOMAIN = keccak256(b"PQ validator key occupancy")


class VrfMaterial(FixedBytes):
    """Opaque 40-byte VRF material carried to consensus."""

    LENGTH: ClassVar[int] = 40


@dataclass(frozen=True)
class DepositInput(PackedRecord):
    public_key: XmssPubkey
    vrf_material: VrfMaterial
    withdrawal_credential: Bytes32
    sweep_threshold_gwei: U64
    amount_gwei: U64
    signature: XmssSignature


@dataclass(frozen=True)
class DepositRequest(PackedRecord):
    public_key: XmssPubkey
    vrf_material: VrfMaterial
    withdrawal_credential: Bytes32
    sweep_threshold_gwei: U64
    amount_gwei: U64


@dataclass(frozen=True)
class TopUpInput(PackedRecord):
    public_key: XmssPubkey
    amount_gwei: U64


@dataclass(frozen=True)
class TopUpRequest(PackedRecord):
    public_key: XmssPubkey
    amount_gwei: U64


def execute(evm: Evm) -> None:
    """Dispatch system operations and value-bearing public calls."""
    data = evm.message.data
    selector, payload = data[:1], data[1:]
    if evm.message.caller == SYSTEM_ADDRESS:
        require(evm.message.value == 0, "system call cannot receive value")
        if selector == SEED:
            seed(evm, payload)
        elif not data:
            write_storage(evm, INHIBITOR_SLOT, U256(0))
            write_storage(evm, BLOCK_REQUEST_COUNT_SLOT, U256(0))
        else:
            raise Revert("unknown system selector")
        return

    require(
        read_storage(evm, INHIBITOR_SLOT) != INHIBITOR,
        "deposits disabled",
    )
    if selector == DEPOSIT:
        deposit(evm, DepositInput.decode(payload, byteorder="little"))
    else:
        require(selector == TOP_UP, "unknown public selector")
        top_up(evm, TopUpInput.decode(payload, byteorder="little"))


def deposit(evm: Evm, request: DepositInput) -> None:
    """Reserve a new key and emit its deposit request."""
    slot = occupancy_slot(request.public_key)
    require(
        read_storage(evm, slot) == U256(0), "public key already registered"
    )
    check_payment(evm.message.value, request.amount_gwei)
    message = deposit_message(
        U256(evm.message.block_env.chain_id),
        evm.message.current_target,
        request.public_key,
        request.vrf_material,
        request.withdrawal_credential,
        request.sweep_threshold_gwei,
    )
    require(
        request.public_key.verify(message, request.signature),
        "invalid deposit signature",
    )

    record = DepositRequest(
        request.public_key,
        request.vrf_material,
        request.withdrawal_credential,
        request.sweep_threshold_gwei,
        request.amount_gwei,
    )
    write_storage(evm, slot, U256(1))
    emit_request(evm, DEPOSIT + record.encode(byteorder="little"))


def top_up(evm: Evm, request: TopUpInput) -> None:
    """Add funds only for an occupied key."""
    require(
        read_storage(evm, occupancy_slot(request.public_key)) == U256(1),
        "public key is not registered",
    )
    check_payment(evm.message.value, request.amount_gwei)
    record = TopUpRequest(request.public_key, request.amount_gwei)
    emit_request(evm, TOP_UP + record.encode(byteorder="little"))


def seed(evm: Evm, payload: bytes) -> None:
    """Reserve migrated keys before public deposits are enabled."""
    require(
        read_storage(evm, INHIBITOR_SLOT) == INHIBITOR,
        "seeding is closed",
    )
    width = XmssPubkey.byte_length()
    require(bool(payload) and len(payload) % width == 0, "invalid seed length")
    for offset in range(0, len(payload), width):
        key = XmssPubkey.decode(
            payload[offset : offset + width], byteorder="little"
        )
        write_storage(evm, occupancy_slot(key), U256(1))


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


def occupancy_slot(public_key: XmssPubkey) -> U256:
    return U256.from_be_bytes(
        keccak256(
            OCCUPANCY_SLOT_DOMAIN + public_key.encode(byteorder="little")
        )
    )


def check_payment(value: U256, amount_gwei: U64) -> None:
    """Check the declared whole-gwei principal against attached wei."""
    require(amount_gwei > U64(0), "deposit amount must be positive")
    require(value == U256(amount_gwei) * WEI_PER_GWEI, "payment mismatch")


def emit_request(evm: Evm, payload: bytes) -> None:
    """Count successful admissions and emit their request in the same frame."""
    count = read_storage(evm, BLOCK_REQUEST_COUNT_SLOT)
    require(
        count < U256(MAX_REQUESTS_PER_BLOCK), "block request limit reached"
    )
    write_storage(evm, BLOCK_REQUEST_COUNT_SLOT, count + U256(1))
    emit_log(evm, payload)
