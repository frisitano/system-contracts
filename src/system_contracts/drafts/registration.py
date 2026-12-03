"""Shared PQ registration proof and fee policy from sys-asm PR60.

Pin:032311a17d2478576c7711006380c3876cba534d. Validator/builder schemas and
limits stay local; both roles sign the same domain/chain/BLS/XMSS binding.
"""

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum_types.bytes import Bytes4, Bytes32, Bytes48
from ethereum_types.numeric import U256

from ..primitives import read_storage, require, word, write_storage
from ..utils.fees import (
    EXCESS_SLOT,
    INHIBITOR,
    counted_excess,
    decayed_excess,
    fake_exponential,
)
from ..utils.queue import COUNT_SLOT, dequeue
from .leanxmss.types import XmssSignature, XmssVerifier

POP_DOMAIN = bytes(keccak256(b"leanXMSS registration proof of possession v1"))
POP_LEAF_INDEX = 0
PRE_FORK = U256.MAX_VALUE - U256(1)
PRE_FORK_FEE = U256(500_000_000_000_000)


def registration_message(
    chain_id: U256, bls_pubkey: Bytes48, xmss_public_key: Bytes32
) -> Bytes32:
    """Bind domain, chain and both keys; neither caller nor role is signed."""
    return Bytes32(
        keccak256(POP_DOMAIN + word(chain_id) + bls_pubkey + xmss_public_key)
    )


def check_proof(
    chain_id: U256,
    bls_pubkey: Bytes48,
    public_key: Bytes32,
    signature: XmssSignature,
    verify_xmss: XmssVerifier,
) -> None:
    """Check the shared leaf-zero proof after a role's exact schema decode."""
    leaf_index = U256.from_le_bytes(Bytes4(signature[:4]))
    require(leaf_index == U256(POP_LEAF_INDEX), "PoP must use leaf 0")
    message: Bytes32 = registration_message(chain_id, bls_pubkey, public_key)
    require(verify_xmss(public_key, message, signature), "invalid XMSS PoP")


def request_fee(excess: U256, count: U256, target: int) -> U256:
    """Use fixed pre-fork pricing, then count-inclusive dynamic pricing."""
    require(excess != INHIBITOR, "queue inhibited")
    if excess == PRE_FORK:
        return PRE_FORK_FEE
    return fake_exponential(counted_excess(excess, count, target))


def get_fee(evm: Evm, target: int) -> U256:
    """Quote without elapsed-block decay or state writes."""
    return request_fee(
        read_storage(evm, EXCESS_SLOT), read_storage(evm, COUNT_SLOT), target
    )


def process_system_call(
    evm: Evm, slots: int, maximum: int, payload_length: int, target: int
) -> bytes:
    """Drain role-sized records and advance the shared registration policy."""
    records: list[bytes] = dequeue(evm, slots, maximum, payload_length)
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    if evm.message.data:
        updated: U256 = INHIBITOR
    elif excess >= PRE_FORK:
        updated = U256(0)
    else:
        updated = decayed_excess(
            excess, read_storage(evm, COUNT_SLOT), U256(target)
        )
    write_storage(evm, EXCESS_SLOT, updated)
    write_storage(evm, COUNT_SLOT, U256(0))
    return b"".join(records)
