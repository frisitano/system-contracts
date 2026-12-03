"""Specify the proposed PR-14 leanXMSS voluntary-exit request contract.

Pin: ethereum/leanxmss-evm-verifier@593b5927a228ccc59fcdff11a4934e50e52e0afc.
This module is deliberately absent from every deployed-fork registry.
"""

from collections.abc import Callable
from functools import partial

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.state_tracker import TransactionState
from ethereum_types.numeric import U256

from ..context import (
    SYSTEM_ADDRESS,
    WORD_MODULUS,
    Call,
    Context,
    require,
    word,
)
from ..runtime import Result, execute_handler

# Inject an actual native verifier; this reference supplies no default.
XmssVerifier = Callable[[bytes, bytes, bytes], bool]
EXIT_DOMAIN = bytes(keccak256(b"leanXMSS voluntary exit v1"))
EXIT_LEAF_INDEX = 1
SIGNATURE_LENGTH = 2404
INPUT_LENGTH = 40
REQUEST_LENGTH = INPUT_LENGTH + SIGNATURE_LENGTH
RECORD_LENGTH = 60
EXCESS_SLOT, COUNT_SLOT, HEAD_SLOT, TAIL_SLOT, LAST_BLOCK_SLOT = range(5)
QUEUE_OFFSET = 5
SLOTS_PER_REQUEST = 3
EXCESS_INHIBITOR = WORD_MODULUS - 1
TARGET_REQUESTS_PER_BLOCK = 2
MAX_REQUESTS_ADDED_PER_BLOCK = 16
MAX_REQUESTS_PER_BLOCK = 16
FEE_UPDATE_FRACTION = 17
SOURCE_REVISION = "593b5927a228ccc59fcdff11a4934e50e52e0afc"


def exit_message(chain_id: U256, validator_input: bytes) -> bytes:
    """Hash the domain, chain word, big-endian index and XMSS public key."""
    require(len(validator_input) == INPUT_LENGTH, "input must be 40 bytes")
    return bytes(
        keccak256(EXIT_DOMAIN + word(int(chain_id)) + validator_input)
    )


def check_signature(
    request: bytes, chain_id: U256, verify_xmss: XmssVerifier
) -> None:
    """Require an exact-length leaf-1 XMSS exit signature before admission."""
    require(len(request) == REQUEST_LENGTH, "request must be 2444 bytes")
    signature = request[INPUT_LENGTH:]
    require(
        int.from_bytes(signature[:4], "little") == EXIT_LEAF_INDEX,
        "exit signature must use leaf 1",
    )
    public_key = request[8:40]
    message = exit_message(chain_id, request[:INPUT_LENGTH])
    require(verify_xmss(public_key, message, signature), "invalid XMSS exit")


def fee_state(ctx: Context) -> tuple[int, int]:
    """Read admission fee state, decaying excess across elapsed blocks."""
    excess = ctx.sload(EXCESS_SLOT)
    require(excess != EXCESS_INHIBITOR, "queue inhibited")
    count = ctx.sload(COUNT_SLOT)
    last_block = ctx.sload(LAST_BLOCK_SLOT)
    if int(ctx.call.block_number) != last_block:
        elapsed = (int(ctx.call.block_number) - last_block) % WORD_MODULUS
        decay = (TARGET_REQUESTS_PER_BLOCK * elapsed) % WORD_MODULUS
        total = (excess + count) % WORD_MODULUS
        excess = max(0, total - decay)
        count = 0
    return excess, count


def request_fee(excess: int, count: int) -> int:
    """Compute the source contract's word-arithmetic exponential fee."""
    exponent = excess
    if count > TARGET_REQUESTS_PER_BLOCK:
        exponent = (
            exponent + count - TARGET_REQUESTS_PER_BLOCK
        ) % WORD_MODULUS
    accumulator, output, index = FEE_UPDATE_FRACTION, 0, 1
    while accumulator:
        output = (output + accumulator) % WORD_MODULUS
        product = (accumulator * exponent) % WORD_MODULUS
        denominator = (FEE_UPDATE_FRACTION * index) % WORD_MODULUS
        accumulator = product // denominator if denominator else 0
        index = (index + 1) % WORD_MODULUS
    return output // FEE_UPDATE_FRACTION


def add_exit_request(
    ctx: Context, chain_id: U256, verify_xmss: XmssVerifier
) -> bytes:
    """Admit an exit, storing and logging the input but not the signature."""
    excess, count = fee_state(ctx)
    require(len(ctx.call.data) == REQUEST_LENGTH, "request must be 2444 bytes")
    require(int(ctx.call.value) >= request_fee(excess, count), "fee")
    require(count < MAX_REQUESTS_ADDED_PER_BLOCK, "block limit")
    check_signature(ctx.call.data, chain_id, verify_xmss)
    payload = ctx.call.data[:INPUT_LENGTH]
    tail = ctx.sload(TAIL_SLOT)
    slot = QUEUE_OFFSET + tail * SLOTS_PER_REQUEST
    ctx.sstore(EXCESS_SLOT, excess)
    ctx.sstore(COUNT_SLOT, count + 1)
    ctx.sstore(LAST_BLOCK_SLOT, int(ctx.call.block_number))
    ctx.sstore(slot, int.from_bytes(ctx.call.caller, "big"))
    ctx.sstore(slot + 1, int.from_bytes(payload[:32], "big"))
    ctx.sstore(slot + 2, int.from_bytes(payload[32:].ljust(32, b"\0"), "big"))
    ctx.log(bytes(ctx.call.caller) + payload)
    ctx.sstore(TAIL_SLOT, tail + 1)
    return b""


def process_system_call(ctx: Context) -> bytes:
    """Drain FIFO records, then set or clear admission inhibition."""
    head, tail = ctx.sload(HEAD_SLOT), ctx.sload(TAIL_SLOT)
    count = min((tail - head) % WORD_MODULUS, MAX_REQUESTS_PER_BLOCK)
    records = []
    for index in range(count):
        slot = QUEUE_OFFSET + (head + index) * SLOTS_PER_REQUEST
        records.append(
            word(ctx.sload(slot))[-20:]
            + word(ctx.sload(slot + 1))
            + word(ctx.sload(slot + 2))[:8]
        )
    next_head = (head + count) % WORD_MODULUS
    if next_head == tail:
        ctx.sstore(HEAD_SLOT, 0)
        ctx.sstore(TAIL_SLOT, 0)
    else:
        ctx.sstore(HEAD_SLOT, next_head)
    if ctx.call.data:
        ctx.sstore(EXCESS_SLOT, EXCESS_INHIBITOR)
    elif ctx.sload(EXCESS_SLOT) == EXCESS_INHIBITOR:
        ctx.sstore(EXCESS_SLOT, 0)
        ctx.sstore(COUNT_SLOT, 0)
    return b"".join(records)


def execute(ctx: Context, chain_id: U256, verify_xmss: XmssVerifier) -> bytes:
    """Dispatch system drain, fee query or signed exit admission."""
    if ctx.call.caller == SYSTEM_ADDRESS:
        return process_system_call(ctx)
    if not ctx.call.data:
        excess, count = fee_state(ctx)
        require(ctx.call.value == 0, "fee query cannot receive value")
        return word(request_fee(excess, count))
    return add_exit_request(ctx, chain_id, verify_xmss)


def execute_draft(
    state: TransactionState,
    call: Call,
    *,
    chain_id: U256,
    verify_xmss: XmssVerifier,
) -> Result:
    """Run the draft at an explicit address with a chain and verifier.

    Do not infer deployment, activation or an allocated address. The callback
    must implement real leanXMSS verification for cryptographic assurance;
    exceptions propagate as host failures, never as successful verification.
    """
    return execute_handler(
        state,
        call,
        partial(execute, chain_id=chain_id, verify_xmss=verify_xmss),
    )
