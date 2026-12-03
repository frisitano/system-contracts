"""Specify the deployed Solidity validator deposit contract's semantics."""

from hashlib import sha256

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.blocks import Log
from ethereum.state import Address
from ethereum_types.bytes import Bytes32

from ...context import Context, require, word

ADDRESS = Address(bytes.fromhex("00000000219ab540356cbb839cbe05303d7705fa"))
TREE_DEPTH = 32
COUNT_SLOT = 32
ZERO_HASHES_SLOT = 33
MAX_DEPOSIT_COUNT = 2**TREE_DEPTH - 1
GWEI = 10**9
DEPOSIT = bytes.fromhex("22895118")
GET_ROOT = bytes.fromhex("c5f2892f")
GET_COUNT = bytes.fromhex("621fd130")
SUPPORTS_INTERFACE = bytes.fromhex("01ffc9a7")
DEPOSIT_INTERFACE = bytes.fromhex("85640907")
EVENT_TOPIC = keccak256(b"DepositEvent(bytes,bytes,bytes,bytes,bytes)")


def hash_pair(data: bytes) -> bytes:
    """Use the same hashlib SHA-256 primitive as the EELS precompile."""
    return sha256(data).digest()


def encode_bytes(values: tuple[bytes, ...]) -> bytes:
    """Encode a tuple of ABI dynamic byte strings, including its head."""
    tail = b""
    head = b""
    for value in values:
        head += word(32 * len(values) + len(tail))
        tail += word(len(value)) + value + bytes(-len(value) % 32)
    return head + tail


def _dynamic(data: bytes, index: int) -> bytes:
    """Decode Solidity 0.6.11 calldata bytes without imposing alignment."""
    offset = int.from_bytes(data[index * 32 : (index + 1) * 32])
    require(offset <= 2**64 - 1, "ABI offset too large")
    require(offset + 32 <= len(data), "ABI length word missing")
    size = int.from_bytes(data[offset : offset + 32])
    require(size <= 2**64 - 1, "ABI length too large")
    require(offset + 32 + size <= len(data), "ABI bytes truncated")
    return data[offset + 32 : offset + 32 + size]


def get_deposit_root(ctx: Context) -> bytes:
    """Fold the stored frontier and empty subtrees, then mix in count."""
    node = bytes(32)
    count = ctx.sload(COUNT_SLOT)
    size = count
    for height in range(TREE_DEPTH):
        if size & 1:
            node = hash_pair(word(ctx.sload(height)) + node)
        else:
            node = hash_pair(node + word(ctx.sload(ZERO_HASHES_SLOT + height)))
        size //= 2
    return hash_pair(node + (count % 2**64).to_bytes(8, "little") + bytes(24))


def deposit(ctx: Context) -> bytes:
    """Validate DepositData, emit its event and update the Merkle frontier."""
    data = ctx.call.data[4:]
    require(len(data) >= 128, "ABI head truncated")
    pubkey, credentials, signature = tuple(_dynamic(data, i) for i in range(3))
    require(len(pubkey) == 48, "invalid pubkey length")
    require(len(credentials) == 32, "invalid withdrawal credentials length")
    require(len(signature) == 96, "invalid signature length")
    value = int(ctx.call.value)
    require(value >= 10**18, "deposit value too low")
    require(value % GWEI == 0, "deposit value not multiple of gwei")
    amount = value // GWEI
    require(amount < 2**64, "deposit value too high")
    count = ctx.sload(COUNT_SLOT)
    amount_bytes = amount.to_bytes(8, "little")
    index_bytes = (count % 2**64).to_bytes(8, "little")
    ctx.require_writable()
    ctx.logs.append(
        Log(
            ctx.call.address,
            (Bytes32(EVENT_TOPIC),),
            encode_bytes(
                (pubkey, credentials, amount_bytes, signature, index_bytes)
            ),
        )
    )
    pubkey_root = hash_pair(pubkey + bytes(16))
    signature_root = hash_pair(
        hash_pair(signature[:64]) + hash_pair(signature[64:] + bytes(32))
    )
    node = hash_pair(
        hash_pair(pubkey_root + credentials)
        + hash_pair(amount_bytes + bytes(24) + signature_root)
    )
    require(node == data[96:128], "deposit data root mismatch")
    require(count < MAX_DEPOSIT_COUNT, "Merkle tree full")
    count += 1
    ctx.sstore(COUNT_SLOT, count)
    for height in range(TREE_DEPTH):
        if count & 1:
            ctx.sstore(height, int.from_bytes(node))
            return b""
        node = hash_pair(word(ctx.sload(height)) + node)
        count //= 2
    raise AssertionError("unreachable frontier height")


def execute(ctx: Context) -> bytes:
    """Dispatch deployed selectors, enforcing the nonpayable view ABI."""
    selector = ctx.call.data[:4]
    require(len(selector) == 4, "missing selector")
    if selector == DEPOSIT:
        return deposit(ctx)
    require(ctx.call.value == 0, "nonpayable function")
    if selector == GET_ROOT:
        return get_deposit_root(ctx)
    if selector == GET_COUNT:
        count = ctx.sload(COUNT_SLOT) % 2**64
        return encode_bytes((count.to_bytes(8, "little"),))
    if selector == SUPPORTS_INTERFACE:
        require(len(ctx.call.data) >= 36, "ABI bytes4 truncated")
        interface = ctx.call.data[4:8]
        return word(int(interface in (SUPPORTS_INTERFACE, DEPOSIT_INTERFACE)))
    require(False, "unknown selector")
    return b""
