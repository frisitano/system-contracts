"""Define the deployed validator deposit contract's EL admission semantics.

The contract accepts ETH with DepositData, emits a DepositEvent and updates an
append-only Merkle accumulator. It checks field sizes, amount and the supplied
DepositData root, but does NOT verify the BLS signature or CL eligibility. The
consensus layer separately interprets the event and validates deposits.

Muir Glacier identifies the deployment era: this ordinary contract deployed on
14 October 2020, before Beacon Chain genesis. That hard fork did not introduce
staking. The reused EELS frame types are Prague types; no complete Muir Glacier
execution profile is implemented. Constructor-initialized zero hashes must
already exist in the supplied account storage.
"""

from hashlib import sha256
from typing import cast

from eth_abi.abi import decode, encode
from eth_abi.exceptions import DecodingError
from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.blocks import Log
from ethereum.forks.prague.vm import Evm
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import Address
from ethereum_types.bytes import Bytes32

from ....primitives import (
    read_storage,
    require,
    require_writable,
    word,
    write_storage,
)

ADDRESS = Address(bytes.fromhex("00000000219ab540356cbb839cbe05303d7705fa"))
# Storage: frontier branches[0..31], deposit_count[32], zero_hashes[33..64].
# A frontier branch summarizes a completed subtree; zero hashes fill its peers.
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
    """Encode dynamic byte fields for deposit events and count responses."""
    return encode(("bytes",) * len(values), values)


def decode_deposit(data: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Decode the selector-free deposit ABI without strict byte padding.

    Solidity 0.6.11 accepts unaligned/overlapping tails and does not require
    zero-filled bytes padding. Keep those behaviors in the bytecode tests;
    strict=False relaxes eth-abi's dynamic-bytes padding validation.
    The constant schema guarantees four bytes values despite the library's
    generic tuple[Any, ...] annotation. Contract field lengths are checked
    after decoding, separately from the ABI representation.
    """
    # strict=False also permits short byte tails. Solidity does not: retain
    # its explicit bounds before the generic decoder reads any dynamic field.
    require(len(data) >= 128, "ABI head truncated")
    for index in range(3):
        offset = int.from_bytes(data[index * 32 : (index + 1) * 32])
        require(offset <= 2**64 - 1, "ABI offset too large")
        require(offset + 32 <= len(data), "ABI length word missing")
        size = int.from_bytes(data[offset : offset + 32])
        require(size <= 2**64 - 1, "ABI length too large")
        require(offset + 32 + size <= len(data), "ABI bytes truncated")
    try:
        values = decode(
            ("bytes", "bytes", "bytes", "bytes32"), data, strict=False
        )
    except DecodingError as error:
        raise Revert("invalid deposit ABI") from error
    return cast(tuple[bytes, bytes, bytes, bytes], values)


def get_deposit_root(evm: Evm) -> bytes:
    """Reconstruct the deposit-list root, including its SSZ length mix-in.

    Frontier branches summarize completed deposits. Constructor-initialized
    zero hashes represent empty peers; little-endian count distinguishes
    lists with identical padded tree content but different lengths.
    """
    node = bytes(32)
    count = read_storage(evm, COUNT_SLOT)
    size = count
    for height in range(TREE_DEPTH):
        if size & 1:
            node = hash_pair(word(read_storage(evm, height)) + node)
        else:
            node = hash_pair(
                node + word(read_storage(evm, ZERO_HASHES_SLOT + height))
            )
        size //= 2
    return hash_pair(node + (count % 2**64).to_bytes(8, "little") + bytes(24))


def deposit(evm: Evm) -> bytes:
    """Validate DepositData, emit its event and update the Merkle frontier."""
    data = evm.message.data[4:]
    pubkey, credentials, signature, supplied_root = decode_deposit(data)
    require(len(pubkey) == 48, "invalid pubkey length")
    require(len(credentials) == 32, "invalid withdrawal credentials length")
    require(len(signature) == 96, "invalid signature length")
    value = int(evm.message.value)
    require(value >= 10**18, "deposit value too low")
    require(value % GWEI == 0, "deposit value not multiple of gwei")
    amount = value // GWEI
    require(amount < 2**64, "deposit value too high")
    count = read_storage(evm, COUNT_SLOT)
    amount_bytes = amount.to_bytes(8, "little")
    index_bytes = (count % 2**64).to_bytes(8, "little")
    require_writable(evm)
    evm.logs += (
        Log(
            evm.message.current_target,
            (Bytes32(EVENT_TOPIC),),
            encode_bytes(
                (pubkey, credentials, amount_bytes, signature, index_bytes)
            ),
        ),
    )
    pubkey_root = hash_pair(pubkey + bytes(16))
    signature_root = hash_pair(
        hash_pair(signature[:64]) + hash_pair(signature[64:] + bytes(32))
    )
    # Recompute SSZ DepositData root; this commits to signature bytes but
    # does not establish that the signature is cryptographically valid.
    node = hash_pair(
        hash_pair(pubkey_root + credentials)
        + hash_pair(amount_bytes + bytes(24) + signature_root)
    )
    require(node == supplied_root, "deposit data root mismatch")
    require(count < MAX_DEPOSIT_COUNT, "Merkle tree full")
    # Carry through completed subtrees until the first free frontier branch.
    count += 1
    write_storage(evm, COUNT_SLOT, count)
    for height in range(TREE_DEPTH):
        if count & 1:
            write_storage(evm, height, int.from_bytes(node))
            return b""
        node = hash_pair(word(read_storage(evm, height)) + node)
        count //= 2
    raise AssertionError("unreachable frontier height")


def dispatch(evm: Evm) -> bytes:
    """Dispatch deployed selectors, enforcing the nonpayable view ABI."""
    selector = evm.message.data[:4]
    require(len(selector) == 4, "missing selector")
    if selector == DEPOSIT:
        return deposit(evm)
    require(evm.message.value == 0, "nonpayable function")
    if selector == GET_ROOT:
        return get_deposit_root(evm)
    if selector == GET_COUNT:
        count = read_storage(evm, COUNT_SLOT) % 2**64
        return encode_bytes((count.to_bytes(8, "little"),))
    if selector == SUPPORTS_INTERFACE:
        require(len(evm.message.data) >= 36, "ABI bytes4 truncated")
        interface = evm.message.data[4:8]
        return word(int(interface in (SUPPORTS_INTERFACE, DEPOSIT_INTERFACE)))
    require(False, "unknown selector")
    return b""


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)
