"""Define the deployed validator deposit contract's EL admission semantics.

Related log-transport EIP (not the original contract introduction):
https://eips.ethereum.org/EIPS/eip-6110
Canonical source: ethereum/solidity-deposit-contract@
5bf2741b50c58b844225f89018041c5d54726f8e, deposit_contract.sol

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

from dataclasses import dataclass
from hashlib import sha256
from typing import NamedTuple, cast

from eth_abi.abi import decode, encode
from eth_abi.exceptions import DecodingError
from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.blocks import Log
from ethereum.forks.prague.vm import Evm
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import Address
from ethereum_types.bytes import Bytes4, Bytes8, Bytes32, Bytes96
from ethereum_types.numeric import U64, U256

from ....packed import PackedRecord
from ....types import BlsPubkey
from ....utils.helpers import (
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
COUNT_SLOT = U256(32)
ZERO_HASHES_SLOT = U256(33)
MAX_DEPOSIT_COUNT = U256(2**TREE_DEPTH - 1)
GWEI = 10**9
DEPOSIT = bytes.fromhex("22895118")
GET_ROOT = bytes.fromhex("c5f2892f")
GET_COUNT = bytes.fromhex("621fd130")
SUPPORTS_INTERFACE = bytes.fromhex("01ffc9a7")
DEPOSIT_INTERFACE = bytes.fromhex("85640907")
EVENT_TOPIC = keccak256(b"DepositEvent(bytes,bytes,bytes,bytes,bytes)")


class ValidatorDepositRequestInput(NamedTuple):
    """Length-checked ABI fields; signature validity is separate."""

    public_key: BlsPubkey
    withdrawal_credentials: Bytes32
    signature: Bytes96
    deposit_data_root: Bytes32


@dataclass(frozen=True)
class ValidatorDepositRequest(PackedRecord):
    """Deposit event fields, packed with little-endian amount and index."""

    public_key: BlsPubkey
    withdrawal_credentials: Bytes32
    amount_gwei: U64
    signature: Bytes96
    index: U64


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)


def dispatch(evm: Evm) -> bytes:
    """Dispatch deployed selectors, enforcing the nonpayable view ABI."""
    raw_selector: bytes = evm.message.data[:4]
    require(len(raw_selector) == 4, "missing selector")
    selector = Bytes4(raw_selector)
    if selector == DEPOSIT:
        return deposit(evm)

    # Only deposit is payable; all remaining selectors are nonpayable reads.
    require(evm.message.value == 0, "nonpayable function")
    if selector == GET_ROOT:
        return get_deposit_root(evm)
    if selector == GET_COUNT:
        count: U64 = U64.from_be_bytes(
            read_storage(evm, COUNT_SLOT).to_be_bytes32()[-8:]
        )
        return encode_bytes((count.to_le_bytes8(),))
    if selector == SUPPORTS_INTERFACE:
        require(len(evm.message.data) >= 36, "ABI bytes4 truncated")
        interface = Bytes4(evm.message.data[4:8])
        return word(
            U256(int(interface in (SUPPORTS_INTERFACE, DEPOSIT_INTERFACE)))
        )
    require(False, "unknown selector")
    return b""


def get_deposit_root(evm: Evm) -> bytes:
    """Reconstruct the deposit-list root, including its SSZ length mix-in.

    Frontier branches summarize completed deposits. Constructor-initialized
    zero hashes represent empty peers; little-endian count distinguishes
    lists with identical padded tree content but different lengths.
    """
    node = Bytes32(bytes(32))
    count: U256 = read_storage(evm, COUNT_SLOT)
    size: U256 = count
    for height in range(TREE_DEPTH):
        if size & U256(1):
            node = hash_pair(word(read_storage(evm, U256(height))) + node)
        else:
            node = hash_pair(
                node + word(read_storage(evm, ZERO_HASHES_SLOT + U256(height)))
            )
        size //= U256(2)

    # SSZ list roots commit to the deposit count as well as padded tree data.
    return hash_pair(
        node
        + U64.from_be_bytes(count.to_be_bytes32()[-8:]).to_le_bytes8()
        + bytes(24)
    )


def deposit(evm: Evm) -> bytes:
    """Validate DepositData, emit its event and update the Merkle frontier."""
    data: bytes = evm.message.data[4:]
    request: ValidatorDepositRequestInput = decode_deposit(data)
    pubkey: BlsPubkey = request.public_key
    credentials: Bytes32 = request.withdrawal_credentials
    signature: Bytes96 = request.signature
    supplied_root: Bytes32 = request.deposit_data_root

    # Enforce whole-gwei payment and uint64 amount bounds before encoding.
    value_wei: U256 = evm.message.value
    require(value_wei >= U256(10**18), "deposit value too low")
    require(
        value_wei % U256(GWEI) == U256(0), "deposit value not multiple of gwei"
    )
    amount: U256 = value_wei // U256(GWEI)
    require(amount < U256(2**64), "deposit value too high")

    # Events carry little-endian amount/index, unlike EVM storage words.
    count: U256 = read_storage(evm, COUNT_SLOT)
    record = ValidatorDepositRequest(
        pubkey,
        credentials,
        U64(amount),
        signature,
        U64.from_be_bytes(count.to_be_bytes32()[-8:]),
    )
    amount_bytes: Bytes8 = record.amount_gwei.to_le_bytes8()
    index_bytes: Bytes8 = record.index.to_le_bytes8()

    # Preserve deployed ordering: the journal rolls this log back on failure.
    require_writable(evm)
    evm.logs += (
        Log(
            evm.message.current_target,
            (Bytes32(EVENT_TOPIC),),
            encode_bytes(
                (
                    record.public_key,
                    record.withdrawal_credentials,
                    amount_bytes,
                    record.signature,
                    index_bytes,
                )
            ),
        ),
    )

    # Build DepositData's SSZ field roots without checking BLS validity.
    pubkey_root: Bytes32 = hash_pair(pubkey + bytes(16))
    signature_root: Bytes32 = hash_pair(
        hash_pair(signature[:64]) + hash_pair(signature[64:] + bytes(32))
    )
    # Recompute SSZ DepositData root; this commits to signature bytes but
    # does not establish that the signature is cryptographically valid.
    node: Bytes32 = hash_pair(
        hash_pair(pubkey_root + credentials)
        + hash_pair(amount_bytes + bytes(24) + signature_root)
    )
    require(node == supplied_root, "deposit data root mismatch")
    require(count < MAX_DEPOSIT_COUNT, "Merkle tree full")

    # Carry through completed subtrees until the first free frontier branch.
    count = count.wrapping_add(U256(1))
    write_storage(evm, COUNT_SLOT, count)
    for height in range(TREE_DEPTH):
        if count & U256(1):
            write_storage(evm, U256(height), U256.from_be_bytes(node))
            return b""
        node = hash_pair(word(read_storage(evm, U256(height))) + node)
        count //= U256(2)
    raise AssertionError("unreachable frontier height")


def hash_pair(data: bytes) -> Bytes32:
    """Use the same hashlib SHA-256 primitive as the EELS precompile."""
    return Bytes32(sha256(data).digest())


def encode_bytes(values: tuple[bytes, ...]) -> bytes:
    """Encode dynamic byte fields for deposit events and count responses."""
    return encode(("bytes",) * len(values), values)


def decode_deposit(data: bytes) -> ValidatorDepositRequestInput:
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
        offset: int = int.from_bytes(data[index * 32 : (index + 1) * 32])
        require(offset <= 2**64 - 1, "ABI offset too large")
        require(offset + 32 <= len(data), "ABI length word missing")
        size: int = int.from_bytes(data[offset : offset + 32])
        require(size <= 2**64 - 1, "ABI length too large")
        require(offset + 32 + size <= len(data), "ABI bytes truncated")

    # Decode representation separately from the contract's field-size rules.
    try:
        values = decode(
            ("bytes", "bytes", "bytes", "bytes32"), data, strict=False
        )
    except DecodingError as error:
        raise Revert("invalid deposit ABI") from error
    public_key, credentials, signature, root = cast(
        tuple[bytes, bytes, bytes, bytes], values
    )

    # Only exact contract widths can become EELS fixed-byte request fields.
    require(len(public_key) == 48, "invalid pubkey length")
    require(len(credentials) == 32, "invalid withdrawal credentials length")
    require(len(signature) == 96, "invalid signature length")
    return ValidatorDepositRequestInput(
        BlsPubkey(public_key),
        Bytes32(credentials),
        Bytes96(signature),
        Bytes32(root),
    )
