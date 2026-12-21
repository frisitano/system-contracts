"""Verify leanXMSS signatures and the standalone verifier ABI.

Pinned to ethereum/lean-xmss at 681639474482cf4128fc6699243ff5d56a82d11b.
The normative scheme is formal/Scheme/Spec.lean. This module models
verification semantics. The upstream EVM runtime defines gas costs.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import ClassVar, Self, override

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum_types.bytes import Bytes20, FixedBytes
from ethereum_types.numeric import U32, U256

from ...packed import ByteOrder, PackedField, PackedRecord
from ...utils.helpers import require, word

# Width in bytes of each hash output used as a chain value or tree node.
NODE_SIZE = Bytes20.LENGTH
# U32 exposes its maximum value, which gives its width in whole bytes.
LEAF_INDEX_SIZE = (int(U32.MAX_VALUE).bit_length() + 7) // 8
# The first 160 digest bits give one base-four digit per WOTS+C chain.
CHAIN_COUNT = 80
# Number of sibling nodes in each Merkle authentication path.
TREE_HEIGHT = 32
# A WOTS+C digest is valid only when its digits sum to this value.
TARGET_SUM = 160
# The two-byte big-endian length prefixes the 18-byte domain label.
MESSAGE_FRAME = b"\x00\x12leanXMSS:h32w4T160"
# The verifier ABI uses the first four bytes of the function hash.
VERIFY_SELECTOR = keccak256(b"verify(bytes20,bytes20,bytes32,bytes8,bytes)")[
    :4
]
# Signature payload begins after the 4-byte selector, five head words,
# and the dynamic bytes length word (4 + 5 * 32 + 32).
SIGNATURE_OFFSET = 196


@dataclass(frozen=True)
class XmssPubkey(PackedRecord):
    """The signing tree root and public parameter in wire order."""

    root: Bytes20
    parameter: Bytes20

    def verify(
        self, message: "XmssMessage", signature: "XmssSignature"
    ) -> bool:
        """Verify a parsed signature against this key."""
        # The wire index is little-endian. Hash inputs use big-endian.
        digest = keccak256(
            signature.randomizer
            + self.parameter
            + self.root
            + MESSAGE_FRAME
            + message
            + signature.leaf_index.to_be_bytes4()
        )
        # Read the first 160 bits as base-four digits, most significant first.
        digits = [
            (byte >> shift) & 3
            for byte in digest[:NODE_SIZE]
            for shift in (6, 4, 2, 0)
        ]
        # Only a digest with the target sum is a valid WOTS+C codeword.
        if sum(digits) != TARGET_SUM:
            return False

        # Recover each WOTS+C chain endpoint from the submitted position.
        chain_ends: list[bytes] = []
        for chain_index, (digit, value) in enumerate(
            zip(digits, signature.chain_values, strict=True)
        ):
            for step in range(digit, 3):
                address = XmssHashAddress.wots_chain_step(
                    signature.leaf_index, U32(chain_index), U32(step)
                )
                value = _hash_node(self.parameter, address, value)
            chain_ends.append(value)

        # Hash the endpoints into one leaf, then walk its authentication path.
        node = _hash_node(
            self.parameter,
            XmssHashAddress.wots_leaf(signature.leaf_index),
            b"".join(chain_ends),
        )
        for height in range(1, TREE_HEIGHT + 1):
            offset = (height - 1) * NODE_SIZE
            sibling = signature.auth_path[offset : offset + NODE_SIZE]
            position = int(signature.leaf_index) >> (height - 1)
            # The current position determines the order of the two children.
            children = sibling + node if position & 1 else node + sibling
            address = XmssHashAddress.merkle_parent(
                U32(height), U32(position >> 1)
            )
            node = _hash_node(self.parameter, address, children)
        return node == self.root


@dataclass(frozen=True)
class XmssSignature(PackedField):
    """Signature fields in wire order, with a little-endian leaf index."""

    leaf_index: U32
    randomizer: Bytes20
    chain_values: "WotsChainValues"
    auth_path: "MerkleAuthPath"

    @classmethod
    @override
    def byte_length(cls) -> int:
        return (
            LEAF_INDEX_SIZE
            + Bytes20.LENGTH
            + WotsChainValues.LENGTH
            + MerkleAuthPath.LENGTH
        )

    @classmethod
    def decode(cls, data: bytes) -> Self:
        if len(data) != cls.byte_length():
            raise Revert("incorrect signature length")
        chains_start = LEAF_INDEX_SIZE + Bytes20.LENGTH
        path_start = chains_start + WotsChainValues.LENGTH
        return cls(
            U32.from_le_bytes(data[:LEAF_INDEX_SIZE]),
            Bytes20(data[LEAF_INDEX_SIZE:chains_start]),
            WotsChainValues(
                Bytes20(data[offset : offset + NODE_SIZE])
                for offset in range(chains_start, path_start, NODE_SIZE)
            ),
            MerkleAuthPath(data[path_start:]),
        )

    def encode(self) -> bytes:
        return (
            int(self.leaf_index).to_bytes(LEAF_INDEX_SIZE, "little")
            + self.randomizer
            + b"".join(self.chain_values)
            + self.auth_path
        )

    @classmethod
    @override
    def from_packed_bytes(cls, data: bytes, _byteorder: ByteOrder, /) -> Self:
        # The leaf index is little-endian in every enclosing wire format.
        return cls.decode(data)

    @override
    def to_packed_bytes(self, _byteorder: ByteOrder, /) -> bytes:
        return self.encode()


class WotsChainValues(tuple[Bytes20, ...]):
    """WOTS+C chain values in chain-index order."""

    LENGTH: ClassVar[int] = CHAIN_COUNT * NODE_SIZE

    def __new__(cls, values: Iterable[Bytes20]) -> "WotsChainValues":
        nodes = tuple(values)
        if len(nodes) != CHAIN_COUNT:
            raise ValueError(f"expected {CHAIN_COUNT} WOTS+C chain values")
        return super().__new__(cls, nodes)


class MerkleAuthPath(FixedBytes):
    """Sibling nodes from the leaf level up to the root."""

    LENGTH: ClassVar[int] = TREE_HEIGHT * NODE_SIZE


class XmssMessage(FixedBytes):
    """The 40-byte message accepted by this verifier."""

    # The ABI carries the message in consecutive bytes32 and bytes8 fields.
    LENGTH: ClassVar[int] = 40


class XmssHashAddress(FixedBytes):
    """The 22-byte address prepended to a hash payload after the parameter."""

    LENGTH: ClassVar[int] = 22

    @classmethod
    def wots_chain_step(
        cls, leaf_index: U32, chain_index: U32, step: U32
    ) -> "XmssHashAddress":
        return cls._encode(0, leaf_index, chain_index, step)

    @classmethod
    def wots_leaf(cls, leaf_index: U32) -> "XmssHashAddress":
        return cls._encode(1, leaf_index, U32(0), U32(0))

    @classmethod
    def merkle_parent(
        cls, height: U32, parent_index: U32
    ) -> "XmssHashAddress":
        # Internal nodes use the last two words for height and parent index.
        return cls._encode(2, U32(0), height, parent_index)

    @classmethod
    def _encode(
        cls, kind: int, leaf_index: U32, word2: U32, word3: U32
    ) -> "XmssHashAddress":
        # This single-tree scheme fixes the layer and tree fields to zero.
        return cls(
            bytes(9)
            + bytes([kind])
            + leaf_index.to_be_bytes4()
            + word2.to_be_bytes4()
            + word3.to_be_bytes4()
        )


def execute(evm: Evm) -> None:
    """Validate the ABI framing and return the verifier's boolean as a word."""
    data = evm.message.data
    require(evm.message.value == 0, "verifier cannot receive value")
    require(len(data) >= SIGNATURE_OFFSET, "short verifier ABI head")
    require(data[:4] == VERIFY_SELECTOR, "unknown verifier selector")
    # ABI fixed-byte values are left-aligned and zero-padded in their words.
    require(
        not any(data[24:36] + data[56:68] + data[108:132]),
        "nonzero fixed-bytes padding",
    )
    require(data[132:164] == word(U256(160)), "incorrect signature offset")
    signature_length = int.from_bytes(data[164:196], "big")
    require(
        signature_length < 2**64
        and len(data) >= SIGNATURE_OFFSET + signature_length,
        "truncated or oversized signature data",
    )
    # A well-framed call with a signature of the wrong width returns false.
    if signature_length != XmssSignature.byte_length():
        evm.output = word(U256(0))
        return

    # The ABI splits the two key fields into separate padded words.
    key = XmssPubkey(Bytes20(data[4:24]), Bytes20(data[36:56]))
    message = XmssMessage(data[68:108])
    signature = XmssSignature.decode(
        data[SIGNATURE_OFFSET : SIGNATURE_OFFSET + signature_length],
    )
    evm.output = word(U256(int(key.verify(message, signature))))


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify wire inputs, returning false for malformed widths."""
    if (
        len(public_key) != XmssPubkey.byte_length()
        or len(message) != XmssMessage.LENGTH
        or len(signature) != XmssSignature.byte_length()
    ):
        return False
    key = XmssPubkey.decode(public_key, byteorder="big")
    proof = XmssSignature.decode(signature)
    return key.verify(XmssMessage(message), proof)


def _hash_node(
    parameter: Bytes20, address: XmssHashAddress, payload: bytes
) -> Bytes20:
    """Hash a chain value, leaf, or parent with its position in the scheme."""
    return Bytes20(keccak256(parameter + address + payload)[:NODE_SIZE])
