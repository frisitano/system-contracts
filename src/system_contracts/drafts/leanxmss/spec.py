"""Specify leanXMSS verification as a reusable cryptographic dependency.

Source: https://github.com/ethereum/leanxmss-evm-verifier
Pin: cf5af0a662371f748bee3e9d3111ff7c406b4219, LeanXmssReference.sol.
Dependency of draft EIP-8483: https://github.com/ethereum/EIPs/pull/12609

The pure verifier follows the two-layer reference for any uint32 leaf index.
The Evm entrypoint and bundled sys-asm test runtime deliberately accept only
leaf zero, matching the inlined preregistration verifier. This is not a claim
that Ethereum deploys or calls a separate leanXMSS system contract. The Python
translation is tested, not formally verified, constant-time or gas-equivalent.
"""

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum_types.bytes import FixedBytes
from ethereum_types.numeric import U256

from ...primitives import require, word
from .types import SIGNATURE_LENGTH

LAYER_LENGTH = 1200
CHAIN_COUNT = 58
TREE_HEIGHT = 16
ZERO_WORD = U256(0)
SOURCE_REVISION = "cf5af0a662371f748bee3e9d3111ff7c406b4219"


class XmssHash(FixedBytes):
    """Sixteen-byte XMSS hash/parameter using the EELS fixed-byte model."""

    LENGTH = 16


def _hash(data: bytes) -> XmssHash:
    """Every XMSS node/digest is the first 16 bytes of Keccak-256."""
    return XmssHash(keccak256(data)[:16])


def _address(
    parameter: XmssHash,
    layer: U256,
    key: U256,
    kind: U256,
    *,
    step: U256 = ZERO_WORD,
    level: U256 = ZERO_WORD,
) -> bytes:
    """Encode P | A: parameter16, lo4 LE, hi3 LE, type/step1, zeros8."""
    # Serialize bounded word fields in the little-endian address layout.
    lo: bytes = key.to_le_bytes32()[:4]
    hi: bytes = (level | (layer << U256(23))).to_le_bytes32()[:3]
    tag: bytes = (kind | (step << U256(5))).to_le_bytes32()[:1]
    return parameter + lo + hi + tag + bytes(8)


def _layer_root(
    parameter: XmssHash,
    layer: U256,
    key: U256,
    message: bytes,
    signature: bytes,
) -> XmssHash | None:
    """Decode the digest, finish 58 chains and ascend the 16-node path."""
    # Derive the chain digits from this layer's domain-separated message hash.
    randomizer: bytes = signature[:16]
    digest = U256.from_le_bytes(
        _hash(_address(parameter, layer, key, U256(12)) + message + randomizer)
    )
    digits: list[U256] = [
        (digest >> U256(2 * index)) & U256(3) for index in range(CHAIN_COUNT)
    ]
    # The last six two-bit digits must be zero as well as summing to 106.
    if digest >> U256(116) or sum(digits, U256(0)) != U256(106):
        return None

    # A signature supplies intermediate chain values, not their endpoints.
    ends: list[bytes] = []
    for index, digit in enumerate(digits):
        offset: int = 16 + index * 16
        value = XmssHash(signature[offset : offset + 16])
        # Convert only at Python's iteration boundary; chain steps are words.
        for step in range(int(digit), 3):
            value = _hash(
                _address(parameter, layer, key, U256(1), step=U256(step))
                + value
                + U256(index).to_le_bytes32()[:16]
            )
        ends.append(value)

    # Compress the completed endpoints into the one-time-signature leaf.
    node: XmssHash = _hash(
        _address(parameter, layer, key, U256(2)) + b"".join(ends)
    )

    # Each level signs the parent index; the current low bit selects order.
    position: U256 = key
    for level in range(1, TREE_HEIGHT + 1):
        offset = 944 + (level - 1) * 16
        sibling = XmssHash(signature[offset : offset + 16])
        children: bytes = (
            sibling + node if position & U256(1) else node + sibling
        )
        position >>= U256(1)
        node = _hash(
            _address(parameter, layer, position, U256(3), level=U256(level))
            + children
        )
    return node


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a two-layer signature, returning false for malformed widths."""
    if (
        len(public_key) != 32
        or len(message) != 32
        or len(signature) != SIGNATURE_LENGTH
    ):
        return False

    # Split the trusted public key into its root and public hash parameter.
    expected_root = XmssHash(public_key[:16])
    parameter = XmssHash(public_key[16:])
    leaf = U256.from_le_bytes(signature[:4])

    # The bottom layer signs the application message at the submitted index.
    bottom: XmssHash | None = _layer_root(
        parameter, U256(0), leaf, message, signature[4 : 4 + LAYER_LENGTH]
    )
    if bottom is None:
        return False

    # The top layer signs the bottom root using the bottom tree's number.
    top: XmssHash | None = _layer_root(
        parameter,
        U256(1),
        leaf >> U256(16),
        bottom,
        signature[4 + LAYER_LENGTH :],
    )

    # Both valid codewords and a matching public root are required.
    return top == expected_root


def verify_leaf_zero(
    public_key: bytes, message: bytes, signature: bytes
) -> bool:
    """Apply the stricter leaf-zero policy of the sys-asm PoP wrapper."""
    return signature[:4] == bytes(4) and verify(public_key, message, signature)


def execute(evm: Evm) -> None:
    """Match wrapper raw key32/message32/proof2404 -> word1 or empty revert.

    The upstream test wrapper has no caller/value policy and no storage writes;
    even attached value is not rejected by its runtime. EELS owns transfer.
    """
    data: bytes = evm.message.data
    require(len(data) == 2468, "expected key32/message32/proof2404")

    # The wrapper restricts policy to leaf zero, unlike the pure verifier.
    require(verify_leaf_zero(data[:32], data[32:64], data[64:]), "invalid PoP")

    # Success is a raw EVM word, not an ABI-encoded bytes value.
    evm.output = word(U256(1))
