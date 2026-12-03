"""Shared leanXMSS widths and types; byte widths do not verify signatures."""

from collections.abc import Callable

from ethereum_types.bytes import FixedBytes

SIGNATURE_LENGTH = 2404
XmssVerifier = Callable[[bytes, bytes, bytes], bool]


class XmssSignature(FixedBytes):
    """2404 bytes: leaf index4 plus two 1200-byte layer signatures.

    Each layer contains randomizer16, 58 chain values of 16 bytes and
    16 authentication nodes of 16 bytes. Width alone proves no validity.
    """

    LENGTH = SIGNATURE_LENGTH
