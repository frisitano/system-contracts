"""Shared leanXMSS widths and types; byte widths do not verify signatures."""

from collections.abc import Callable

from ethereum_types.bytes import FixedBytes

SIGNATURE_LENGTH = 2404
XmssVerifier = Callable[[bytes, bytes, bytes], bool]


class XmssSignature(FixedBytes):
    """Opaque leanXMSS signature; possession and leaf policy are separate."""

    LENGTH = SIGNATURE_LENGTH
