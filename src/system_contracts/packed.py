"""Typed fixed-width records for packed contract inputs and queue outputs.

This is a small schema-driven codec, not ABI or SSZ. Field order comes from a
dataclass; widths come from EELS FixedBytes, U16, U32, U64 and U256. Integer
byte order is mandatory at each boundary. Invalid packet length is an EELS
revert; invalid schemas/objects are host programming errors. Cryptographic and
protocol admission checks remain in contract handlers.
"""

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import fields, is_dataclass
from typing import Literal, Self, cast, get_type_hints, override

from ethereum.forks.prague.vm.exceptions import Revert
from ethereum_types.bytes import FixedBytes
from ethereum_types.numeric import U16, U32, U64, U256

ByteOrder = Literal["big", "little"]


class PackedField(ABC):
    """A fixed-width value with its own packed wire codec."""

    @classmethod
    @abstractmethod
    def byte_length(cls) -> int: ...

    @classmethod
    @abstractmethod
    def from_packed_bytes(
        cls, data: bytes, byteorder: ByteOrder, /
    ) -> Self: ...

    @abstractmethod
    def to_packed_bytes(self, byteorder: ByteOrder, /) -> bytes: ...


FieldType = (
    type[FixedBytes]
    | type[U16]
    | type[U32]
    | type[U64]
    | type[U256]
    | type[PackedField]
)
Layout = tuple[tuple[str, FieldType, int], ...]


def _layout(record: type["PackedRecord"]) -> Layout:
    if not is_dataclass(record):
        raise TypeError("packed records must be dataclasses")
    annotations: dict[str, object] = get_type_hints(record)
    layout: list[tuple[str, FieldType, int]] = []
    for field in fields(record):
        if not field.init:
            raise TypeError("packed fields must be constructor parameters")
        annotation: object = annotations[field.name]
        if not isinstance(annotation, type):
            raise TypeError(f"unsupported packed field: {field.name}")
        if issubclass(annotation, FixedBytes) and hasattr(
            annotation, "LENGTH"
        ):
            width = annotation.LENGTH
        elif issubclass(annotation, PackedField):
            width = annotation.byte_length()
        elif annotation is U16:
            width = 2
        elif annotation is U32:
            width = 4
        elif annotation is U64:
            width = 8
        elif annotation is U256:
            width = 32
        else:
            raise TypeError(f"unsupported packed field: {field.name}")
        if not isinstance(width, int) or width < 0:  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError(f"invalid packed width: {field.name}")
        layout.append((field.name, annotation, width))
    return tuple(layout)


def _check_order(byteorder: str) -> None:
    if byteorder not in ("big", "little"):
        raise ValueError("byteorder must be big or little")


class PackedRecord(PackedField):
    """Derive serialization for fixed-width EELS fields in a dataclass."""

    def __post_init__(self) -> None:
        # Dataclass construction calls this inherited hook. Reject plain int
        # or bytes values rather than silently weakening declared EELS types.
        for name, field_type, width in _layout(type(self)):
            value = cast(object, getattr(self, name))
            if not isinstance(value, field_type):
                raise TypeError(f"{name} requires {field_type.__name__}")
            if isinstance(value, FixedBytes) and len(value) != width:
                raise ValueError(f"{name} requires {width} bytes")

    @classmethod
    @override
    def byte_length(cls) -> int:
        """Return the exact wire size implied by declared field types."""
        return sum(width for _, _, width in _layout(cls))

    @classmethod
    def decode(cls, data: bytes, *, byteorder: ByteOrder) -> Self:
        """Decode exactly one packed record; reject short or trailing data."""
        _check_order(byteorder)
        if len(data) != cls.byte_length():
            raise Revert("incorrect packed record length")
        values: dict[str, object] = {}
        offset = 0
        for name, field_type, width in _layout(cls):
            chunk = data[offset : offset + width]
            if issubclass(field_type, FixedBytes):
                values[name] = field_type(chunk)
            elif issubclass(field_type, PackedField):
                values[name] = field_type.from_packed_bytes(chunk, byteorder)
            elif byteorder == "big":
                values[name] = field_type.from_be_bytes(chunk)
            else:
                values[name] = field_type.from_le_bytes(chunk)
            offset += width
        # The schema establishes constructor fields; Self preserves the
        # concrete record type at call sites despite runtime introspection.
        constructor = cast(Callable[..., Self], cls)
        return constructor(**values)

    def encode(self, *, byteorder: ByteOrder) -> bytes:
        """Serialize declared fields without implicit coercion or padding."""
        _check_order(byteorder)
        self.__post_init__()
        chunks: list[bytes] = []
        for name, _, width in _layout(type(self)):
            value = cast(object, getattr(self, name))
            if isinstance(value, FixedBytes):
                chunks.append(bytes(value))
            elif isinstance(value, PackedField):
                chunks.append(value.to_packed_bytes(byteorder))
            elif isinstance(value, (U16, U32, U64, U256)):
                chunks.append(int(value).to_bytes(width, byteorder))
            else:
                raise TypeError(f"unsupported packed value: {name}")
        return b"".join(chunks)

    @classmethod
    @override
    def from_packed_bytes(cls, data: bytes, byteorder: ByteOrder, /) -> Self:
        return cls.decode(data, byteorder=byteorder)

    @override
    def to_packed_bytes(self, byteorder: ByteOrder, /) -> bytes:
        return self.encode(byteorder=byteorder)
