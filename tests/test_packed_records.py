"""Golden packed wire formats and boundaries for schema-derived records."""

from dataclasses import dataclass, field, fields
from typing import assert_type, cast

import pytest
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import Address
from ethereum_types.bytes import Bytes32, Bytes48, Bytes96
from ethereum_types.numeric import U64, U256

from system_contracts.drafts.leanxmss.types import XmssSignature
from system_contracts.drafts.validators.pq_exit.spec import (
    BLSExitRecord,
    BLSExitRequest,
    XMSSExitRecord,
    XMSSExitRequest,
)
from system_contracts.forks.amsterdam.builders.deposits.spec import (
    BuilderDepositRequest,
)
from system_contracts.forks.amsterdam.builders.exits.spec import (
    BuilderExitRecord,
    BuilderExitRequest,
)
from system_contracts.forks.prague.validators.consolidations.spec import (
    ConsolidationRecord,
    ConsolidationRequest,
)
from system_contracts.forks.prague.validators.withdrawals.spec import (
    WithdrawalRecord,
    WithdrawalRequest,
)
from system_contracts.packed import ByteOrder, PackedRecord


@dataclass(frozen=True)
class WordRecord(PackedRecord):
    value: U256


def test_builder_golden_endian_formats_and_return_type() -> None:
    key = Bytes48(bytes(range(48)))
    credentials = Bytes32(bytes(range(32)))
    signature = Bytes96(bytes(range(96)))
    amount = U64(0x0102030405060708)
    calldata = bytes(key) + credentials + bytes.fromhex("0102030405060708")
    calldata += signature
    decoded = BuilderDepositRequest.decode(calldata, byteorder="big")
    assert_type(decoded, BuilderDepositRequest)
    assert isinstance(decoded.public_key, Bytes48)
    assert isinstance(decoded.amount_gwei, U64)
    assert decoded == BuilderDepositRequest(
        key, credentials, amount, signature
    )
    assert decoded.encode(byteorder="big") == calldata
    assert decoded.encode(byteorder="little") == (
        bytes(key)
        + credentials
        + bytes.fromhex("0807060504030201")
        + signature
    )


def test_withdrawal_output_adds_caller_and_changes_only_amount_order() -> None:
    key = Bytes48(b"k" * 48)
    caller = Address(b"a" * 20)
    request = WithdrawalRequest.decode(
        key + bytes.fromhex("0102030405060708"), byteorder="big"
    )
    record = WithdrawalRecord(caller, request.public_key, request.amount_gwei)
    wire = record.encode(byteorder="little")
    assert wire == caller + key + bytes.fromhex("0807060504030201")
    assert WithdrawalRecord.decode(wire, byteorder="little") == record


@pytest.mark.parametrize(
    "record,size",
    [
        (BuilderDepositRequest, 184),
        (BuilderExitRequest, 48),
        (BuilderExitRecord, 68),
        (WithdrawalRequest, 56),
        (WithdrawalRecord, 76),
        (ConsolidationRequest, 96),
        (ConsolidationRecord, 116),
        (XMSSExitRequest, 2452),
        (BLSExitRequest, 112),
        (XMSSExitRecord, 68),
        (BLSExitRecord, 132),
    ],
)
def test_exact_lengths(record: type[PackedRecord], size: int) -> None:
    assert record.byte_length() == size
    assert (
        len(
            record.decode(bytes(size), byteorder="big").encode(byteorder="big")
        )
        == size
    )
    for length in (0, size - 1, size + 1):
        with pytest.raises(Revert):
            record.decode(bytes(length), byteorder="big")


@pytest.mark.parametrize("byteorder", ["big", "little"])
def test_maximum_word_roundtrip(byteorder: ByteOrder) -> None:
    record = WordRecord(U256.MAX_VALUE)
    assert record.encode(byteorder=byteorder) == b"\xff" * 32
    assert WordRecord.decode(b"\xff" * 32, byteorder=byteorder) == record


def test_runtime_construction_rejects_untyped_values() -> None:
    with pytest.raises(TypeError):
        WordRecord(cast(U256, 1))
    with pytest.raises(TypeError):
        BuilderExitRequest(cast(Bytes48, bytes(48)))


def test_unsupported_schema_is_a_programming_error() -> None:
    @dataclass(frozen=True)
    class Dynamic(PackedRecord):
        value: bytes

    with pytest.raises(TypeError):
        Dynamic(b"dynamic")

    @dataclass(frozen=True)
    class Computed(PackedRecord):
        value: U64 = field(default=U64(0), init=False)

    with pytest.raises(TypeError):
        Computed()


def test_invalid_byte_order_is_a_programming_error() -> None:
    with pytest.raises(ValueError):
        WordRecord.decode(bytes(32), byteorder=cast(ByteOrder, "middle"))
    with pytest.raises(ValueError):
        WordRecord(U256(0)).encode(byteorder=cast(ByteOrder, "middle"))


def test_exit_inputs_and_cl_records_have_distinct_fields() -> None:
    caller = Address(b"a" * 20)
    key = Bytes32(b"k" * 32)
    proof = XmssSignature(bytes(2404))
    xmss_input = XMSSExitRequest(U64(64), U64(42), key, proof)
    xmss_output = XMSSExitRecord(
        caller,
        xmss_input.epoch,
        xmss_input.validator_index,
        xmss_input.public_key,
    )
    assert xmss_input.byte_length() == 2452
    assert xmss_output.byte_length() == 68
    assert "signature" not in {field.name for field in fields(XMSSExitRecord)}
    assert "source_address" not in {
        field.name for field in fields(XMSSExitRequest)
    }
    assert_type(
        XMSSExitRecord.decode(
            xmss_output.encode(byteorder="little"), byteorder="little"
        ),
        XMSSExitRecord,
    )

    signature = Bytes96(b"s" * 96)
    bls_input = BLSExitRequest(U64(64), U64(42), signature)
    bls_output = BLSExitRecord(
        caller, bls_input.epoch, bls_input.validator_index, bls_input.signature
    )
    assert bls_output.encode(byteorder="little") == caller + bls_input.encode(
        byteorder="little"
    )
    assert "signature" in {field.name for field in fields(BLSExitRecord)}
