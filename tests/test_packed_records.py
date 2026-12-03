"""Golden packed wire formats and boundaries for schema-derived records."""

from dataclasses import dataclass, field, fields
from typing import assert_type, cast

import pytest
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import Address
from ethereum_types.bytes import Bytes32, Bytes48, Bytes96
from ethereum_types.numeric import U64, U256

from system_contracts.drafts.leanxmss.types import XmssSignature
from system_contracts.drafts.validators.pq_voluntary_exit.types import (
    XMSSExitRequest,
    XMSSExitRequestInput,
)
from system_contracts.forks.amsterdam.builders.deposits.types import (
    BuilderDepositRequest,
)
from system_contracts.forks.amsterdam.builders.exits.types import (
    BuilderExitRequest,
    BuilderExitRequestInput,
)
from system_contracts.forks.prague.validators.consolidations.types import (
    ValidatorConsolidationRequest,
    ValidatorConsolidationRequestInput,
)
from system_contracts.forks.prague.validators.withdrawals.types import (
    ValidatorWithdrawalRequest,
    ValidatorWithdrawalRequestInput,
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
    request = ValidatorWithdrawalRequestInput.decode(
        key + bytes.fromhex("0102030405060708"), byteorder="big"
    )
    record = ValidatorWithdrawalRequest(
        caller, request.public_key, request.amount_gwei
    )
    wire = record.encode(byteorder="little")
    assert wire == caller + key + bytes.fromhex("0807060504030201")
    assert (
        ValidatorWithdrawalRequest.decode(wire, byteorder="little") == record
    )


@pytest.mark.parametrize(
    "record,size",
    [
        (BuilderDepositRequest, 184),
        (BuilderExitRequestInput, 48),
        (BuilderExitRequest, 68),
        (ValidatorWithdrawalRequestInput, 56),
        (ValidatorWithdrawalRequest, 76),
        (ValidatorConsolidationRequestInput, 96),
        (ValidatorConsolidationRequest, 116),
        (XMSSExitRequestInput, 2452),
        (XMSSExitRequest, 68),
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
        BuilderExitRequestInput(cast(Bytes48, bytes(48)))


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
    xmss_input = XMSSExitRequestInput(U64(64), U64(42), key, proof)
    xmss_output = XMSSExitRequest(
        caller,
        xmss_input.epoch,
        xmss_input.validator_index,
        xmss_input.public_key,
    )
    assert xmss_input.byte_length() == 2452
    assert xmss_output.byte_length() == 68
    assert "signature" not in {field.name for field in fields(XMSSExitRequest)}
    assert "source_address" not in {
        field.name for field in fields(XMSSExitRequestInput)
    }
    assert_type(
        XMSSExitRequest.decode(
            xmss_output.encode(byteorder="little"), byteorder="little"
        ),
        XMSSExitRequest,
    )


def test_registration_input_output_projection() -> None:
    from ethereum_types.bytes import Bytes64

    from system_contracts.drafts.builders.pq_registration.types import (
        BuilderRegistrationRequest,
        BuilderRegistrationRequestInput,
    )
    from system_contracts.drafts.validators.pq_registration.types import (
        ValidatorRegistrationRequest,
        ValidatorRegistrationRequestInput,
    )

    source = Address(b"a" * 20)
    key = Bytes48(b"k" * 48)
    pq = Bytes64(bytes(range(64)))
    proof = XmssSignature(bytes(2404))
    validator_input = ValidatorRegistrationRequestInput(key, pq, proof)
    validator_output = ValidatorRegistrationRequest(
        source, validator_input.validator_pubkey, validator_input.pq_data
    )
    assert validator_input.byte_length() == 2516
    assert validator_output.byte_length() == 132
    assert validator_output.encode(byteorder="big") == source + key + pq
    assert "signature" not in {
        item.name for item in fields(ValidatorRegistrationRequest)
    }
    builder_input = BuilderRegistrationRequestInput(
        key, Bytes32(pq[:32]), proof
    )
    builder_output = BuilderRegistrationRequest(
        source, builder_input.builder_pubkey, builder_input.pq_data
    )
    assert builder_input.byte_length() == 2484
    assert builder_output.byte_length() == 100
    assert builder_output.encode(byteorder="big") == source + key + pq[:32]
    assert "signature" not in {
        item.name for item in fields(BuilderRegistrationRequest)
    }


def test_deposit_output_matches_eels_event_extraction() -> None:
    from ethereum.forks.prague.requests import extract_deposit_data

    from system_contracts.forks.muir_glacier.validators.deposit.spec import (
        encode_bytes,
    )
    from system_contracts.forks.muir_glacier.validators.deposit.types import (
        ValidatorDepositRequest,
        ValidatorDepositRequestInput,
    )

    calldata = ValidatorDepositRequestInput(
        Bytes48(b"k" * 48),
        Bytes32(b"c" * 32),
        Bytes96(b"s" * 96),
        Bytes32(b"r" * 32),
    )
    record = ValidatorDepositRequest(
        calldata.public_key,
        calldata.withdrawal_credentials,
        U64(0x0102030405060708),
        calldata.signature,
        U64(17),
    )
    event_data = encode_bytes(
        (
            record.public_key,
            record.withdrawal_credentials,
            record.amount_gwei.to_le_bytes8(),
            record.signature,
            record.index.to_le_bytes8(),
        )
    )
    assert record.byte_length() == 192
    assert record.encode(byteorder="little") == extract_deposit_data(
        event_data
    )
    assert (
        ValidatorDepositRequest.decode(
            record.encode(byteorder="little"), byteorder="little"
        )
        == record
    )
