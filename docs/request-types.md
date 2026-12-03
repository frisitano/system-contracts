# Contract request types

Each contract module defines its calldata and CL-facing schemas near the
top, followed by entry points, operations and lower-level helpers. Later forks reuse unchanged definitions;
no version suffix is needed while the fork/contract namespace is unambiguous.
Naming changes do not change bytes, signing domains or protocol activation.

| Contract package | Input type | CL-facing output type | Input / output encoding |
|---|---|---|---|
| forks/muir_glacier/validators/deposit.py | ValidatorDepositRequestInput | ValidatorDepositRequest | Solidity ABI / packed192 bytes, amount and index LE |
| forks/prague/validators/withdrawals.py | ValidatorWithdrawalRequestInput | ValidatorWithdrawalRequest | Packed56, amount BE / packed76, caller added and amount LE |
| forks/prague/validators/consolidations.py | ValidatorConsolidationRequestInput | ValidatorConsolidationRequest | Packed96 / packed116, caller added |
| forks/amsterdam/builders/deposits.py | BuilderDepositRequest | Same type | Packed184 both ways; amount BE on input, LE on output |
| forks/amsterdam/builders/exits.py | BuilderExitRequestInput | BuilderExitRequest | Packed48 / packed68, caller added |
| drafts/validators/pq_registration.py | ValidatorRegistrationRequestInput | ValidatorRegistrationRequest | Packed2516 / packed132, proof removed and caller added |
| drafts/builders/pq_registration.py | BuilderRegistrationRequestInput | BuilderRegistrationRequest | Packed2484 / packed100, proof removed and caller added |
| drafts/validators/pq_voluntary_exit.py | XMSSExitRequestInput | XMSSExitRequest | Packed2452 / packed68, epoch/index LE, proof removed and caller added |

There are15 structures: validator deposit input uses a NamedTuple after the
existing ABI decoder has checked field widths. The other14 are PackedRecord
schemas. The deposit output contains public key48, credentials32, amount8,
signature96 and deposit index8; its fields originate in the deployed event,
with EL request transport introduced in Prague. The ABI input instead contains
public key, credentials, signature and supplied deposit-data root; amount comes
from attached value and the contract assigns the index. Do not decode that ABI
input as the packed deposit output.

The builder deposit reuses one field structure because the fields are identical.
Its callers explicitly select `byteorder="big"` when decoding calldata and
`byteorder="little"` when encoding system output. Shared fields do not imply
identical input/output bytes. Other input/output pairs have different fields.

All primitives reuse pinned EELS Address, fixed-byte and numeric types.
Shared aliases BlsPubkey = Bytes48 and XmssPubkey = Bytes32 live in
system_contracts/types.py. These names improve field meaning but are not
distinct runtime classes or cryptographic key validation. Shared
XmssSignature/XmssVerifier stay in drafts/leanxmss/types.py. PackedRecord and
ByteOrder stay shared. Beacon/history/factory use primitive types directly.
No new wrappers, redundant primitive types or speculative version families are
introduced.

## Engine API transport boundary

Engine API carries CL-facing output batches as hex DATA in executionRequests.
For specified EIP-7685 request types, one type byte prefixes the concatenated
records of that type; it is not repeated before every record. Empty batches
are omitted and batch types are ordered and unique. The type/fork specification
selects each record schema. RPC method versions, payload versions and request
schema evolution are independent. These Python classes are not Engine API JSON
objects and adding a class does not allocate an EIP-7685 request type.

The PQ outputs remain proposed payloads: this package does not implement an
Engine API envelope, assign protocol type bytes or supply CL processing.
WithdrawalV1 in an execution payload is the CL-to-EL payout object, not our
EL-to-CL ValidatorWithdrawalRequest. Builder deposit/initial registration and
PQ key binding remain separate contract operations; sharing an identity does
not make their different payloads interchangeable.

References: [Engine API Prague](https://github.com/ethereum/execution-apis/blob/32fae20be73cdecc8881559682f533ec371e17d3/src/engine/prague.md),
[Engine API Amsterdam](https://github.com/ethereum/execution-apis/blob/32fae20be73cdecc8881559682f533ec371e17d3/src/engine/amsterdam.md),
and [EIP-7685](https://eips.ethereum.org/EIPS/eip-7685).
