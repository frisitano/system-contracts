# Validator deposits

The mainnet validator deposit contract at
`0x00000000219ab540356cBB839Cbe05303d7705Fa` accepts staking deposits and
maintains a depth-32 append-only Merkle frontier. Its single definition lives under
`forks/muir_glacier/validators/deposit/spec.py`, identifying its deployment era.
Later fork registries reuse it; EELS frame/state imports remain Prague types.

The readable source is
[`deposit_contract.sol`](https://github.com/ethereum/solidity-deposit-contract/blob/5bf2741b50c58b844225f89018041c5d54726f8e/deposit_contract.sol).
The deployed Solidity version is 0.6.11. Fixture provenance is recorded in
`tests/fixtures/deposit-source.json`. The runtime retrieved from a fixed,
finalized mainnet block is exactly the 6,358-byte suffix at offset 275 in the
pinned repository's creation-bytecode artifact. The tests execute those runtime
bytes; they do not rely on a guessed compiler configuration or recompilation.

| Operation | Selector | Behavior |
| --- | --- | --- |
| `deposit(bytes,bytes,bytes,bytes32)` | `22895118` | Payable DepositData admission |
| `get_deposit_root()` | `c5f2892f` | Return raw ABI bytes32 SSZ root |
| `get_deposit_count()` | `621fd130` | Return ABI dynamic bytes containing little-endian uint64 count |
| `supportsInterface(bytes4)` | `01ffc9a7` | Recognize ERC-165 and deposit interface `85640907` |

The three dynamic inputs must contain a 48-byte public key, 32-byte withdrawal
credentials and 96-byte signature. Value must be at least one ether, divisible
by one gwei, and representable as a uint64 amount in gwei. The supplied root
must equal the SSZ DepositData root. The contract checks byte lengths and the
root; it does not verify BLS signatures or credential eligibility.

The handler uses pinned `eth-abi` for tuple decoding and event/count encoding.
A typed fixed tuple narrows its generic decoding result. `strict=False` relaxes
byte padding checks, while explicit historical uint64/extent guards reject
truncated fields and oversized offsets/lengths before decoding. Library errors
become EELS reverts. Differential tests exercise the deployed decoder's acceptance of unaligned offsets,
gaps, ignored bytes4 padding and trailing bytes. It checks the complete head,
64-bit dynamic offset/length bounds and actual byte extents. It does not impose
canonical ABI layout or require a padded final tail. Unknown selectors and
short calldata revert. All three read operations reject nonzero value.

Storage slots 0–31 hold the branch frontier, slot 32 the uint256 count, and
slots 33–64 the zero hashes. Deployment initializes the zero hashes by repeated
SHA-256 starting with zero bytes32; an empty account is not a deployed deposit
contract. Tests populate this constructor state before comparing calls. The
handler reads this storage rather than substituting computed constants. Each
successful deposit updates the count and one frontier slot; the maximum count
is `2**32 - 1`. Root queries fold all 32 levels and mix in little-endian count.

`DepositEvent(bytes,bytes,bytes,bytes,bytes)` uses one signature topic and ABI
dynamic fields in order: public key, withdrawal credentials, little-endian
amount, signature and little-endian pre-increment index. Emission precedes root
and capacity validation in the source. The outer execution journal must discard
that event, transferred value and writes on failure. Direct calls to a handler
require the same journal boundary as the other semantic modules. A static
frame cannot emit the event or write storage.

Differential tests compare success/failure, successful return bytes, topics,
event data, account balances and storage after each call. Cases include a
17-deposit Merkle sequence with an independently formed final root, amount and
capacity boundaries, view dispatch, malformed heads/dynamic ranges, permissive
layouts, bad roots, nonpayable calls and rollback. Some tests use synthetic
count storage to exercise capacity and explicit uint64 casts.

This is a semantic reference. It uses EELS accounts, storage, logs and types,
EELS Keccak, and the same standard-library SHA-256 primitive as the EELS SHA-256
precompile. It does not meter gas, invoke nested SHA-256 call frames, reproduce
revert reason payloads, or prove bytecode equivalence. Selected differential
vectors do not establish complete ABI, gas, out-of-gas, access-list, refund or
nested-call equivalence. Integration must register the handler explicitly for
the intended forks and preserve the outer value/static/journal boundary.
