# Draft: PQ validator voluntary exits

This is an **opt-in semantic reference**, not a deployed Ethereum contract or
an activated fork. It translates Kevaundray's
[PR #14](https://github.com/ethereum/leanxmss-evm-verifier/pull/14) at
`593b5927a228ccc59fcdff11a4934e50e52e0afc`, specifically
[`PQValidatorExit.sol`](https://github.com/ethereum/leanxmss-evm-verifier/blob/593b5927a228ccc59fcdff11a4934e50e52e0afc/contracts/src/PQValidatorExit.sol)
and its
[`RequestQueue.sol`](https://github.com/ethereum/leanxmss-evm-verifier/blob/593b5927a228ccc59fcdff11a4934e50e52e0afc/contracts/src/RequestQueue.sol)
base. No address is allocated
or added to the deployed-fork registry.

## Request and authorization

Raw calldata is exactly 2444 bytes:

```text
validator_index: uint64 big-endian (8)
xmss_public_key: bytes32 (32)
leanXMSS signature: bytes2404 (2404)
```

The signature must use **leaf 1**, encoded in its first four bytes little-endian,
and verify under the submitted key over:

```python
EXIT_DOMAIN = keccak256(b"leanXMSS voluntary exit v1")
message = keccak256(
    EXIT_DOMAIN
    + chain_id.to_bytes(32, "big")
    + validator_index.to_bytes(8, "big")
    + xmss_public_key
)
```

Anyone may relay it. The caller is not signed and does not grant authority.
The proposed CL processing must match the submitted XMSS key to the key
registered for the validator index and apply ordinary voluntary-exit eligibility
checks before initiating exit. The EL reference neither reads live CL state nor
proves registration/eligibility. Replay remains admissible at EL; the CL ignores
an exit already applied. Signers must not generate multiple signatures at leaf 1.

## Executable specification

`drafts/validators/pq_validator_exit/spec.py` provides `exit_message`, `check_signature`,
`fee_state`, `request_fee`, `add_exit_request`, `process_system_call` and
`execute(evm: Evm, verify_xmss) -> None`. It consumes an actual EELS frame
and sets `evm.output`. The chain ID comes from
`evm.message.block_env.chain_id`; caller, calldata, value, block number and
static mode likewise come from the frame. Verification defaults to the tested
[Python leanXMSS dependency](../contracts/leanxmss.md); an explicit
`verify_xmss(public_key, message, signature)` override remains supported.
Host exceptions propagate and false results revert. This is not a formally
verified or production native implementation.

The queue stores only caller20 + index8 + key32 (60 bytes), not the signature.
It uses excess/count/head/tail/last-block slots 0/1/2/3/4 and three-slot records
starting at slot 5. Admission caps at 16 per block and targets 2; fees decay
between blocks and increase with same-block demand. Up to 16 FIFO records drain
per system call. Nonempty system calldata disables further admission while
still draining; an empty system call clears inhibition and resets its fee count.
An ordinary uninhibited system call does not reset the admission fee state.
Storage and logs use the actual EELS journal and frame. The interpreter owns
value transfer, commit and rollback; admission failures raise EELS `Revert`,
and static writes raise EELS `WriteInStaticContext`.

## Assurance boundary

Tests use the PR's published exit vectors to check the exact digest, index/key/
chain bindings, leaf rule, queue/log layout, fees, inhibition, relaying/replay,
static rejection and rollback. Their fixture-only callback recognizes exact
published tuples: **it is not an XMSS implementation**. Separate tests check the real Python
verifier against upstream cases, including these leaf-1 exit tuples. The bundled
verifier runtime only supports leaf0, so it does not establish leaf-1 EVM parity.
Gas/OOG parity, full exit Solidity differential replay and CL integration remain
unperformed. The source
proposal's fee/queue rules differ from the deployed Prague withdrawal queue;
it is deliberately not routed through that contract's dispatcher.
