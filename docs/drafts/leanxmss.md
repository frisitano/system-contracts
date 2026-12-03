# leanXMSS cryptographic dependency

`drafts/leanxmss` is a separate specification package containing
`spec.py`; its runtime fixture lives at tests/fixtures/bytecode/leanxmss.hex. It represents a dependency of the PQ contracts,
not an independently deployed mainnet precompile or system contract. No address
is allocated and nothing is added to active fork dispatch.

## Python definition

The pure `verify(public_key, message, signature)` function translates the
loop-based `LeanXmssReference.sol` from
[leanxmss-evm-verifier](https://github.com/ethereum/leanxmss-evm-verifier/tree/cf5af0a662371f748bee3e9d3111ff7c406b4219),
pinned at `cf5af0a662371f748bee3e9d3111ff7c406b4219`.

A public key contains a 16-byte root and 16-byte public parameter. A signature
is exactly 2404 bytes: a uint32 leaf index encoded little-endian, followed by
two 1200-byte layers. Each layer has a 16-byte randomizer, 58 chain values of 16
bytes and 16 authentication siblings of 16 bytes. Keccak digests truncate to 16
bytes. The digest's first 58 two-bit digits must sum to 106, with all remaining
digits zero. The verifier completes each chain, hashes its 58 endpoints into
a leaf and ascends a 16-level authentication path. The top layer signs the
bottom root; verification compares the final root with the public key.

Digest, chain digits, leaf/tree indices and hash-address fields use EELS
`U256` words. Python loop counters and byte offsets remain host integers;
conversion occurs explicitly at iteration and serialization boundaries.

`verify` supports any uint32 leaf index and returns false for malformed input
widths. It does not impose a signing-use policy, prevent leaf reuse or decide
which messages callers may sign. Preregistration separately requires leaf 0;
the exit draft separately requires leaf 1. Both use this dependency by default
and allow an explicitly supplied verifier override.

## Runtime boundary

The pinned 1038-byte runtime is the upstream sys-asm **test wrapper**, copied
by leanxmss-evm-verifier from sys-asm revision
`032311a17d2478576c7711006380c3876cba534d`. It accepts only leaf 0. The Python
`execute(Evm)` entrypoint matches that stricter wrapper, using
`verify_leaf_zero`, not the unrestricted `verify` policy.

Raw input is key32 + message32 + signature2404 (2468 bytes), without selector
or padding. Success returns a 32-byte big-endian word 1; invalid input/proof
reverts with empty data. There are no state writes, logs, caller checks or
value checks. Value-bearing calls retain ETH on success; static calls work.
Upstream preregistration bytecode inlines this verification logic rather than
calling the wrapper. This runtime is not a general leaf 1 exit verifier.

## Evidence and limits

Tests replay 106 upstream cases: 40 EthLib verification cases and 66 additional
leaf-zero cases. They test the full Python verifier against expected outcomes
and compare the leaf-zero Evm entrypoint against the actual wrapper bytecode.
Upstream null means malformed input; this boolean API returns false for it.
Additional tests exercise the published preregistration and exit tuples and
the PQ handlers' default dependency. Exact paths, revisions and SHA256 hashes
are in `tests/fixtures/leanxmss_sources.json` and `leanxmss_vectors.json`.

This is a tested Python translation, not a formal proof, security audit,
constant-time implementation or production native verifier. Tests do not
establish every input or gas/OOG equivalence. EVM oracle gas is distinct from
unmetered Python execution, as for the other semantic references.
