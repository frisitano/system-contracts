# Draft: PQ validator preregistration

This opt-in semantic reference specifies validator registration from
[EIP-8483](https://eips.ethereum.org/EIPS/eip-8483), using
[PR14 at 593b5927a228ccc59fcdff11a4934e50e52e0afc](https://github.com/ethereum/leanxmss-evm-verifier/tree/593b5927a228ccc59fcdff11a4934e50e52e0afc/contracts/src):
`PQValidatorRegistration.sol`, `RegistrationQueue.sol` and `RequestQueue.sol`.
It is separate from the PQ exit draft and deployed-fork registries. No mainnet
address, activation or deployed runtime is asserted. Builder PQ registration
is not implemented by this validator-specific module.

## Wire format and proof

Raw calldata is exactly 2516 bytes: validator BLS key (48), PQ material (64),
then leanXMSS proof (2404). The first 32 PQ bytes are the XMSS public key; the
remaining 32 bytes have no assigned meaning here. There is no function selector
or ABI padding. `PQRegistrationRequest` declares these fixed-width fields.

The proof's first four bytes must encode leaf **0**, little-endian. Its digest is
`keccak256(POP_DOMAIN ++ chain_id32_BE ++ validator_pubkey48 ++ xmss_public_key32)`,
where `POP_DOMAIN = keccak256(b"leanXMSS registration proof of possession v1")`.
The caller and remaining 32 PQ bytes are not signed. The EL does not check BLS
key existence or caller ownership: the CL must match the caller to the
validator's execution withdrawal credentials when processing the request.
A copied proof from a different caller does not establish that authority.
Replacement registrations and requests queued before activation still require
separately specified CL processing and migration rules.

## State transitions

`drafts/validators/pq_validator_registration/spec.py` accepts an actual EELS
`Evm` frame and a mandatory `verify_xmss(public_key, message, signature)` callback.
It has no default verifier. False results revert; host failures propagate.
Length, fee, per-block admission and leaf checks precede proof verification.

Empty public calldata with zero value returns a 32-byte big-endian fee. The
minimum is 1 wei, target 128, admission cap 256 per block, and exponential fee
update fraction 17. Fee state decays with elapsed blocks on the add/query path;
queries do not write it. Overpayments are retained. Slots 0..4 hold excess,
count, head, tail and last admission block. Each record uses five slots starting
at `5 + 5 * queue_index`: caller, followed by four padded words of input.
The signature is neither stored nor logged.

Successful admission emits caller20 + BLS48 + PQ64 (132 bytes). A system call
drains up to 1024 FIFO records, without a request-type prefix. Draining preserves
stale record slots and resets head/tail only when empty. Nonempty system input
inhibits admission; empty system input clears inhibition and count if inhibited.
Ordinary system drains do not update admission fee state. There is no absolute
queue-length cap in this reference; the per-block cap and fee limit growth.

EELS owns value transfer and frame rollback; writes/logs use its state and
exceptions. As with the exit draft, this is a high-level semantic reference:
no native XMSS verifier, gas/OOG equivalence, full Solidity differential replay,
CL integration or proof of universal equivalence is supplied. Tests recognize
exact upstream proof tuples rather than performing cryptographic verification.
Exact source/vector hashes are in `tests/fixtures/pq_registration_sources.json`.
