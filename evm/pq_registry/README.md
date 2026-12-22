# PQ validator key registry

The [Python draft] and [Solidity interface] share the ABI implemented by the
geas [runtime](asm/main.eas). The [initcode](asm/ctor.eas) rejects value
and installs the system caller as an authorized writer before returning the
runtime. The registry owns key state and writer permissions. Consumers decide
which commitments are admissible and when to mark a key occupied.

[Python draft]: ../../src/system_contracts/drafts/validators/pq_registry.py
[Solidity interface]: ../../src/system_contracts/drafts/validators/pq_registry.sol

| Function | Input and effect |
| --- | --- |
| `getValue(bytes)` | Any caller can read one 40-byte key. Returns ABI-encoded `bytes` containing exactly 40 bytes. |
| `setValue(bytes,bytes)` | A writer sets or replaces one 40-byte value for a 40-byte key. Writing zero clears the record. |
| `setAuthority(address,bool)` | The system caller grants or revokes write access, including its own. |

Calls carry no ETH and use canonical Solidity ABI encoding, including exact
lengths and zero padding. Invalid calls revert with empty data. An attempted
storage write in a static call exceptionally halts.

`0` and `1` are encoded as 40-byte big-endian values and mean unused and
occupied. Writers can replace or clear either state. Consumers decide
which transitions are valid. Each populated entry stores
`key || value`, padded at the end to three consecutive 32-byte storage words.
Its base is `keccak256(ENTRY_DOMAIN || key) & ~uint256(3)`. An entry uses
the first three slots of a four-slot group, and an authority can use only the
fourth slot. This makes entry ranges with distinct bases disjoint. If a
nonzero entry occupies the requested base, all 40 stored key bytes must
match. A same-base conflict reverts the call.

An authority uses `keccak256(AUTHORITY_DOMAIN || address) | 3`, where the
address is 20 bytes. A grant stores the raw address and a revocation writes
zero. Writer calls assume a nonzero caller.

`ENTRY_DOMAIN` and `AUTHORITY_DOMAIN` are the Keccak-256 hashes of
`"PQ validator registry entry"` and `"PQ validator registry authority"`,
respectively. The slot layout relies on the EVM storage model. Alignment
does not change Ethereum's underlying trie hash assumptions.

## Build and test

The assembly targets Shanghai and is built with geas v0.3.3. The EELS
differential harness runs under Prague. The build script
uses Go to install the pinned assembler under `build/`. Set `GEAS` to the
path of an existing v0.3.3 binary to use it instead.

```sh
just evm-build
just evm-check
just check
```

`evm-build` regenerates the runtime and initcode in
`tests/fixtures/bytecode/`. `evm-check` checks formatting, assembles with
stack checking, and compares both fixtures byte for byte. Format assembly
edits with `geas -f -col 24 -w`. The locked EELS tests execute the initcode
and compare the Python reference and runtime on selected calls, including
malformed ABI, permissions, static writes, storage conflicts, replacement,
and clearing. The Python reference does not
meter opcode gas. The component has no assigned deployment address or
protocol activation.
