# Contract interfaces

The versioned machine-readable descriptions live in
[`api/contracts.json`](../../api/contracts.json). The original four contracts use caller/raw calldata dispatch; validator deposit uses Solidity ABI selectors. There is no new shared wire ABI. Named Python operations specify behavior inside an actual EELS frame.

| Contract | Public operation | Privileged operation | Persistent layout |
| --- | --- | --- | --- |
| Beacon roots | `get_beacon_root`: exactly 32-byte nonzero timestamp; return 32-byte root or revert if missing/overwritten | `set_beacon_root`: write current timestamp and first padded calldata word | Timestamp ring at `timestamp % 8191`; root ring at that index + 8191 |
| History | `get_block_hash`: exactly 32-byte block number within `[current - 8191, current - 1]`; return 32-byte hash | `set_block_hash`: write parent hash at `(current - 1) % 8191` | One 8191-slot ring |
| Withdrawals | Empty input queries 32-byte fee; 56-byte input admits 48-byte BLS key + big-endian uint64 amount | `read_withdrawal_requests`: drain at most 16 records; output caller20 + key48 + little-endian amount8 | Excess/count/head/tail at slots 0/1/2/3; records start at 4 with stride 3 |
| Consolidations | Empty input queries 32-byte fee; 96-byte input admits source48 + target48 | `process_consolidation_requests`: drain at most 2 records; output caller20 + source48 + target48 | Excess/count/head/tail at slots 0/1/2/3; records start at 4 with stride 4 |

For both request queues, fee queries reject attached value; admission requires at
least the current fee and retains overpayment. Successful admission emits an
anonymous log containing caller20 followed by the raw input. A system drain
resets the block count, updates the excess against targets 2/1 respectively,
and clears the initial inhibitor. Drained record slots are not erased. The
system path is selected by caller before examining calldata, as in the pinned
bytecode; this is not EIP-8282's later inhibition-on-input behavior.

Public beacon/history reads permit attached value, matching their runtime code.
System writers read the first 32-byte calldata word with EVM zero-padding,
including short input. All writes and logs reject static execution.

The maximum number drained per block is not a total queue-capacity limit.
The CL separately checks validator authorization and processes accepted requests;
these EL functions cannot certify CL acceptance or provide a refund for rejection.

Additional definitions: [validator deposit](deposit.md), [builder deposits and exits](builders.md), and separately [deterministic factory](factory.md). See the [inventory](../inventory.md) for deployment versus activation.
