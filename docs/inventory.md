# Deployed protocol-contract inventory

This bounded inventory covers Ethereum L1 consensus-facing contracts, plus the
EIP-7997 deployment factory. It excludes application contracts, native precompiles,
synthetic system callers and protocol effects without a deployed contract.

The read-only observation used mainnet chain 1, finalized block **26548293**,
hash `0x376856ace2b6ebb7055cab2dace6d1c50af61e59929e72e4792f5950dee5cbd8`,
queried 3 December 2026 at 08:20 UTC through ethereum-rpc.publicnode.com.
Code queries used the exact block hash and `requireCanonical`. This is one
provider's observation, not an independently verified account proof. Another
provider rejected corroboration. No transactions were sent.

| Contract | Address | Runtime bytes | Classification |
| --- | --- | ---: | --- |
| beacon_roots | `0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02` | 97 | Current protocol contract |
| history | `0x0000F90827F1C53a10cb7A02335B175320002935` | 83 | Current protocol contract |
| withdrawal | `0x00000961Ef480Eb55e80D19ad83579A64c007002` | 504 | Current protocol contract |
| consolidation | `0x0000BBdDc7CE488642fb579F8B00f3a590007251` | 414 | Current protocol contract |
| validator_deposit | `0x00000000219ab540356cbb839cbe05303d7705fa` | 6358 | Current protocol contract |
| builder_deposit | `0x0000BFF46984E3725691FA540A8C7589300D8282` | 628 | Deployed ahead of system-hook activation |
| builder_exit | `0x000064D678505AD48F8CCB093BC65613800E8282` | 458 | Deployed ahead of system-hook activation |
| deterministic_factory | `0x4e59b44847b379578588920cA78FbF26c0B4956C` | 69 | Deployed infrastructure |

[Machine-readable snapshot](../api/mainnet-inventory.json) records exact runtime
hashes. Every included fixture matches the observed code and pinned source
runtime: four core fixtures from EELS; validator deposit from the pinned Solidity
artifact; builders from sys-asm `83f9801245ff56878a450b5625801101b9a225a1`;
factory from EIP-7997. Fixture-specific manifests record the exact provenance.

The endpoint's current `eth_config` named the four core contracts and validator
deposit, omitting builders. Builder deposit excess was zero; builder exit excess
was all ones, consistent with pre-fork deposit acceptance and exit inhibition.
Deployment is distinct from privileged routing. `BUILDER_REFERENCES` permits
explicit call-level research; no Amsterdam block processor or mainnet activation
is supplied. A Prague interpreter can exercise these existing opcodes without
implementing a complete future fork.

The optional ERC-2470 singleton factory is deployed application infrastructure,
not part of this consensus-facing scope. EIP-4895 credits are native balance
changes; EIP-7685 transports requests; neither is a deployed contract definition.
Precompile behavior is already defined by EELS and is not duplicated here.

At the checked source pins, EIP-8483 PQ registration addresses were TBD;
EIP-8450 defined a CL registry rather than an EL predeploy. EIP-8357 and EIP-7804
candidate addresses had empty code at this block; EIP-8148's address was TBD.
These are not included as deployed bytecode contracts. The requested PQ exit
reference is separately labelled experimental, without an allocated address.

Scope is comprehensive within the enumerated protocol-contract inventory and
its snapshot, not every Ethereum contract or every future/unmerged proposal.
Current status can change after the recorded block.
