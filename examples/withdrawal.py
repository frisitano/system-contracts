"""Queue and drain one withdrawal using the executable reference."""

from ethereum.forks.prague.state_tracker import (
    BlockState,
    TransactionState,
    set_account,
)
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum.state_mpt import State
from ethereum_types.numeric import U256, Uint

from system_contracts import SYSTEM_ADDRESS, Call, Fork, execute
from system_contracts.forks.prague.withdrawals import ADDRESS

state = TransactionState(BlockState(State()))
user = Address(b"\x12" * 20)
for address in (user, ADDRESS):
    set_account(state, address, Account(Uint(1), U256(100), EMPTY_CODE_HASH))

payload = b"\xab" * 48 + (32_000_000_000).to_bytes(8, "big")
admission = execute(
    state, Fork.PRAGUE, Call(ADDRESS, user, payload, value=U256(1))
)
assert admission.error is None
assert len(admission.logs) == 1
result = execute(state, Fork.PRAGUE, Call(ADDRESS, SYSTEM_ADDRESS))
assert result.error is None
assert len(result.output) == 76
print(result.output.hex())
