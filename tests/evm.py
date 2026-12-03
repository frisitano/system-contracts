"""Execute the pinned canonical bytecode through the actual EELS EVM."""

from ethereum.forks.prague.vm.interpreter import process_message_call


def run_bytecode(state, call):
    from .helpers import message_for

    return process_message_call(message_for(state, call))
