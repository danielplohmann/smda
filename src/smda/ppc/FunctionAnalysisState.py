"""Per-function analysis state for the PowerPC backend."""

from bisect import insort
from operator import itemgetter

from smda.common.FunctionAnalysisState import FunctionAnalysisState as _CommonFunctionAnalysisState

from .definitions import CALL_MNEMONICS, CONDITIONAL_REGISTER_BRANCHES, END_MNEMONICS

# instructions decoded in front of the others since the last backward walk, up to which they are
# inserted one by one
_LATE = 64


class FunctionAnalysisState(_CommonFunctionAnalysisState):
    CALL_MNEMONICS = CALL_MNEMONICS
    END_MNEMONICS = END_MNEMONICS

    def __init__(self, start_addr, disassembly):
        super().__init__(start_addr, disassembly)
        # how many of the instructions, from the front, are known to be in order
        self._ordered = 0
        # register -> constant, for the block being decoded (see PpcBackend._track)
        self.consts = {}
        # (address, whether its callee never returns) of the call just decoded
        self.pending_call = None
        # whether the function keeps a frame pointer in r31 (`mr r31, r1`)
        self.frame_pointer = False
        # indirect jumps nothing resolved yet, asked again once the rest of the function is decoded
        self.deferred_dispatches = []
        # what r30 holds in the function's body, once a walk back from a call stub has found it
        self.got_pointer = None
        # how many writes of r30 were decoded when that was last tried
        self.got_writers_seen = -1
        # (address, target) of the branches to call stubs that needed it before that
        self.open_stub_calls = []
        # callee-saved register -> the (address, size) of the instructions writing it
        self.register_writers = {}
        # what the backward walks of this function have cost (see SliceEvaluator._BUDGET)
        self.slice_cost = 0

    @staticmethod
    def endsBlock(instruction, refs_from):
        # `beqlr` and its kin: a return taken or not, with nothing else to tell a block end by
        del refs_from
        return instruction[2] in CONDITIONAL_REGISTER_BRANCHES

    def addInstruction(self, i_address, i_size, i_mnemonic, i_op_str, i_bytes):
        # decoded upwards the list stays in order; what lands in front waits for the next walk
        behind = self._instructions_sorted and i_address > self.max_instruction_start
        super().addInstruction(i_address, i_size, i_mnemonic, i_op_str, i_bytes)
        if behind:
            self._ordered = len(self.instructions)
        self._instructions_sorted = behind

    def backtrackInstructions(self, addr_from, num_instructions):
        # a backward walk wants the list in order: a few late ones are put in place, not all sorted
        instructions = self.instructions
        if not self._instructions_sorted and 0 < len(instructions) - self._ordered <= _LATE:
            late = instructions[self._ordered :]
            del instructions[self._ordered :]
            for instruction in late:
                insort(instructions, instruction, key=itemgetter(0))
            self._instructions_sorted = True
        found = super().backtrackInstructions(addr_from, num_instructions)
        self._ordered = len(instructions)
        return found
