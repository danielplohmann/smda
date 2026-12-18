"""Per-function analysis state for the MIPS backend."""

from smda.common.FunctionAnalysisState import FunctionAnalysisState as _CommonFunctionAnalysisState

from .definitions import CALL_MNEMONICS


class FunctionAnalysisState(_CommonFunctionAnalysisState):
    # A branch takes effect behind its delay slot, so the backend books every jump edge on the
    # delay slot instruction: it is the last one of its block, which is where getBlocks() and
    # the block refs look for the way out. A call's edge stays on the call.
    CALL_MNEMONICS = CALL_MNEMONICS

    def __init__(self, start_addr, disassembly):
        super().__init__(start_addr, disassembly)
        # register -> constant, for the block being decoded (see dataflow.trackConstants)
        self.consts = {}
        # the function's gp, once its entry has set it up or the image has named one
        self.gp = None
        # [jr address, register, instructions decoded at the last try] of the jumps through
        # a register that did not resolve (see MipsBackend.resumeAnalysis)
        self.open_jumps = []
        # the calls that never return: the code behind one is decoded, and leads nowhere
        self.dead_calls = set()
        # where the function ends when run into: behind the argument area such a call leaves
        self.cut_at = None
        # resolved `jr` -> (register, the ways there that have been asked for a table of their own)
        self.shared_jumps = {}
        # the table readings a dispatch of this function has been resolved from (see dataflow)
        self.dispatched = set()
        # (callee, register) -> whether a call of it leaves the register alone (see dataflow)
        self.callee_keeps = {}
        # (last address, gp or None) of the gp setup being decoded (see dataflow.trackConstants)
        self.gp_setup = None
        # (address, FLOW_* kind, payload) of the last branch, waiting for its delay slot
        self.flow = None
        # whether the function keeps a frame pointer, and so may move sp anywhere in its body
        self.frame_pointer = False
        # steps the backward walks of this function have taken (see dataflow._FUNCTION_STEPS)
        self.slice_steps = 0
        # and the walks from a jump that dispatches share, one way in at a time
        self.via_steps = 0
        # the unbounded tables a dispatch of this function was walked to the end for (see dataflow)
        self.open_tables = set()
        # register or sp slot -> the constant the function keeps there, or None (see dataflow)
        self.kept = {}

    def addUnreferencedBlock(self, block_start):
        # decoded behind everything the entry reaches: a landing pad reloads the gp that the
        # prologue saved, and calls through it
        self.jump_targets.add(block_start)
        if block_start not in self.processed_blocks and block_start not in self._queued_blocks:
            self._queued_blocks.add(block_start)
            self.block_queue.insert(0, block_start)

    @staticmethod
    def endsBlock(instruction, refs_from):
        # nothing follows the delay slot of a return or of a jump out of the function
        del instruction
        return not refs_from
