"""Per-function analysis state for the AArch64 backend.

The recursive traversal, block reconstruction and result book-keeping live in
the architecture-neutral base under :mod:`smda.common`; this subclass only
supplies the AArch64 basic-block boundary mnemonic sets.
"""

from smda.common.FunctionAnalysisState import FunctionAnalysisState as _CommonFunctionAnalysisState

from .definitions import BLOCK_CALL_MNEMONICS, BLOCK_END_MNEMONICS


class FunctionAnalysisState(_CommonFunctionAnalysisState):
    # getBlocks() consults these to decide block boundaries: bl/blr must not split
    # a block, ret/brk/hlt/udf must end one.
    CALL_MNEMONICS = BLOCK_CALL_MNEMONICS
    END_MNEMONICS = BLOCK_END_MNEMONICS

    def __init__(self, start_addr, disassembly):
        super().__init__(start_addr, disassembly)
        # address -> detailed capstone instruction. The context of one register call or
        # jump table overlaps the next one's, and the bytes at an address do not change.
        self.detailed_instructions = {}
        # the last register call's (context, constants before each instruction, final constants)
        self.constants_trace = None
        # indirect jumps nothing resolved yet, asked again once the rest of the function is decoded
        self.deferred_dispatches = []

    def dropAnalysisCaches(self):
        self.detailed_instructions = {}
        self.constants_trace = None
