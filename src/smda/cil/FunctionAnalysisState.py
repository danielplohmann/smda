from smda.common.BytecodeFunctionAnalysisState import BytecodeFunctionAnalysisState

CALL_INS = frozenset(["call", "calli", "callvirt"])
END_INS = frozenset(["ret", "throw", "rethrow", "endfinally", "endfilter"])


class FunctionAnalysisState(BytecodeFunctionAnalysisState):
    CALL_MNEMONICS = CALL_INS
    END_MNEMONICS = END_INS

    def __init__(self, start_addr, code_start_addr, disassembly):
        super().__init__(start_addr, disassembly, code_start_addr)
        self.code_start_addr = code_start_addr
        self.prev_opcode = ""

    def finalizeAnalysis(self, as_gap=False):
        self._bookFunction()
        return True
