from typing import Literal

from smda.common.FunctionCandidate import FunctionCandidate as _CommonFunctionCandidate

from .definitions import INSTRUCTION_SIZE, MFLR_R0, isGlobalEntry, opensStackFrame


class FunctionCandidate(_CommonFunctionCandidate):
    BYTE_WINDOW_SIZE = 2 * INSTRUCTION_SIZE

    def __init__(self, binary_info, addr):
        super().__init__(binary_info, addr)
        self.byteorder: Literal["little", "big"] = "little" if binary_info.architecture == "ppcle" else "big"

    def hasCommonFunctionStart(self):
        if len(self.bytes) < 2 * INSTRUCTION_SIZE:
            return False
        first, second = (
            int.from_bytes(self.bytes[offset : offset + INSTRUCTION_SIZE], self.byteorder)
            for offset in (0, INSTRUCTION_SIZE)
        )
        return first == MFLR_R0 or opensStackFrame(first) or isGlobalEntry(first, second)

    def getFunctionStartScore(self):
        # 0, as on AArch64 and MIPS: shrink-wrapped functions open their frame mid-body, and a
        # score for that would put those words ahead of the call targets in the queue
        if self.function_start_score is None:
            self.function_start_score = 0
        return self.function_start_score
