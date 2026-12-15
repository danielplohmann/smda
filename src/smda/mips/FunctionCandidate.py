from typing import Literal

from smda.common.FunctionCandidate import FunctionCandidate as _CommonFunctionCandidate

from .definitions import INSTRUCTION_SIZE, isGpSetupHead, opensStackFrame


class FunctionCandidate(_CommonFunctionCandidate):
    BYTE_WINDOW_SIZE = INSTRUCTION_SIZE

    def __init__(self, binary_info, addr):
        super().__init__(binary_info, addr)
        self.byteorder: Literal["little", "big"] = "little" if binary_info.architecture == "mipsel" else "big"

    def hasCommonFunctionStart(self):
        if len(self.bytes) < INSTRUCTION_SIZE:
            return False
        word = int.from_bytes(self.bytes[:INSTRUCTION_SIZE], self.byteorder)
        return opensStackFrame(word) or isGpSetupHead(word)

    def getFunctionStartScore(self):
        # 0, as on AArch64: shrink-wrapped functions open their frame mid-body, and a score
        # for that would put those words ahead of the call targets in the queue
        if self.function_start_score is None:
            self.function_start_score = 0
        return self.function_start_score
