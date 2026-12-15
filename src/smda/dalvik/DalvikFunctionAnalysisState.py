import logging

from smda.common.BytecodeFunctionAnalysisState import BytecodeFunctionAnalysisState

LOGGER = logging.getLogger(__name__)

# Dalvik-specific lists for block derivation
# Any invoke-* is a call
CALL_INS = frozenset(
    [
        "invoke-virtual",
        "invoke-super",
        "invoke-direct",
        "invoke-static",
        "invoke-interface",
        "invoke-virtual/range",
        "invoke-super/range",
        "invoke-direct/range",
        "invoke-static/range",
        "invoke-interface/range",
        "invoke-polymorphic",
        "invoke-polymorphic/range",
        "invoke-custom",
        "invoke-custom/range",
    ]
)
# Any return-* or throw is an end instruction
END_INS = frozenset(["return-void", "return", "return-wide", "return-object", "throw"])


class DalvikFunctionAnalysisState(BytecodeFunctionAnalysisState):
    CALL_MNEMONICS = CALL_INS
    END_MNEMONICS = END_INS

    def __init__(self, start_addr, disassembly):
        super().__init__(start_addr, disassembly, start_addr)
        self._queued_blocks = {start_addr}
        self.metadata = {}
        self.decode_error_count = 0
        self.is_partial = False

    def chooseNextBlock(self):
        self.is_block_ending_instruction = False
        while self.block_queue:
            candidate = self.block_queue.pop()
            self._queued_blocks.discard(candidate)
            if candidate not in self.processed_blocks:
                self.block_start = candidate
                self.processed_blocks.add(candidate)
                return self.block_start
        self.block_start = None
        return self.block_start

    def addBlockToQueue(self, block_start):
        self.block_starts.add(block_start)
        if block_start not in self.processed_blocks and block_start not in self._queued_blocks:
            self._queued_blocks.add(block_start)
            self.block_queue.append(block_start)

    def addBlockStart(self, block_start):
        self.block_starts.add(block_start)

    def endBlock(self):
        if self.current_block:
            self.num_blocks_analyzed += 1
        self.current_block = []

    def addInstruction(self, i_address, i_size, i_mnemonic, i_op_str, i_bytes):
        ins = (i_address, i_size, i_mnemonic, i_op_str, i_bytes)
        self.instructions.append(ins)
        self.instruction_start_bytes.add(i_address)
        self.current_block.append(ins)
        self.processed_bytes.update(range(i_address, i_address + i_size))
        if self.is_next_instruction_reachable:
            self.addCodeRef(i_address, i_address + i_size)

    def backtrackInstructions(self, addr_from, num_instructions):
        backtracked = []
        for instruction in sorted(self.instructions, key=lambda x: x[0]):
            if instruction[0] >= addr_from:
                break
            backtracked.append(instruction)
        return backtracked[-num_instructions:]

    def _finalizeRegularAnalysis(self):
        if self.is_partial:
            self.metadata["partial_disassembly"] = True
            self.metadata["decode_error_count"] = self.decode_error_count

        self.disassembly.function_metadata[self.start_addr] = self.metadata
        self._bookFunction()

    def finalizeAnalysis(self, as_gap=False):
        if as_gap:
            LOGGER.debug(
                "0x%08x had sanity state: %s (%d ins, blocks: %d)",
                self.start_addr,
                self.is_sanely_ending,
                len(self.instructions),
                self.num_blocks_analyzed,
            )
        if as_gap and not self.is_sanely_ending:
            if (
                len(self.instructions) == 1
                and self.instructions[0][2].startswith("goto")
                or self.num_blocks_analyzed == 1
                and (self.instructions[-1][2].startswith("goto") or self.instructions[-1][2].startswith("invoke-"))
            ):
                pass
            else:
                return False
        if self.instructions:
            self.num_blocks_analyzed = len(self.getBlocks())
        if self.num_blocks_analyzed:
            self._finalizeRegularAnalysis()
        return True

    def revertAnalysis(self):
        self.disassembly.function_borders.pop(self.start_addr, None)
        self.disassembly.function_symbols.pop(self.start_addr, None)
        self.disassembly.function_metadata.pop(self.start_addr, None)
        self.disassembly.recursive_functions.discard(self.start_addr)
        self.disassembly.leaf_functions.discard(self.start_addr)
        self.disassembly.thunk_functions.discard(self.start_addr)
        for ins in self.instructions:
            self.disassembly.instructions.pop(ins[0], None)
            for byte in range(ins[1]):
                self.disassembly.ins2fn.pop(ins[0] + byte, None)
        for addr_from, dests in self.code_refs_from.items():
            for addr_to in dests:
                self.disassembly.removeCodeRefs(addr_from, addr_to)
        for dref in self.data_refs:
            self.disassembly.removeDataRefs(dref[0], dref[1])
        self.disassembly.functions.pop(self.start_addr, None)

    def hasUnprocessedBlocks(self):
        # addBlockToQueue() never queues a processed block and chooseNextBlock() moves each
        # pop straight into processed_blocks, so the two sets are always disjoint
        return bool(self._queued_blocks)

    def isProcessed(self, addr):
        return addr in self.processed_bytes

    def isBlockEndingInstruction(self):
        return self.is_block_ending_instruction

    def isFirstInstruction(self):
        return len(self.instructions) == 0

    def setBlockEndingInstruction(self, is_ending):
        self.is_block_ending_instruction = is_ending

    def setSanelyEnding(self, is_sanely_ending):
        self.is_sanely_ending = is_sanely_ending

    def addCollision(self, colliding_address):
        self.has_collision = True
        self.colliding_addresses.add(colliding_address)

    def setRecursion(self, is_recursive):
        self.is_recursive = is_recursive

    def setThunkCall(self, is_thunk_call):
        self.is_thunk_call = is_thunk_call

    def setLeaf(self, is_leaf):
        self.is_leaf_function = is_leaf
