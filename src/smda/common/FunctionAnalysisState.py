"""Architecture-neutral per-function analysis state.

Holds the recursive traversal's block queue, decoded instructions, code/data
references and block reconstruction (:meth:`getBlocks`) shared by every native
backend. Subclasses only set the two mnemonic class attributes that drive
basic-block boundary decisions.
"""

import logging
import sys
from operator import itemgetter

from smda.DisassemblyResult import rangeBooker

LOGGER = logging.getLogger(__name__)

# one shared (mnemonic, size) tuple per distinct pair, so the per-address map of a large image
# holds references instead of millions of equal tuples; bounded by the instruction set
_INSTRUCTION_SHAPES = {}


def _popsOddByteCount(instruction):
    """Whether an x86 `ret imm16` releases an odd number of bytes, which only data decodes to."""
    if instruction[2].split(" ")[-1] not in ("ret", "retn") or not instruction[3][:1].isdigit():
        return False
    try:
        # capstone writes immediates below 10 in decimal
        return int(instruction[3], 0) % 2 == 1
    except ValueError:
        return False


class FunctionAnalysisState:
    # Mnemonic sets consulted by getBlocks() for basic-block boundary decisions.
    # Subclasses (smda.intel / smda.aarch64) set these to their architecture's
    # call and block-ending mnemonics. Calls must NOT terminate a block;
    # ret/trap instructions must.
    CALL_MNEMONICS = frozenset()
    END_MNEMONICS = frozenset()
    #: optional ``(instruction, refs_from) -> bool`` for block ends a mnemonic cannot name
    endsBlock = None

    def __init__(self, start_addr, disassembly):
        self.start_addr = start_addr
        self.disassembly = disassembly
        # (declared routine starts, end of the own unwind record), set by the x86 backend
        self.declared_watch = None
        self.block_queue = [start_addr]
        self._queued_blocks = {start_addr}
        self.current_block = []
        self.blocks = []
        self.num_blocks_analyzed = 0
        self.instructions = []
        self._instructions_sorted = True
        self.instruction_start_bytes = set()
        self.max_instruction_start = -1
        self.processed_blocks = set()
        self.processed_bytes = set()
        self.jump_targets = set()
        self.jump_refs = set()
        self.call_register_ins = []
        self.call_memreg_ins = []
        self.block_start = 0xFFFFFFFF
        self.data_bytes = set()
        # the part of data_bytes that a switch dispatch reads as its table; decoding stops there
        self.table_bytes = set()
        self.data_refs = set()
        self.code_refs_from = {}
        self.code_refs_to = {}
        # every address code_refs_to has held more than one source for, so getBlocks() need not
        # scan the whole map for them
        self._multi_sourced = set()
        self.suspicious_ins_count = 0
        self.is_jmp = False
        self.is_next_instruction_reachable = True
        self.is_block_ending_instruction = False
        self.is_sanely_ending = False
        self.has_collision = False
        self.colliding_addresses = set()
        # functions undone so this one decodes them as its body, analyzed again if it fails
        self.absorbed_functions = []
        # set a flag that this tailcall has already been resolved so it does not have to be reanalyzed several times
        self.is_tailcall_function = False
        self.is_leaf_function = True
        self.is_recursive = False
        self.is_thunk_call = False
        self.label = ""

    def dropAnalysisCaches(self):
        """Let go of the decodes the analyzers kept while the function was being worked on.

        The tail call pass holds every finished state until the end of the analysis.
        """

    def chooseNextBlock(self):
        self.is_block_ending_instruction = False
        # is_jmp is a one-instruction latch, consumed by the addInstruction of the branch
        # that set it; a block left without booking that instruction must not carry it out
        self.is_jmp = False
        self.block_start = self.block_queue.pop()
        self._queued_blocks.discard(self.block_start)
        self.processed_blocks.add(self.block_start)
        return self.block_start

    def addUnreferencedBlock(self, block_start):
        """Queue a block that no edge inside the function leads to (an SEH handler the
        runtime enters) and keep it a block start of its own."""
        self.jump_targets.add(block_start)
        self.addBlockToQueue(block_start)

    def addBlockToQueue(self, block_start):
        if block_start not in self.processed_blocks and block_start not in self._queued_blocks:
            self._queued_blocks.add(block_start)
            self.block_queue.append(block_start)

    def endBlock(self):
        self.is_jmp = False
        if self.current_block:
            self.num_blocks_analyzed += 1
            # self.blocks.append(self.current_block)
        self.current_block = []

    def addInstruction(self, i_address, i_size, i_mnemonic, i_op_str, i_bytes):
        # a few hundred distinct mnemonics spread over millions of instructions in a large image
        ins = (i_address, i_size, sys.intern(i_mnemonic), i_op_str, i_bytes)
        self.instructions.append(ins)
        self._instructions_sorted = False
        self.instruction_start_bytes.add(i_address)
        if i_address > self.max_instruction_start:
            self.max_instruction_start = i_address
        self.current_block.append(ins)
        i_end = i_address + i_size
        self.processed_bytes.update(range(i_address, i_end))
        if self.is_next_instruction_reachable:
            # addCodeRef(i_address, i_end, self.is_jmp), written out: once per instruction.
            # A change to addCodeRef() has to be made here as well.
            code_refs_from = self.code_refs_from
            dests = code_refs_from.get(i_address)
            if dests is None:
                code_refs_from[i_address] = {i_end}
            else:
                dests.add(i_end)
            code_refs_to = self.code_refs_to
            srcs = code_refs_to.get(i_end)
            if srcs is None:
                code_refs_to[i_end] = {i_address}
            else:
                srcs.add(i_address)
                if len(srcs) > 1:
                    self._multi_sourced.add(i_end)
            if self.is_jmp:
                self.jump_refs.add((i_address, i_end))
                self.jump_targets.add(i_end)
        self.is_jmp = False

    @property
    def code_refs(self):
        return {(addr_from, addr_to) for addr_from, dests in self.code_refs_from.items() for addr_to in dests}

    @code_refs.setter
    def code_refs(self, value):
        self.code_refs_from = {}
        self.code_refs_to = {}
        if not value:
            return
        for addr_from, addr_to in value:
            self.code_refs_from.setdefault(addr_from, set()).add(addr_to)
            self.code_refs_to.setdefault(addr_to, set()).add(addr_from)
        self._multi_sourced = {addr for addr, sources in self.code_refs_to.items() if len(sources) > 1}

    def addCodeRef(self, addr_from, addr_to, by_jump=False):
        # addInstruction() carries its own copy of this for the fall-through ref; keep the two alike
        code_refs_from = self.code_refs_from
        dests = code_refs_from.get(addr_from)
        if dests is None:
            code_refs_from[addr_from] = {addr_to}
        else:
            dests.add(addr_to)
        code_refs_to = self.code_refs_to
        srcs = code_refs_to.get(addr_to)
        if srcs is None:
            code_refs_to[addr_to] = {addr_from}
        else:
            srcs.add(addr_from)
            if len(srcs) > 1:
                self._multi_sourced.add(addr_to)
        if by_jump:
            self.is_jmp = True
            self.jump_refs.add((addr_from, addr_to))
            self.jump_targets.add(addr_to)

    def removeCodeRef(self, addr_from, addr_to):
        dests = self.code_refs_from.get(addr_from)
        if dests is not None and addr_to in dests:
            dests.remove(addr_to)
        srcs = self.code_refs_to.get(addr_to)
        if srcs is not None and addr_from in srcs:
            srcs.remove(addr_from)
        if (addr_from, addr_to) in self.jump_refs:
            self.jump_refs.remove((addr_from, addr_to))
            if not any(to == addr_to for _, to in self.jump_refs):
                self.jump_targets.discard(addr_to)

    def addDataRef(self, addr_from, addr_to, size=1, is_table=False):
        self.data_refs.add((addr_from, addr_to))
        self.data_bytes.update(range(addr_to, addr_to + size))
        if is_table:
            self.table_bytes.update(range(addr_to, addr_to + size))

    def backtrackInstructions(self, addr_from, num_instructions):
        if not self._instructions_sorted:
            self.instructions.sort(key=itemgetter(0))
            self._instructions_sorted = True
        # Binary search for the first instruction with address >= addr_from
        low = 0
        high = len(self.instructions)
        while low < high:
            mid = (low + high) // 2
            if self.instructions[mid][0] < addr_from:
                low = mid + 1
            else:
                high = mid
        return self.instructions[max(0, low - num_instructions) : low]

    def identifyCallConflicts(self, all_refs):
        conflicts = {}
        non_instruction_start_bytes = self.processed_bytes.difference(self.instruction_start_bytes)
        # iterate this function's processed bytes (bounded by the function size)
        # instead of rebuilding a set from the whole-binary all_refs on every call;
        # same conflict set, but avoids an O(total_refs) copy per analyzed function.
        for candidate_source_ref in non_instruction_start_bytes:
            if candidate_source_ref not in all_refs:
                continue
            candidate = all_refs[candidate_source_ref]
            if candidate not in conflicts:
                conflicts[candidate] = []
            conflicts[candidate].append(candidate_source_ref)
        return conflicts

    def _finalizeRegularAnalysis(self):
        self.disassembly.function_symbols[self.start_addr] = self.label
        instructions_map = self.disassembly.instructions
        shapes = _INSTRUCTION_SHAPES
        book_run = rangeBooker(self.disassembly.ins2fn)
        start_addr = self.start_addr
        instructions = self.instructions
        fn_min = instructions[0][0]
        fn_max = fn_min + instructions[0][1]
        # instructions arrive in decode order, so the bytes of a block are one run; each run
        # is booked in one step, in the order its bytes would have been booked one by one
        run_start = run_end = fn_min
        # this loop must stay ahead of getBlocks() below, which sorts self.instructions
        for ins in instructions:
            ins_addr = ins[0]
            ins_end = ins_addr + ins[1]
            if ins_addr < fn_min:
                fn_min = ins_addr
            if ins_end > fn_max:
                fn_max = ins_end
            shape = (ins[2], ins[1])
            instructions_map[ins_addr] = shapes.setdefault(shape, shape)
            if ins_addr == run_end:
                run_end = ins_end
            else:
                book_run(run_start, run_end, start_addr)
                run_start = ins_addr
                run_end = ins_end
        book_run(run_start, run_end, start_addr)
        self.disassembly.function_borders[start_addr] = (fn_min, fn_max)
        self.disassembly.data_map.update(self.data_bytes)
        blocks = self.getBlocks()
        self.disassembly.functions[self.start_addr] = blocks
        if sum(map(len, blocks)) != len(instructions):
            self._releaseUnblockedInstructions(blocks)
        self.disassembly.mergeCodeRefs(self.code_refs_from)
        for dref in self.data_refs:
            self.disassembly.addDataRefs(dref[0], dref[1])
        if self.is_recursive:
            self.disassembly.recursive_functions.add(self.start_addr)
        if self.is_leaf_function:
            self.disassembly.leaf_functions.add(self.start_addr)
        if self.is_thunk_call:
            self.disassembly.thunk_functions.add(self.start_addr)

    def _releaseUnblockedInstructions(self, blocks):
        """Give back the instructions decoded here that no block of the function holds.

        Block derivation only walks from the entry and the jump targets, so code reached by a
        path it does not follow (a fall-through it cut) stays out of every block. Left booked,
        those bytes belong to no function yet keep every other analysis from claiming them.
        """
        in_blocks = {instruction[0] for block in blocks for instruction in block}
        ins2fn = self.disassembly.ins2fn
        instructions_map = self.disassembly.instructions
        for address, size, *_rest in self.instructions:
            if address in in_blocks:
                continue
            instructions_map.pop(address, None)
            for byte in range(address, address + size):
                if ins2fn.get(byte) == self.start_addr:
                    del ins2fn[byte]

    def finalizeAnalysis(self, as_gap=False):
        if as_gap:
            LOGGER.debug(
                "0x%08x had sanity state: %s (%d ins, blocks: %d)",
                self.start_addr,
                self.is_sanely_ending,
                len(self.instructions),
                self.num_blocks_analyzed,
            )
            # for instruction in sorted(self.instructions):
            #    print("0x%08x: %s %s" % (instruction[0], instruction[2], instruction[3]))
        if as_gap and any(_popsOddByteCount(instruction) for instruction in self.instructions):
            # `ret 0x4d` is no return a compiler emits: arguments come off the stack in words
            return False
        if (
            as_gap
            and self.num_blocks_analyzed == 1
            and len(self.instructions) <= 3
            and self.instructions
            and self.instructions[-1][2] == "int3"
            and self.instructions[0][2] != "int3"
            and not any(ins[2] == "call" for ins in self.instructions)
        ):
            # the dead instruction MSVC leaves behind a call that does not return, then the
            # int3 fill: code no function runs, not one of its own
            return False
        if (
            as_gap
            and self.instructions
            and len(self.instructions) <= 3
            and self.instructions[0][2] == "add"
            and self.instructions[0][3].startswith(("rsp, ", "esp, "))
        ):
            # the epilogue behind a call taken not to return: no function opens by releasing
            # a frame it never built
            return False
        if as_gap and not self.is_sanely_ending:
            # capstone prepends mandatory prefixes (bnd/rep/lock/...) to the mnemonic string
            if len(self.instructions) == 1 and self.instructions[0][2].split(" ")[-1] == "jmp":
                byte = self.disassembly.getByte(self.instructions[0][0])
                if isinstance(byte, int):
                    byte = chr(byte)
                if byte == "\xeb":
                    return False
                # sane case, stub found that just jumps to a referenced function
            elif self.num_blocks_analyzed == 1 and self.instructions[-1][2].split(" ")[-1] in [
                "jmp",
                "call",
            ]:
                # similar case to the one above, mostly stubs with tailcalls to a function or shared tail block.
                pass
            else:
                return False
        # in case we have a successful analysis, forward results to disassembly
        if self.num_blocks_analyzed:
            if self.start_addr not in self.instruction_start_bytes:
                # analyzeFunction declines to book an instruction whose address is already
                # claimed as data, so a candidate landing inside a datum can reach here with
                # blocks decoded from a branch target but nothing at its own entry. Recording
                # that as a function yields one whose offset is not the start of any of its
                # blocks, and whose borders and ins2fn describe a different range entirely.
                return False
            self._finalizeRegularAnalysis()
        return True

    def revertAnalysis(self):
        """
        Remove the analysis results from the disassembly
        """
        self.disassembly.function_borders.pop(self.start_addr, None)
        self.disassembly.function_symbols.pop(self.start_addr, None)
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

    def getBlocks(self):
        """
        block derivation strategy:
        walk over all potential block starts, which are the start_addr + all "jump" targets (i.e. CFG redirection targets)
        then, for consecutive instructions, break if
        * they have more than 1 outgoing edge
        * the following instruction has more than 1 incoming edge
        """
        if self.blocks:
            return self.blocks
        if not self._instructions_sorted:
            self.instructions.sort(key=itemgetter(0))
            self._instructions_sorted = True
        instructions = self.instructions
        last_index = len(instructions) - 1
        code_refs_from = self.code_refs_from
        code_refs_to = self.code_refs_to
        colliding_addresses = self.colliding_addresses
        call_mnemonics = self.CALL_MNEMONICS
        end_mnemonics = self.END_MNEMONICS
        ends_block = self.endsBlock
        ins = {i[0]: ind for ind, i in enumerate(instructions)}
        potential_starts = {self.start_addr}
        potential_starts.update(self.jump_targets)
        # the walk below breaks a block in front of an instruction with more than one inbound
        # ref; one that no jump targets (fall-through plus a call into the function's own code)
        # still opens the block after the break, or the rest of the run is lost
        potential_starts.update(
            [addr for addr in self._multi_sourced if addr in ins and len(code_refs_to.get(addr, ())) > 1]
        )
        blocks = []
        for start in sorted(potential_starts):
            if start not in ins:
                continue
            block = []
            for i in range(ins[start], last_index + 1):
                current = instructions[i]
                current_mnemonic = current[2]
                if " " in current_mnemonic:
                    current_mnemonic = current_mnemonic.rpartition(" ")[2]
                block.append(current)
                current_addr = current[0]
                is_last = i == last_index
                next_ins_addr = -1 if is_last else instructions[i + 1][0]
                # if one code reference is to another address than the next
                refs_from = code_refs_from.get(current_addr)
                if refs_from is not None:
                    num_refs_from = len(refs_from)
                    if (
                        current_mnemonic not in call_mnemonics
                        and not is_last
                        and (num_refs_from > 1 or (num_refs_from == 1 and next_ins_addr not in refs_from))
                    ):
                        break
                    # if we can reach a colliding address from here, the block is broken and should end.
                    if colliding_addresses:
                        reachable_collisions = refs_from.intersection(colliding_addresses)
                        next_addr = current_addr + current[1]
                        is_next_addr = next_addr in reachable_collisions
                        if reachable_collisions and is_next_addr:
                            # we should remove the from/to code references for this collision as there should be no non CFG instruction references between instructions of different functions
                            self.removeCodeRef(current_addr, next_addr)
                            break
                # a start opens its own block also when nothing in the function refers to it (a
                # landing pad behind a call that does not return)
                if not is_last and (
                    next_ins_addr in potential_starts
                    or (next_ins_addr in code_refs_to and len(code_refs_to[next_ins_addr]) > 1)
                ):
                    break
                if current_mnemonic in end_mnemonics:
                    break
                if ends_block is not None and ends_block(current, refs_from):
                    break
                # a block does not reach across a gap; the run goes on in one of its own
                if not is_last and next_ins_addr != current_addr + current[1]:
                    blocks.append(block)
                    block = []
            if block:
                blocks.append(block)
        self.blocks = blocks
        return self.blocks

    def hasUnprocessedBlocks(self):
        # chooseNextBlock() moves every pop straight into processed_blocks and
        # addBlockToQueue() refuses processed blocks, so the two sets stay disjoint
        return bool(self._queued_blocks)

    def isQueued(self, addr):
        return addr in self._queued_blocks

    def isProcessed(self, addr):
        return addr in self.processed_bytes

    def isProcessedFunction(self):
        return self.start_addr in self.disassembly.code_map

    def isNextInstructionReachable(self):
        return self.is_next_instruction_reachable

    def setNextInstructionReachable(self, is_reachable):
        self.is_next_instruction_reachable = is_reachable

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

    def __str__(self):
        result = "0x{:x} | current: 0x{:x} | blocks: {} | queue: {} | processed: {} | crefs: {} | drefs: {} | suspicious: {} | ending: {}".format(
            self.start_addr,
            self.block_start,
            len(self.getBlocks()),
            ",".join([f"0x{b:x}" for b in sorted(self.block_queue)]),
            ",".join([f"0x{b:x}" for b in sorted(self.processed_blocks)]),
            sum(len(dests) for dests in self.code_refs_from.values()),
            len(self.data_refs),
            self.suspicious_ins_count,
            self.is_sanely_ending,
        )
        return result
