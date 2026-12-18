from capstone import CS_ARCH_PPC, CS_MODE_32, CS_MODE_64, CS_MODE_BIG_ENDIAN, CS_MODE_LITTLE_ENDIAN, Cs

from smda.common.arch.ArchBackend import ArchBackend
from smda.common.noreturn import is_noreturn_api

from .analyzers import PpcIndirectCallAnalyzer, PpcJumpTableAnalyzer, PpcTfIdf
from .definitions import (
    BCTR,
    CALL_CLOBBERED,
    CALLEE_SAVED,
    FLOW_CALL,
    FLOW_CALL_REG,
    FLOW_COND,
    FLOW_COND_CALL,
    FLOW_COND_JUMP_REG,
    FLOW_COND_RETURN,
    FLOW_END,
    FLOW_JUMP,
    FLOW_JUMP_REG,
    FLOW_RETURN,
    INSTRUCTION_SIZE,
    MFLR_R0,
    MR_R31_R1,
    MTLR_R0,
    NOP,
    REG_CTR,
    REG_GOT,
    REG_LR,
    REG_TOC,
    SC,
    closesStackFrame,
    directTarget,
    flowOf,
    getPcSkip,
    isExitSyscall,
    isRestoreRoutine,
    isSaveRoutine,
    linksThroughLr,
    opensStackFrame,
    ra_field,
    rt_field,
    signed16,
    writtenRegisters,
)
from .FunctionAnalysisState import FunctionAnalysisState
from .FunctionCandidateManager import FunctionCandidateManager

# opcode -> bytes read or written, of the loads and stores off a base register and a displacement
_BASED_ACCESSES = {32: 4, 34: 1, 36: 4, 38: 1, 40: 2, 42: 2, 44: 2, 48: 4, 50: 8, 52: 4, 54: 8, 58: 8, 62: 8}
# how far in front of a jump the frame is looked for being taken down
_TEARDOWN_WINDOW = 8
# a function of no more instructions than this that ends in a jump through an import's slot is its stub
_MAX_STUB = 6
# the instructions a linker-made call stub is made of
_STUB_LENGTH = 8
_CMPLDI_R2_0 = 0x28220000
_BNECTR = 0x4CE20420
# what a stub opens with: `std r2, n(r1)`, `lis r11` / `addis r11, r30`, `lwz r11, n(r30)`,
# `addis r11|r12, r2`, `ld r12, n(r2)`
# instructions from one write of r30 to the next while the address in it is put together
_GOT_SETUP = 16
# writes of r30 in a function up to which it is looked at as the table pointer
_GOT_WRITERS = 64
_STUB_HEADS = frozenset((0xF841, 0x3D60, 0x3D7E, 0x817E, 0x3D62, 0x3D82, 0xE982))


class _Decoder:
    """capstone's `disasm_lite`, with the one branch renamed that capstone 5 misreads:
    `bcl 20, 31, .+4`, the way position-independent code reads its own address, comes out of
    it as a `bdnzl`."""

    def __init__(self, capstone):
        self._disasm_lite = capstone.disasm_lite

    def disasm_lite(self, code, address):
        for instruction in self._disasm_lite(code, address):
            if instruction[2] == "bdnzl" and instruction[3] in (
                f"0x{instruction[0] + 4:x}",
                f"0x{instruction[0] + 8:x}",
            ):
                instruction = (*instruction[:2], "bcl", f"20, 31, {instruction[3]}")
            yield instruction


# what stands behind a call that leaves the module: nop, ld r2, 40(r1), ld r2, 24(r1)
_TOC_RELOADS = (NOP, 0xE8410028, 0xE8410018)


class PpcBackend(ArchBackend):
    """PowerPC backend: capstone (CS_ARCH_PPC) setup, PowerPC collaborators and the
    control-flow classifier driving the architecture-agnostic engine.

    Control flow is read off the instruction word (definitions.flowOf). A call or jump through
    the count or link register asks the slice evaluator what the register holds: an import's
    slot for a call stub, a table for a switch. 64-bit images come in two ABIs: ELFv1 names a
    function by a descriptor in `.opd`, ELFv2 gives it a global entry that sets r2 up and a
    local one two instructions on, which calls from the same module go to."""

    max_instruction_size = INSTRUCTION_SIZE
    resumes_decode_windows = True

    def __init__(self, big_endian=True):
        self.big_endian = big_endian
        self.name = "ppc" if big_endian else "ppcle"

    # --- collaborator factories ------------------------------------------
    def createCapstone(self, bitness):
        mode = CS_MODE_64 if bitness == 64 else CS_MODE_32
        return Cs(CS_ARCH_PPC, mode | (CS_MODE_BIG_ENDIAN if self.big_endian else CS_MODE_LITTLE_ENDIAN))

    def createLiteCapstone(self, bitness):
        return _Decoder(self.createCapstone(bitness))

    def createTfIdf(self, bitness):
        return PpcTfIdf(bitness=bitness)

    def createCandidateManager(self, config):
        return FunctionCandidateManager(config)

    def createAnalysisState(self, start_addr, disassembly):
        return FunctionAnalysisState(start_addr, disassembly)

    def createJumpTableAnalyzer(self, disassembler):
        return PpcJumpTableAnalyzer(disassembler)

    def createIndirectCallAnalyzer(self, disassembler):
        return PpcIndirectCallAnalyzer(disassembler)

    def probeBitness(self, disassembly):
        """64 where the image opens more frames with `stdu r1` than with `stwu r1`."""
        binary = disassembly.binary_info.binary
        order = "big" if self.big_endian else "little"
        wide = narrow = 0
        for offset in range(0, len(binary) - 3, INSTRUCTION_SIZE):
            top = int.from_bytes(binary[offset : offset + 4], order) >> 16
            wide += top == 0xF821
            narrow += top == 0x9421
        return 64 if wide > narrow else 32

    # --- helpers ----------------------------------------------------------
    @staticmethod
    def _endFunction(state):
        state.setSanelyEnding(True)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    @staticmethod
    def _cutBefore(d, state, previous_instruction, address):
        """End the function in front of `address`, which is not part of it."""
        if previous_instruction is not None:
            source = previous_instruction[0]
            word = d.wordAt(source)
            if flowOf(word) not in (FLOW_CALL, FLOW_COND_CALL) or directTarget(word, source, d.getBitMask()) != address:
                # running on is not a reference any more, a call to the next word still is one
                state.removeCodeRef(source, address)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)
        state.endBlock()
        state.setSanelyEnding(True)
        return True

    @staticmethod
    def _isKnownFunctionStart(d, addr):
        return addr in d.fc_manager.getFunctionStartCandidates() or addr in d.disassembly.functions

    @classmethod
    def _callFallthroughFunctionStart(cls, d, addr, never_returns):
        """The function entry behind a call that then cannot return, or None."""
        fcm = d.fc_manager
        if never_returns or cls._isKnownFunctionStart(d, addr) or fcm.isUnwindStart(addr):
            return addr
        cursor = addr
        if d.wordAt(cursor) == NOP and d.disassembly.binary_info.bitness == 64:
            # where the linker puts the reload of r2 behind a call that leaves the module
            cursor += INSTRUCTION_SIZE
        word = d.wordAt(cursor)
        if word is None or not word >> 26:
            # no instruction: a traceback table, zero fill, the end of the image
            return cursor
        if word == MFLR_R0 or (
            word >> 16 in (0x9421, 0xF821)
            and opensStackFrame(word)
            and not cls._callsSaveRoutine(d, addr - INSTRUCTION_SIZE)
        ):
            # the link register is of no use behind a call, and a function that calls has
            # its frame already: the next function, set right behind a call that never returns
            return cursor
        behind = fcm.paddingEnd(cursor)
        if behind is None:
            return cursor
        # nops also align a loop inside a function: only an entry behind them ends this one
        if behind != cursor and (cls._isKnownFunctionStart(d, behind) or fcm.opensFunctionAt(behind)):
            return behind
        return None

    @staticmethod
    def _callsSaveRoutine(d, address):
        call = d.wordAt(address)
        return (
            call is not None
            and call >> 26 == 18
            and isSaveRoutine(d.wordAt(directTarget(call, address, d.getBitMask())) or 0)
        )

    @staticmethod
    def importAt(d, slot):
        """(dll, api) of the import a slot the loader fills stands for, or None."""
        if slot is None or not d.active_api_providers:
            return None
        resolved = d.resolveApi(slot, slot)
        return resolved if resolved[0] or resolved[1] else None

    @staticmethod
    def _recordImport(d, address, slot, resolved):
        d._updateApiInformation(address, slot, resolved[0], resolved[1])
        d.disassembly.addImportSlot(slot, resolved[0], resolved[1])
        return is_noreturn_api(resolved[1])

    @staticmethod
    def _gotPointer(d, state):
        """What r30 holds in the body of a function of 32-bit position-independent code, where
        its call stubs find their slots from: what its first writes leave there, up to a
        reload from the frame. None until those are decoded (a landing pad is decoded before
        them)."""
        writers = state.register_writers.get(REG_GOT, ())
        if state.got_pointer is None and len(writers) != state.got_writers_seen:
            # asked again only when r30 has been written since, and not for a function that
            # writes it all the time: r30 is no table pointer there
            state.got_writers_seen = len(writers)
            last = None
            for address in sorted(address for address, _size in writers) if len(writers) <= _GOT_WRITERS else ():
                # the epilogue's reload is not part of it
                if d.wordAt(address) >> 26 in (32, 46) or (
                    last is not None and address - last > _GOT_SETUP * INSTRUCTION_SIZE
                ):
                    break
                last = address
            if last is not None:
                resolved = d.jumptable_analyzer.evaluator.constant(state, last + INSTRUCTION_SIZE, ("r", REG_GOT))
                if resolved is not None and resolved[0] != "api":
                    state.got_pointer = resolved[0]
        return state.got_pointer

    def _stubImport(self, d, state, address, target, got=None):
        """(slot, (dll, api)) if the code at `target`, which the instruction at `address`
        branches to, is a linker-made stub that jumps through an import's slot. `got` is what
        r30 holds where no function state is there to ask."""
        if not d.active_api_providers:
            return None
        head = d.wordAt(target)
        if head is None or head >> 16 not in _STUB_HEADS:
            return None
        fcm = d.fc_manager
        registers = {} if got is None else {REG_GOT: got}
        if fcm.module_toc is not None:
            registers[REG_TOC] = fcm.module_toc
        loaded = {}
        through = None
        for step in range(_STUB_LENGTH):
            word = d.wordAt(target + step * INSTRUCTION_SIZE)
            if word is None:
                return None
            opcode, rt, ra = word >> 26, rt_field(word), ra_field(word)
            if word >> 16 in (0xF841, 0xE841, 0xE96B, 0xE96C) or word == _CMPLDI_R2_0:
                # r2 saved, or r2 and r11 loaded for an ELFv1 callee, whose r2 a shared object's
                # stub tests before it jumps (`cmpldi r2, 0; bnectr+; b` to the resolver)
                continue
            if word in (BCTR, _BNECTR):
                api = self.importAt(d, through)
                if api is None and registers.get(REG_GOT, fcm.module_got) != fcm.module_got:
                    # a stub made for callers that keep _GLOBAL_OFFSET_TABLE_ in r30, whatever
                    # this one holds there
                    return self._stubImport(d, None, address, target, fcm.module_got)
                return (through, api) if api is not None else None
            if opcode == 31 and word & 0xFC1FFFFF == 0x7C0903A6:
                through = loaded.get(rt)
                continue
            if opcode not in (15, 32, 58) or (opcode == 58 and word & 3):
                return None
            if ra == REG_GOT and REG_GOT not in registers and state is not None:
                got = self._gotPointer(d, state)
                if got is None:
                    state.open_stub_calls.append((address, target))
                    return None
                registers[REG_GOT] = got
            if opcode == 15:
                base = registers.get(ra) if ra else 0
                if base is None:
                    return None
                registers[rt] = base + (signed16(word) << 16)
            else:
                if ra not in registers:
                    return None
                loaded[rt] = (registers[ra] + signed16(word)) & d.getBitMask()
        return None

    def _calleeImport(self, d, callee, got):
        """The name of the import `callee` is the slot or the stub of, or None."""
        api = self.importAt(d, callee)
        if api is None:
            stub = self._stubImport(d, None, callee, callee, got)
            api = stub[1] if stub is not None else None
        return api[1] if api is not None else None

    def _track(self, d, state, word, address):
        """Follow the constants a block builds in its registers, and book the addresses among
        them and the ones it loads from or stores to as data references."""
        consts = state.consts
        opcode = word >> 26
        rt, ra = rt_field(word), ra_field(word)
        value = None
        target = rt
        if opcode in (14, 15):
            base = consts.get(ra) if ra else (0 if opcode == 15 else None)
            if base is not None:
                value = base + (signed16(word) << (16 if opcode == 15 else 0))
                if opcode == 14:
                    self._dataRef(d, state, address, value)
        elif opcode == 24:
            target = ra
            if rt in consts:
                value = consts[rt] | (word & 0xFFFF)
                self._dataRef(d, state, address, value)
        elif opcode in _BASED_ACCESSES and ra in consts and (opcode not in (58, 62) or not word & 3):
            slot = (consts[ra] + signed16(word)) & d.getBitMask()
            size = _BASED_ACCESSES[opcode]
            self._dataRef(d, state, address, slot, size)
            if size == d.pointer_size and opcode in (32, 58) and not d.fc_manager.isVariable(slot):
                # an address the loader put there (a TOC or GOT entry)
                value = d.valueAt(slot, size) or d.fc_manager.relativeTarget(slot)
                if value:
                    self._dataRef(d, state, address, value)
        for register in writtenRegisters(word):
            consts.pop(register, None)
            if register in CALLEE_SAVED:
                state.register_writers.setdefault(register, []).append((address, INSTRUCTION_SIZE))
        if value is not None:
            consts[target] = value & d.getBitMask()

    @staticmethod
    def _dataRef(d, state, address, value, size=1):
        value &= d.getBitMask()
        if d.disassembly.isAddrWithinMemoryImage(value) and not d.disassembly.binary_info.isInCodeAreas(value):
            state.addDataRef(address, value, size=size)

    @staticmethod
    def _enterBlock(d, state):
        state.consts = {}
        toc = d.fc_manager.module_toc
        if toc is not None:
            state.consts[REG_TOC] = toc
        state.pending_call = None

    def _afterCall(self, d, state, address, never_returns):
        consts = state.consts
        for register in CALL_CLOBBERED:
            consts.pop(register, None)
        state.pending_call = (address, never_returns)
        following = address + INSTRUCTION_SIZE
        if d.disassembly.binary_info.bitness == 64 and d.wordAt(following) in _TOC_RELOADS:
            following += INSTRUCTION_SIZE
        if not (d.wordAt(following) or 0) >> 26:
            # no instruction behind the call and the reload of r2 that belongs to it (a
            # traceback table, zero fill): it does not return
            self._endFunction(state)

    @staticmethod
    def _absorbsFrameOpening(d, state, target):
        """Whether the function at `target`, which a conditional branch of this one goes to, is
        this one's own body: known by its frame opening alone, behind the entry, with nothing
        calling it. It is undone so its blocks are decoded as this function's."""
        candidate = d.fc_manager.candidates.get(target)
        return (
            target > state.start_addr
            and candidate is not None
            and candidate.found_by_prologue
            and not candidate.is_symbol
            and not candidate.call_ref_sources
            and d.absorbFunction(target, state)
        )

    @staticmethod
    def _takesFrameDown(d, state, address):
        """Whether the straight-line code in front of the jump at `address` took the frame
        down or put the return address back: what a function does before it leaves."""
        first = max(state.start_addr, address - _TEARDOWN_WINDOW * INSTRUCTION_SIZE)
        for cursor in range(address - INSTRUCTION_SIZE, first - INSTRUCTION_SIZE, -INSTRUCTION_SIZE):
            word = d.wordAt(cursor)
            if word is None or flowOf(word):
                return False
            if word == MTLR_R0 or closesStackFrame(word):
                return True
        return False

    # --- flow ---------------------------------------------------------------
    def _analyzeCall(self, d, state, word, address, kind):
        skip = getPcSkip(word, d.wordAt, address)
        if skip:
            state.consts.pop(REG_LR, None)
            if skip != INSTRUCTION_SIZE:
                # the word in between is an offset the code adds to its own address
                state.addDataRef(address, address + INSTRUCTION_SIZE, size=INSTRUCTION_SIZE)
                state.addBlockToQueue(address + skip)
                state.addCodeRef(address, address + skip, by_jump=True)
                state.setNextInstructionReachable(False)
                state.setBlockEndingInstruction(True)
            return
        state.setLeaf(False)
        target = directTarget(word, address, d.getBitMask())
        api = self.importAt(d, target)
        stub = None if api is not None else self._stubImport(d, state, address, target)
        never_returns = False
        if api is not None:
            never_returns = self._recordImport(d, address, target, api)
        elif stub is not None:
            never_returns = self._recordImport(d, address, *stub)
            state.addCodeRef(address, target)
        else:
            fcm = d.fc_manager
            if fcm.import_at is None:
                fcm.import_at = lambda callee, got: self._calleeImport(d, callee, got)
            entry = fcm.entryOf(target)
            d._handleCallTarget(state, address, entry)
            never_returns = fcm.neverReturns(entry)
        self._afterCall(d, state, address, never_returns and kind == FLOW_CALL)

    def _analyzeJump(self, d, state, word, address):
        fcm = d.fc_manager
        target = directTarget(word, address, d.getBitMask())
        entry = fcm.entryOf(target)
        d.tailcall_analyzer.addJump(address, target)
        api = self.importAt(d, target)
        stub = None if api is not None else self._stubImport(d, state, address, target)
        if api is not None or stub is not None:
            # a tail call of an import, through its stub or the slot itself
            self._recordImport(d, address, *(stub if stub is not None else (target, api)))
            state.setSanelyEnding(True)
        elif entry in d.disassembly.functions and entry != state.start_addr:
            state.setSanelyEnding(True)
        elif target < state.start_addr:
            # a jump to code before the entry leaves the function
            fcm.addTailcallCandidate(entry)
            state.setSanelyEnding(True)
        elif entry in fcm.getFunctionStartCandidates() and entry != state.start_addr:
            pass
        elif state.isFirstInstruction():
            # a lone branch: a stub of the function it goes to
            pass
        elif (
            target > address
            and target not in state.instruction_start_bytes
            and not state.isQueued(target)
            and (
                self._takesFrameDown(d, state, address)
                # a jump over a table or zero fill leaves the function
                or not (d.wordAt(address + INSTRUCTION_SIZE) or 0) >> 26
                or fcm.crossesEntry(address, target)
                or isRestoreRoutine(d.wordAt(target) or 0)
                # code with no frame of its own does not jump to where one is opened
                or (fcm.opensFunctionAt(target) and fcm.startsBehindFunctionEnd(target))
            )
        ):
            fcm.addTailcallCandidate(entry)
            state.setSanelyEnding(True)
        else:
            state.addBlockToQueue(target)
        state.addCodeRef(address, target, by_jump=True)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    def _analyzeCondBranch(self, d, state, word, address):
        target = directTarget(word, address, d.getBitMask())
        following = address + INSTRUCTION_SIZE
        state.addBlockToQueue(following)
        state.jump_targets.add(following)
        d.tailcall_analyzer.addJump(address, target)
        if (
            target in d.disassembly.functions
            and target != state.start_addr
            and not self._absorbsFrameOpening(d, state, target)
        ):
            state.setSanelyEnding(True)
        elif target > address and d.fc_manager.crossesEntry(address, target):
            d.fc_manager.addTailcallCandidate(d.fc_manager.entryOf(target))
            state.setSanelyEnding(True)
        else:
            state.addBlockToQueue(target)
        state.addCodeRef(address, target, by_jump=True)
        state.setBlockEndingInstruction(True)

    def _registerTarget(self, d, state, address, word):
        """What the register branch at `address` reaches: ("api", slot, (dll, api)),
        ("code", entry) or None."""
        leaf = ("r", REG_LR if linksThroughLr(word) else REG_CTR)
        resolved = d.jumptable_analyzer.evaluator.constant(state, address, leaf)
        if resolved is None:
            return None
        if resolved[0] == "api":
            api = self.importAt(d, resolved[1])
            return ("api", resolved[1], api) if api is not None else None
        value = resolved[0]
        if value % INSTRUCTION_SIZE == 0 and d.fc_manager.isCodeAddress(value) and d.wordAt(value):
            return "code", d.fc_manager.entryOf(value)
        return None

    def _followRegisterJump(self, d, state, address, resolved):
        if resolved[0] == "api":
            self._recordImport(d, address, resolved[1], resolved[2])
            if len(state.instructions) < _MAX_STUB:
                state.setThunkCall(True)
        else:
            # a constant target is another function: this one's own labels are branched to
            d.fc_manager.addCandidate(resolved[1], reference_source=address)
            d.tailcall_analyzer.addJump(address, resolved[1])
            state.addCodeRef(address, resolved[1], by_jump=True)

    def _analyzeRegisterJump(self, d, state, instruction, word):
        address = instruction[0]
        targets = d.jumptable_analyzer.getJumpTargets(instruction, state)
        if targets:
            self._followDispatch(d, state, address, targets)
        else:
            resolved = self._registerTarget(d, state, address, word)
            if resolved is None:
                state.deferred_dispatches.append(instruction)
            else:
                self._followRegisterJump(d, state, address, resolved)
        self._endFunction(state)

    def _analyzeRegisterCall(self, d, state, word, address):
        state.setLeaf(False)
        resolved = self._registerTarget(d, state, address, word)
        never_returns = False
        if resolved is None:
            state.call_register_ins.append(address)
        elif resolved[0] == "api":
            never_returns = self._recordImport(d, address, resolved[1], resolved[2])
        else:
            d._handleCallTarget(state, address, resolved[1])
            d.fc_manager.addCandidate(resolved[1], reference_source=address)
        self._afterCall(d, state, address, never_returns)

    def resumeAnalysis(self, disassembler, state):
        d = disassembler
        if state.open_stub_calls:
            # the stubs called before the code that sets the function's r30 was decoded
            got = self._gotPointer(d, state)
            for address, target in state.open_stub_calls if got is not None else ():
                stub = self._stubImport(d, None, address, target, got)
                if stub is not None:
                    self._recordImport(d, address, *stub)
            state.open_stub_calls = []
        pending = state.deferred_dispatches
        state.deferred_dispatches = []
        for instruction in pending:
            address = instruction[0]
            targets = d.jumptable_analyzer.getJumpTargets(instruction, state)
            if targets:
                self._followDispatch(d, state, address, targets)
                continue
            resolved = self._registerTarget(d, state, address, d.wordAt(address))
            if resolved is None:
                state.deferred_dispatches.append(instruction)
            else:
                self._followRegisterJump(d, state, address, resolved)
        if state.hasUnprocessedBlocks():
            return True
        # what is still open stays open: asked again, the walk would only see the same code
        state.deferred_dispatches = []
        return False

    # --- engine entry point ----------------------------------------------
    def analyzeInstruction(self, disassembler, instruction, state, previous_instruction, start_addr):
        del start_addr
        d = disassembler
        address = instruction[0]
        word = d.wordAt(address)
        if previous_instruction is None:
            self._enterBlock(d, state)
            if address == state.start_addr and d.fc_manager.opensFunctionAt(address):
                # what opens like a function is one, also where it loops for good and never ends
                state.setSanelyEnding(True)
        else:
            pending = state.pending_call
            if (
                pending is not None
                and pending[0] + INSTRUCTION_SIZE == address
                and self._callFallthroughFunctionStart(d, address, pending[1]) is not None
            ):
                return self._cutBefore(d, state, previous_instruction, address)
            fcm = d.fc_manager
            candidate = fcm.candidates.get(address)
            if (candidate is not None and candidate.is_symbol) or (
                fcm.isCallTarget(address) and fcm.paddingStart(address) is not None
            ):
                # code runs into a start a symbol or a descriptor states, or through the nops
                # between functions into one that is called: that function's
                return self._cutBefore(d, state, previous_instruction, address)
        state.pending_call = None
        kind = flowOf(word)
        if not kind:
            if word == SC:
                if (
                    isExitSyscall(d.wordAt, address)
                    and self._callFallthroughFunctionStart(d, address + 4, False) is not None
                ):
                    self._endFunction(state)
                self._afterCall(d, state, address, False)
                state.pending_call = None
            else:
                self._track(d, state, word, address)
                if word == MR_R31_R1:
                    state.frame_pointer = True
        elif kind in (FLOW_RETURN, FLOW_END):
            self._endFunction(state)
        elif kind in (FLOW_CALL, FLOW_COND_CALL):
            self._analyzeCall(d, state, word, address, kind)
        elif kind == FLOW_JUMP:
            self._analyzeJump(d, state, word, address)
        elif kind == FLOW_COND:
            self._analyzeCondBranch(d, state, word, address)
        elif kind == FLOW_JUMP_REG:
            self._analyzeRegisterJump(d, state, instruction, word)
        elif kind == FLOW_CALL_REG:
            self._analyzeRegisterCall(d, state, word, address)
        elif kind in (FLOW_COND_RETURN, FLOW_COND_JUMP_REG):
            if kind == FLOW_COND_JUMP_REG and len(state.instructions) < _MAX_STUB:
                # `bnectr+` of a shared object's call stub: the import it jumps to
                resolved = self._registerTarget(d, state, address, word)
                if resolved is not None:
                    self._followRegisterJump(d, state, address, resolved)
            following = address + INSTRUCTION_SIZE
            state.addBlockToQueue(following)
            state.jump_targets.add(following)
            state.setSanelyEnding(True)
            state.setBlockEndingInstruction(True)
        return False
