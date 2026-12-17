import logging

from capstone import CS_ARCH_MIPS, CS_MODE_BIG_ENDIAN, CS_MODE_LITTLE_ENDIAN, CS_MODE_MIPS64, Cs

from smda.common.arch.ArchBackend import ArchBackend
from smda.common.noreturn import is_noreturn_api

from .analyzers import MipsIndirectCallAnalyzer, MipsJumpTableAnalyzer, MipsTfIdf
from .dataflow import _FUNCTION_STEPS, trackConstants
from .definitions import (
    CALLEE_SAVED,
    FLOW_CALL,
    FLOW_CALL_REG,
    FLOW_COND,
    FLOW_END,
    FLOW_JUMP,
    FLOW_JUMP_REG,
    FLOW_RETURN,
    INSTRUCTION_SIZE,
    LLD_PADDING,
    NOP,
    NOPS,
    PADDING,
    REG_GP,
    REG_RA,
    REG_T9,
    closesStackFrame,
    decodeFpCompare,
    decodeIndexedFp,
    directTarget,
    flowOf,
    isGpSetupHead,
    opensStackFrame,
    rs_field,
    writtenRegister,
)
from .FunctionAnalysisState import FunctionAnalysisState
from .FunctionCandidateManager import FunctionCandidateManager

LOGGER = logging.getLogger(__name__)

_DELAY_SLOT = INSTRUCTION_SIZE
_AFTER_DELAY_SLOT = 2 * INSTRUCTION_SIZE
# 32-byte alignment pads with up to seven nops; a longer run is looked at more closely, and
# one past the widest loop alignment (256 bytes) is zero fill
_MAX_NOP_RUN = 8
_MAX_PADDING = 256
# call payload: the walk over a local callee found no way back
_NEVER_RETURNS = 2
# how far in front of a shared `jr` the dispatches that use it come together
_MEETING_REACH = 32
_SYSCALL = 0x0000000C
# `li $v0, n` for exit and exit_group of o32, n64 and n32
_EXITS = frozenset(0x24020000 | number for number in (4001, 4246, 5058, 5205, 6058, 6205))
# `sw` / `sd` of ra, fp and gp to the frame, and how far behind a frame opening they are looked for
_SAVES = frozenset((0xAFBF, 0xFFBF, 0xAFBE, 0xFFBE, 0xAFBC, 0xFFBC))
_SAVE_REACH = 8
# `lw` / `ld` of gp from the frame, off sp or fp
_GP_RELOADS = frozenset((0x8FBC, 0x8FDC, 0xDFBC, 0xDFDC))
# `move $fp, $sp` in its three spellings
_FP_FROM_SP = (0x03A0F025, 0x03A0F021, 0x03A0F02D)
# how far behind a call a return is looked for that does not reload ra
_RETURN_REACH = 16


class _Decoder:
    """capstone's `disasm_lite`, carrying on over the instructions capstone 5 has no decoding
    for and naming the ones it takes for something else."""

    def __init__(self, capstone, byteorder):
        self._disasm_lite = capstone.disasm_lite
        self._byteorder = byteorder

    def disasm_lite(self, code, address):
        offset = 0
        while True:
            for instruction in self._disasm_lite(code[offset:] if offset else code, address + offset):
                if instruction[2].startswith("bc3"):
                    fixed = decodeIndexedFp(int.from_bytes(code[offset : offset + INSTRUCTION_SIZE], self._byteorder))
                    if fixed is not None:
                        instruction = (*instruction[:2], *fixed)
                offset += INSTRUCTION_SIZE
                yield instruction
            raw = code[offset : offset + INSTRUCTION_SIZE]
            decoded = decodeFpCompare(int.from_bytes(raw, self._byteorder)) if len(raw) == INSTRUCTION_SIZE else None
            if decoded is None:
                return
            yield (address + offset, INSTRUCTION_SIZE, *decoded)
            offset += INSTRUCTION_SIZE


class MipsBackend(ArchBackend):
    """MIPS backend: capstone (CS_ARCH_MIPS) setup, MIPS collaborators and the control-flow
    classifier driving the architecture-agnostic engine.

    Control flow is read off the instruction word (definitions.flowOf). Every branch has a
    delay slot, so a branch is handled in two steps: at the branch its target is worked out,
    and at the instruction behind it the block ends and the edges are booked - on the delay
    slot instruction, the last one of the block. Indirect branches ask dataflow.SliceEvaluator
    what their register holds: a GOT entry for an abicalls call, a table for a switch."""

    max_instruction_size = INSTRUCTION_SIZE
    resumes_decode_windows = True
    # 0x00000000 is `nop`: delay slots and padding are full of it
    zero_is_suspicious = False

    def __init__(self, big_endian=True):
        self.big_endian = big_endian
        self.name = "mips" if big_endian else "mipsel"

    # --- collaborator factories ------------------------------------------
    def createCapstone(self, bitness):
        # always the 64-bit instruction set: n32 files are 32-bit ELF with 64-bit code, the text of
        # 32-bit instructions is the same, and capstone only knows `madd.d` and its kin in this mode
        del bitness
        return Cs(CS_ARCH_MIPS, CS_MODE_MIPS64 | (CS_MODE_BIG_ENDIAN if self.big_endian else CS_MODE_LITTLE_ENDIAN))

    def createLiteCapstone(self, bitness):
        return _Decoder(self.createCapstone(bitness), "big" if self.big_endian else "little")

    def createTfIdf(self, bitness):
        return MipsTfIdf(bitness=bitness)

    def createCandidateManager(self, config):
        return FunctionCandidateManager(config)

    def createAnalysisState(self, start_addr, disassembly):
        return FunctionAnalysisState(start_addr, disassembly)

    def createJumpTableAnalyzer(self, disassembler):
        return MipsJumpTableAnalyzer(disassembler)

    def createIndirectCallAnalyzer(self, disassembler):
        return MipsIndirectCallAnalyzer(disassembler)

    def probeBitness(self, disassembly):
        del disassembly
        return 32

    # --- helpers ----------------------------------------------------------
    @staticmethod
    def _endFunction(state):
        state.setSanelyEnding(True)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    @staticmethod
    def _cutBefore(state, previous_instruction, address, sane=True):
        """End the function in front of `address`, which is not part of it."""
        if previous_instruction is not None:
            state.removeCodeRef(previous_instruction[0], address)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)
        state.endBlock()
        if sane:
            state.setSanelyEnding(True)
        return True

    @staticmethod
    def _enterBlock(d, state, address):
        if state.gp is None:
            state.gp = d.fc_manager.module_gp
            d.fc_manager._resolve_api = d.resolveApi
        consts = state.consts = {}
        if state.gp is not None:
            consts[REG_GP] = state.gp
        if address == state.start_addr:
            # an abicalls function is entered with its own address in t9
            consts[REG_T9] = address
        state.flow = None

    @staticmethod
    def _isKnownFunctionStart(d, addr):
        return addr in d.fc_manager.getFunctionStartCandidates() or addr in d.disassembly.functions

    @classmethod
    def _callFallthroughFunctionStart(cls, d, addr, start, callee_never_returns):
        """The function entry right behind a call that then cannot return, or None."""
        if cls._isKnownFunctionStart(d, addr) or d.fc_manager.isUnwindStart(addr):
            return addr
        cursor = addr
        if closesStackFrame(d.wordAt(cursor) or 0):
            # the call's argument area given back (dead, if the call never returns)
            cursor += INSTRUCTION_SIZE
        while d.wordAt(cursor) in NOPS:
            cursor += INSTRUCTION_SIZE
        word = d.wordAt(cursor)
        if word is None or word == LLD_PADDING or d.fc_manager.isInStubs(cursor):
            return cursor
        if cursor != addr and (cls._isKnownFunctionStart(d, cursor) or d.fc_manager.isGpSetupAt(cursor, True)):
            return cursor
        if d.fc_manager.go_objects:
            # pclntab names every Go function: what it does not name goes on
            return cursor if cls._isKnownFunctionStart(d, cursor) else None
        if word >> 16 in _GP_RELOADS:
            # the caller takes its gp back from its frame: no function starts like that
            return None
        # a frame opens after a call only where the next function starts
        following = d.wordAt(cursor + INSTRUCTION_SIZE)
        if (
            d.fc_manager.opensFrameAt(cursor)
            or (not flowOf(word) and following is not None and d.fc_manager.opensFrameAt(cursor + INSTRUCTION_SIZE))
            or d.fc_manager.isGpSetupAt(cursor)
            or (not flowOf(word) and d.fc_manager.isGpSetupAt(cursor + INSTRUCTION_SIZE))
        ):
            return cursor
        # the compiler need not have known what the walk over the callee found out: then the
        # caller's own code goes on here, dead, and shows by taking its frame down
        if callee_never_returns and not d.fc_manager.continuesFunction(cursor, start):
            return cursor
        # a call leaves its return address in ra: code that returns through ra without loading
        # it first was never behind a call that came back
        for address in range(cursor, cursor + _RETURN_REACH * INSTRUCTION_SIZE, INSTRUCTION_SIZE):
            word = d.wordAt(address)
            kind = flowOf(word) if word is not None else FLOW_END
            target = directTarget(word, address) if kind == FLOW_JUMP else None
            # nor does a function leave for another one that way (straight back to its own
            # entry it may go: Go retries the prologue once the stack has grown)
            if kind == FLOW_RETURN or (
                target is not None
                and (address != cursor or target != start or not d.fc_manager.go_objects)
                and cls._isKnownFunctionStart(d, target)
            ):
                return cursor
            if kind not in (0, FLOW_COND) or writtenRegister(word) == REG_RA:
                break
        return None

    @staticmethod
    def _isPicStub(d, start, address):
        """Whether [start, address) is nothing but `lui $t9; addiu $t9`."""
        return (
            address == start + 2 * INSTRUCTION_SIZE
            and d.wordAt(start) >> 16 == 0x3C19
            and d.wordAt(start + INSTRUCTION_SIZE) >> 16 == 0x2739
        )

    @classmethod
    def _inZeroFill(cls, d, address):
        """Whether the nop at `address` opens a run nobody executes: zero fill, or the padding
        in front of the next function. Code that goes on behind up to a loop alignment's worth
        of nops as if nothing had happened is still this function's."""
        end = address + INSTRUCTION_SIZE
        while d.wordAt(end) == NOP:
            end += INSTRUCTION_SIZE
            if end - address >= _MAX_PADDING:
                return True
        if end - address < _MAX_NOP_RUN * INSTRUCTION_SIZE:
            return False
        word = d.wordAt(end)
        return (
            word is None
            or opensStackFrame(word)
            or d.fc_manager.isGpSetupAt(end, True)
            or cls._isKnownFunctionStart(d, end)
        )

    def _importAt(self, d, slot):
        """(dll, api) of the import a GOT slot, a lazy-binding stub or a PLT entry stands for."""
        if slot is None:
            return None
        resolved = d.resolveApi(slot, slot)
        if resolved[0] or resolved[1]:
            return resolved
        plt_slot = d.fc_manager.pltSlot(slot)
        if plt_slot is not None:
            resolved = d.resolveApi(plt_slot, plt_slot)
            if resolved[0] or resolved[1]:
                return resolved
        return None

    def _recordImport(self, d, address, slot, resolved):
        d._updateApiInformation(address, slot, resolved[0], resolved[1])
        d.disassembly.addImportSlot(slot, resolved[0], resolved[1])
        return is_noreturn_api(resolved[1])

    def _resolveRegister(self, d, state, address, register):
        """What an indirect branch through `register` at `address` reaches: ("api", slot,
        (dll, api)), ("code", target) or None."""
        resolved = d.jumptable_analyzer.evaluator.constant(state, address, register)
        if resolved is None:
            return None
        value, slot = resolved
        api = self._importAt(d, slot) or self._importAt(d, value)
        if api is not None:
            return "api", slot if slot is not None else value, api
        if value % INSTRUCTION_SIZE == 0 and d.fc_manager.isCodeAddress(value):
            return "code", value
        return None

    @staticmethod
    def _holdsTarget(d, state, address, target):
        """Whether t9 holds `target` at the jump at `address`."""
        value = state.consts.get(REG_T9)
        if value is None and target > address:
            resolved = d.jumptable_analyzer.evaluator.constant(state, address, REG_T9)
            value = resolved and resolved[0]
        return value == target

    @staticmethod
    def _absorbsFrameOpening(d, state, target):
        """Whether the function at `target`, which a conditional branch of this one goes to, is
        this one's own shrink-wrapped body: known by its frame opening alone, behind the entry,
        with nothing calling it. It is undone so its blocks are decoded as this function's."""
        candidate = d.fc_manager.candidates.get(target)
        return (
            target > state.start_addr
            and candidate is not None
            and candidate.found_by_prologue
            and not candidate.is_symbol
            and not candidate.call_ref_sources
            and d.absorbFunction(target, state)
        )

    @classmethod
    def _allocatesOnStack(cls, d, state, address):
        """Whether the frame opening at `address`, behind a call of a function that keeps a
        frame pointer, is that function moving sp for a variable-length array: nothing but the
        opening says a function starts there."""
        for step in range(1, _SAVE_REACH):
            following = d.wordAt(address + step * INSTRUCTION_SIZE)
            # a prologue goes on to save what the function must give back
            if following is None or following >> 16 in _SAVES or (step == 1 and following >> 16 & 0xAFF8 == 0xAFB0):
                return False
        if address in d.disassembly.functions:
            return cls._absorbsFrameOpening(d, state, address)
        candidate = d.fc_manager.candidates.get(address)
        return candidate is None or not (candidate.is_symbol or candidate.call_ref_sources)

    def resumeAnalysis(self, disassembler, state):
        # the blocks are decoded last-in first-out, so a dispatch can be reached before the
        # path that sets its table up: ask again once there is nothing else left to decode
        d = disassembler
        for jump in state.open_jumps[:]:
            address, register, decoded = jump
            if decoded == len(state.instructions):
                # nothing new was decoded since
                continue
            jump[2] = len(state.instructions)
            targets = d.jumptable_analyzer.getJumpTargets((address, register), state)
            if targets:
                state.open_jumps.remove(jump)
                if register != REG_T9:
                    state.shared_jumps[address] = (register, set())
                for target in targets:
                    state.addBlockToQueue(target)
                    state.addCodeRef(address + _DELAY_SLOT, target, by_jump=True)
        if state.hasUnprocessedBlocks():
            # what follows comes last, on steps of its own: it takes nothing from the walks above
            return True
        for address, (register, seen) in state.shared_jumps.items():
            # a jump more than one dispatch branches to: each brings its own table or target
            meeting = address
            for _ in range(_MEETING_REACH):
                refs = state.code_refs_to.get(meeting, ())
                state.via_steps += len(refs) + 1
                sources = [at for at in refs if at in state.instruction_start_bytes]
                if len(sources) != 1:
                    break
                meeting = sources[0]
            if state.via_steps > _FUNCTION_STEPS:
                break
            if len(sources) < 2:
                continue
            for source in sources:
                if source in seen:
                    continue
                seen.add(source)
                targets = d.jumptable_analyzer.getJumpTargets((address, register), state, via=(meeting, source))
                for target in targets:
                    state.addBlockToQueue(target)
                    state.addCodeRef(address + _DELAY_SLOT, target, by_jump=True)
        return state.hasUnprocessedBlocks()

    # --- the two halves of a branch -----------------------------------------
    def _startFlow(self, d, state, word, address, kind):
        payload = None
        if kind in (FLOW_JUMP, FLOW_COND):
            payload = directTarget(word, address)
        elif kind == FLOW_CALL:
            target = directTarget(word, address)
            if (
                target == address + _AFTER_DELAY_SLOT
                and word >> 26 == 0x01
                and state.consts.get(REG_T9) != target
                and not self._isKnownFunctionStart(d, target)
                and not d.fc_manager.isGpSetupAt(target)
            ):
                # `bal .+8`: position-independent code reading its own address into ra, unless a
                # function starts there, which makes it a call of the function that follows
                state.consts[REG_RA] = target
                state.flow = None
                return
            state.setLeaf(False)
            api = self._importAt(d, target)
            if api is not None:
                payload = self._recordImport(d, address, target, api)
            else:
                d._handleCallTarget(state, address, target)
                payload = d.fc_manager.neverReturns(target) and _NEVER_RETURNS
        elif kind == FLOW_CALL_REG:
            state.setLeaf(False)
            stub = d.fc_manager.isInStubs(address) and self._importAt(d, state.start_addr)
            if stub:
                # a lazy-binding stub: the resolver it calls returns to the stub's caller
                self._recordImport(d, address, state.start_addr, stub)
                state.setThunkCall(True)
                kind = FLOW_RETURN
            else:
                resolved = self._resolveRegister(d, state, address, rs_field(word))
                if resolved is None:
                    state.call_register_ins.append(address)
                elif resolved[0] == "api":
                    payload = self._recordImport(d, address, resolved[1], resolved[2])
                else:
                    d._handleCallTarget(state, address, resolved[1])
                    d.fc_manager.addCandidate(resolved[1], reference_source=address)
                    payload = d.fc_manager.neverReturns(resolved[1]) and _NEVER_RETURNS
        elif kind == FLOW_JUMP_REG:
            register = rs_field(word)
            payload = self._resolveRegister(d, state, address, register)
            # a constant that came out of a table at an index is one case of a switch nothing bounds
            unbounded = payload is not None and register != REG_T9 and d.jumptable_analyzer.evaluator.through_table
            if payload is None or unbounded:
                targets = d.jumptable_analyzer.getJumpTargets((address, register), state)
                if targets:
                    if unbounded and payload[0] == "code" and payload[1] not in targets:
                        # the case this path takes lies behind a hole in the table
                        targets = [*targets, payload[1]]
                    payload = ("table", targets)
                elif payload is None:
                    state.open_jumps.append([address, register, len(state.instructions)])
            if payload is not None and payload[0] != "api" and register != REG_T9:
                state.shared_jumps[address] = (register, set())
            if payload is not None and payload[0] == "api":
                self._recordImport(d, address, payload[1], payload[2])
                if len(state.instructions) <= 3:
                    state.setThunkCall(True)
        if kind in (FLOW_CALL, FLOW_CALL_REG) and (payload is True or payload == _NEVER_RETURNS):
            state.dead_calls.add(address)
        state.flow = (address, kind, payload)

    def _finishFlow(self, d, state, flow, address):
        """`address` is the delay slot of the branch `flow` describes: book its edges here."""
        branch, kind, payload = flow
        if kind == FLOW_RETURN:
            self._endFunction(state)
        elif kind == FLOW_COND:
            state.addBlockToQueue(address + INSTRUCTION_SIZE)
            # a block start even where a jump into the delay slot got there first and ran on
            state.jump_targets.add(address + INSTRUCTION_SIZE)
            d.tailcall_analyzer.addJump(address, payload)
            if (
                payload in d.disassembly.functions
                and payload != state.start_addr
                and not self._absorbsFrameOpening(d, state, payload)
            ):
                state.setSanelyEnding(True)
            else:
                state.addBlockToQueue(payload)
            state.addCodeRef(address, payload, by_jump=True)
            state.setBlockEndingInstruction(True)
        elif kind == FLOW_JUMP:
            self._finishJump(d, state, address, payload)
        elif kind == FLOW_JUMP_REG:
            if payload is None or payload[0] == "api":
                pass
            elif payload[0] == "code":
                if (
                    rs_field(d.wordAt(branch)) == REG_T9
                    or payload[1] < state.start_addr
                    or self._isKnownFunctionStart(d, payload[1])
                ):
                    d.fc_manager.addCandidate(payload[1], reference_source=branch)
                    d.tailcall_analyzer.addJump(address, payload[1])
                else:
                    # abicalls code enters a function through t9: this is a label of our own
                    state.addBlockToQueue(payload[1])
                state.addCodeRef(address, payload[1], by_jump=True)
            else:
                for target in payload[1]:
                    state.addBlockToQueue(target)
                    state.addCodeRef(address, target, by_jump=True)
            self._endFunction(state)
        else:
            # a call: what the callee may have changed is unknown from here on
            state.consts = {register: value for register, value in state.consts.items() if register in CALLEE_SAVED}
            if payload is True and closesStackFrame(d.wordAt(address + INSTRUCTION_SIZE) or 0):
                # an import known not to return: the argument area given back behind the call
                # is dead, and this function's all the same
                state.cut_at = address + 2 * INSTRUCTION_SIZE
            elif payload is True:
                self._endFunction(state)

    def _finishJump(self, d, state, address, target):
        d.tailcall_analyzer.addJump(address, target)
        api = self._importAt(d, target)
        if api is not None:
            # a tail call of an import's stub, wherever the stubs lie
            self._recordImport(d, address - _DELAY_SLOT, target, api)
            state.setSanelyEnding(True)
        elif target in d.disassembly.functions and target != state.start_addr:
            state.setSanelyEnding(True)
        elif target < state.start_addr:
            # a jump to code before the entry leaves the function
            d.fc_manager.addTailcallCandidate(target)
            state.setSanelyEnding(True)
        elif target in d.fc_manager.getFunctionStartCandidates() and target != state.start_addr:
            pass
        elif target != state.start_addr and self._holdsTarget(d, state, address - _DELAY_SLOT, target):
            # abicalls code enters a function with its address in t9: a `jr $t9` the linker relaxed
            d.fc_manager.addTailcallCandidate(target)
            state.setSanelyEnding(True)
        elif target > address and d.fc_manager.leavesFunction(state.start_addr, address - _DELAY_SLOT, target):
            d.fc_manager.addTailcallCandidate(target)
            state.setSanelyEnding(True)
        elif len(state.instructions) > 1 or d.wordAt(address) not in NOPS:
            # a lone jump is a thunk, unless its delay slot does some of the target's work
            state.addBlockToQueue(target)
        state.addCodeRef(address, target, by_jump=True)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    # --- engine entry point ----------------------------------------------
    def analyzeInstruction(self, disassembler, instruction, state, previous_instruction, start_addr):
        del start_addr
        d = disassembler
        address = instruction[0]
        word = d.wordAt(address)
        if previous_instruction is None:
            self._enterBlock(d, state, address)
            if address == state.start_addr and (opensStackFrame(word) or d.fc_manager.isGpSetupAt(address, True)):
                # what opens like a function is one, also where it loops for good and never ends
                state.setSanelyEnding(True)
        flow = state.flow
        in_delay_slot = False
        if flow is not None:
            distance = address - flow[0]
            if distance == _DELAY_SLOT:
                in_delay_slot = True
            elif distance == _AFTER_DELAY_SLOT and flow[1] in (FLOW_CALL, FLOW_CALL_REG):
                never_returns = flow[2] == _NEVER_RETURNS
                if never_returns:
                    # as good an end as a return, whatever else stands behind the call
                    state.setSanelyEnding(True)
                # where a frame opens here or one plain instruction on
                opening = address if opensStackFrame(word) or flowOf(word) else address + INSTRUCTION_SIZE
                boundary = (
                    None
                    if state.frame_pointer
                    and not (never_returns or (opening != address and isGpSetupHead(word)))
                    and opensStackFrame(d.wordAt(opening) or 0)
                    and self._allocatesOnStack(d, state, opening)
                    else self._callFallthroughFunctionStart(d, address, state.start_addr, never_returns)
                )
                if boundary is not None and boundary != address and closesStackFrame(word):
                    # the next function starts behind the argument area given back, which is
                    # still this function's
                    state.cut_at = address + INSTRUCTION_SIZE
                elif boundary is not None:
                    # the callee does not return: the next function starts here
                    return self._cutBefore(state, previous_instruction, address)
        if address == state.cut_at and previous_instruction is not None:
            # run into from the dead instruction in front; a branch to here still counts
            return self._cutBefore(state, previous_instruction, address)
        if not in_delay_slot and previous_instruction is not None:
            candidate = d.fc_manager.candidates.get(address)
            if candidate is not None and candidate.is_symbol:
                # code runs into a start a symbol or Go's pclntab states: that function's, not ours
                return self._cutBefore(state, previous_instruction, address)
        if not in_delay_slot and state.consts.get(REG_T9) == address and self._isPicStub(d, state.start_addr, address):
            # code that runs into a function with that function's address in t9 is a stub of its
            # own: `lui t9; addiu t9` set in front of the function it stands for
            d.fc_manager.addCandidate(address, reference_source=state.start_addr)
            return self._cutBefore(state, previous_instruction, address)
        if word == NOP and not in_delay_slot and self._inZeroFill(d, address):
            # zero fill, not a run of nops anybody executes
            return self._cutBefore(state, previous_instruction, address, sane=False)
        # a branch in a delay slot is undefined; it is read as the plain instruction it is not
        kind = 0 if in_delay_slot else flowOf(word)
        if not kind:
            if (
                word == _SYSCALL
                and d.wordAt(address - INSTRUCTION_SIZE) in _EXITS
                and not flowOf(d.wordAt(address - 2 * INSTRUCTION_SIZE) or 0)
                and d.wordAt(address + INSTRUCTION_SIZE) in (None, *PADDING)
            ):
                # `li $v0, __NR_exit; syscall` does not come back: padding behind it is no code
                self._endFunction(state)
            trackConstants(d, state, word, address)
            if word in _FP_FROM_SP:
                state.frame_pointer = True
        elif kind == FLOW_END:
            follower = d.wordAt(address + INSTRUCTION_SIZE)
            # `break; b <back>`: the trap is fenced with a jump that stays part of the function
            if (
                follower is None
                or flowOf(follower) != FLOW_JUMP
                or not state.start_addr <= directTarget(follower, address + INSTRUCTION_SIZE) <= address
            ):
                self._endFunction(state)
        else:
            self._startFlow(d, state, word, address, kind)
        if in_delay_slot:
            self._finishFlow(d, state, flow, address)
        return False
