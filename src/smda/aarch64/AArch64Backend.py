#!/usr/bin/python

import logging
import re

from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM

from smda.common.arch.ArchBackend import ArchBackend

from .analyzers import AArch64IndirectCallAnalyzer, AArch64JumpTableAnalyzer, AArch64TfIdf
from .definitions import (
    ADD_IMM64_MASK,
    ADD_IMM64_VALUE,
    ADR_VALUE,
    ADRP_MASK,
    ADRP_VALUE,
    ALWAYS_BRANCH_INS,
    BR_MASK,
    BR_VALUE,
    CALL_INS,
    COND_BRANCH_INS,
    COND_BRANCH_PREFIXES,
    END_INS,
    EXCEPTION_RETURN_INS,
    FRAME_RECORD_WINDOW,
    INDIRECT_JUMP_INS,
    INSTRUCTION_SIZE,
    LDR_UNSIGNED_64_MASK,
    LDR_UNSIGNED_64_VALUE,
    NOP,
    RET_INS,
    UNCOND_JUMP_INS,
    adr_pc_value,
    adrp_page_value,
    is_bti_landing_pad,
    is_exception_record_entry,
    is_function_prologue,
    opens_stack_frame,
    rd_field,
    rn_field,
)
from .FunctionAnalysisState import FunctionAnalysisState
from .FunctionCandidateManager import FunctionCandidateManager

LOGGER = logging.getLogger(__name__)

# capstone renders AArch64 immediates as "#0x....": match the hex operands.
_HEX_OPERAND = re.compile(r"0x[0-9a-fA-F]+")

# Immediate tokens as printed by capstone's arm64 operand formatter ("#0x1f",
# "#-0x8", "#4", and bare "0x..." addresses). Used by _recordDataRefs to skip the
# detail re-decode when no printed immediate can be an in-image, non-code-area
# address — the only values it ever records. Verified against capstone ground
# truth (zero false negatives across the aarch64 corpora and live pipelines).
_IMM_TOKEN = re.compile(r"#?-?0x[0-9a-fA-F]+|#-?\d+")


_WIDE_IMM_MASK = 0x7F800000
_MOVZ_OPC = 0x52800000
_MOVN_OPC = 0x12800000
_MOVK_OPC = 0x72800000
_LDST_IMM_MASK = 0x3B000000
_LDST_UNSIGNED_VALUE = 0x39000000
_LDST_REGIMM_VALUE = 0x38000000


def _dataRefImmediatesFromWord(ins_bytes, i_address):
    # None: unknown encoding, fall back to Capstone detail.
    # (): known encoding with no IMM / absolute-MEM data-ref operands.
    if len(ins_bytes) != INSTRUCTION_SIZE:
        return None
    word = int.from_bytes(ins_bytes, "little")
    if (word & ADRP_MASK) == ADRP_VALUE:
        return (adrp_page_value(word, i_address),)
    if (word & ADRP_MASK) == ADR_VALUE:
        return (adr_pc_value(word, i_address),)
    if ((word >> 23) & 0x3F) == 0x22:
        return (((word >> 10) & 0xFFF),)
    if (word & _LDST_IMM_MASK) == _LDST_UNSIGNED_VALUE:
        return ()
    if ((word >> 27) & 0x7) == 0x5 and ((word >> 23) & 0x7) in (0, 2, 3):
        return ()
    if (word & _LDST_IMM_MASK) == _LDST_REGIMM_VALUE:
        bits_11_10 = (word >> 10) & 3
        if bits_11_10 != 1 or (word >> 21) & 1:
            return ()
    opc = word & _WIDE_IMM_MASK
    if opc not in (_MOVZ_OPC, _MOVN_OPC, _MOVK_OPC):
        return None
    hw = (word >> 21) & 0x3
    sf = word >> 31
    if not sf and hw >= 2:
        return None
    imm16 = (word >> 5) & 0xFFFF
    if opc == _MOVK_OPC:
        return (imm16,)
    shifted = imm16 << (hw * 16)
    if opc == _MOVZ_OPC:
        return (shifted,)
    width = 64 if sf else 32
    val = (~shifted) & ((1 << width) - 1)
    if val >= 1 << (width - 1):
        val -= 1 << width
    return (val,)


def _hasDataRefImmediate(op_str, base_addr, upper_addr, is_in_code_areas):
    """Whether any printed immediate could name a data address, short-circuiting on the first."""
    # the token pattern cannot match without one of these two markers
    if "0x" not in op_str and "#" not in op_str:
        return False
    for match in _IMM_TOKEN.finditer(op_str):
        try:
            value = int(match.group().lstrip("#"), 0)
        except ValueError:
            continue
        if base_addr <= value < upper_addr and not is_in_code_areas(value):
            return True
    return False


class AArch64Backend(ArchBackend):
    """AArch64 backend: capstone (CS_ARCH_ARM64) setup, AArch64 collaborators and
    the AArch64 control-flow classifier driving the architecture-agnostic engine.

    The classifier is an ordered, first-match-wins mapping from a capstone arm64
    instruction to control flow (ret / call / end / cond-jump / uncond-jump /
    indirect-jump / sequential), verified against capstone semantics. Branch
    targets are the *last* immediate operand (the tbz/tbnz trap: their condition
    register precedes the destination)."""

    name = "aarch64"
    # AArch64 is fixed-width: a 4-byte look-ahead window decodes exactly one instruction.
    max_instruction_size = INSTRUCTION_SIZE
    resumes_decode_windows = True

    # --- collaborator factories ------------------------------------------
    def createCapstone(self, bitness):
        del bitness  # AArch64 is always 64-bit; 32-bit ARM would be a separate backend
        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True
        return capstone

    def createLiteCapstone(self, bitness):
        del bitness
        return Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

    def createTfIdf(self, bitness):
        return AArch64TfIdf(bitness=bitness)

    def createCandidateManager(self, config):
        return FunctionCandidateManager(config)

    def createAnalysisState(self, start_addr, disassembly):
        return FunctionAnalysisState(start_addr, disassembly)

    def createJumpTableAnalyzer(self, disassembler):
        return AArch64JumpTableAnalyzer(disassembler)

    def createIndirectCallAnalyzer(self, disassembler):
        return AArch64IndirectCallAnalyzer(disassembler)

    def probeBitness(self, disassembly):
        del disassembly
        return 64

    # --- helpers ----------------------------------------------------------
    @staticmethod
    def _branchTarget(op_str):
        """Return the branch destination: the LAST immediate operand, or None.

        The destination is always the trailing immediate — for tbz/tbnz the bit
        position (#<imm>) precedes it, so taking the first immediate would mis-resolve
        the target."""
        matches = _HEX_OPERAND.findall(op_str)
        if matches:
            return int(matches[-1], 16)
        return None

    @staticmethod
    def _endFunction(state):
        state.setSanelyEnding(True)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    @staticmethod
    def _cutFunctionBeforeInstruction(state, previous_address, current_address):
        state.removeCodeRef(previous_address, current_address)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)
        state.endBlock()
        state.setSanelyEnding(True)

    @staticmethod
    def _wordAt(d, addr):
        if not d.disassembly.isAddrWithinMemoryImage(addr):
            return None
        offset = addr - d.disassembly.binary_info.base_addr
        data = d.disassembly.binary_info.binary[offset : offset + INSTRUCTION_SIZE]
        if len(data) != INSTRUCTION_SIZE:
            return None
        return int.from_bytes(data, "little")

    @classmethod
    def _isFunctionPrologueAt(cls, d, addr):
        word = cls._wordAt(d, addr)
        if word is None:
            return False
        return is_function_prologue(word)

    @classmethod
    def _opensStackFrameAt(cls, d, addr):
        words = [cls._wordAt(d, addr + INSTRUCTION_SIZE * step) for step in range(1 + FRAME_RECORD_WINDOW)]
        return opens_stack_frame(words)

    @staticmethod
    def _isKnownFunctionStart(d, addr):
        """Whether `addr` is believed to start a function, by either record.

        The candidate set is snapshotted before analysis and gap analysis never adds to
        it, so asking it alone misses every function found after that point.
        """
        return addr in d.fc_manager.getFunctionStartCandidates() or addr in d.disassembly.functions

    @staticmethod
    def _isDeclaredFunctionStart(d, addr):
        """Whether a symbol, or a finished analysis, says `addr` starts a function.

        A candidate set from a data pointer alone is not enough here: pointers into the middle
        of a function, at a nop, are common enough in Go images to split a function there.
        """
        if addr in d.disassembly.functions:
            return True
        candidate = d.fc_manager.candidates.get(addr)
        return candidate is not None and candidate.is_symbol

    @classmethod
    def _callFallthroughFunctionStart(cls, d, addr):
        if cls._isKnownFunctionStart(d, addr):
            return addr

        cursor = addr
        skipped_nop = False
        while cls._wordAt(d, cursor) == NOP:
            skipped_nop = True
            cursor += INSTRUCTION_SIZE
            # a function can itself begin with a nop, and walking past it loses its entry
            if cls._isDeclaredFunctionStart(d, cursor):
                return cursor
        if skipped_nop and cls._isKnownFunctionStart(d, cursor):
            return cursor
        if skipped_nop and cursor % 16 == 0:
            word = cls._wordAt(d, cursor)
            if word in (None, 0, NOP):
                return None
            # MSVC ARM64 nop-aligns loop heads MID-function, so on PE images an
            # aligned word after call-fallthrough padding is only a boundary when
            # it actually looks like a function entry (real starts are seeded by
            # .pdata/candidates anyway). clang/Go pad between functions and emit
            # prologue-less entries, so other formats keep the plain alignment cut.
            if d.disassembly.binary_info._getLiefType() == "PE" and not (
                is_function_prologue(word) or is_bti_landing_pad(word)
            ):
                return None
            return cursor
        # A callee that does not return leaves its caller without a `ret`, so decoding
        # runs straight into whatever follows -- with no padding to notice and nothing
        # having made the next entry a candidate, the cases above all decline and the
        # two functions merge. A frame opening right here says the merge is wrong.
        if cls._opensStackFrameAt(d, cursor):
            return cursor
        return None

    def _analyzeCondBranch(self, d, instruction, state):
        i_address, i_size, _i_mnemonic, i_op_str = instruction
        # conditional branch: fall-through successor is reachable and booked by the
        # engine; queue the taken target as the second successor.
        state.addBlockToQueue(i_address + i_size)
        target = self._branchTarget(i_op_str)
        d.tailcall_analyzer.addJump(i_address, target if target is not None else 0)
        if target is not None:
            if target in d.disassembly.functions or self._isExceptionRecordStart(d, target):
                # taken edge into an already-recovered function, or into a start named
                # by the image's exception records (PE .pdata — authoritative
                # boundaries): a conditional tailcall edge, leave the target for its
                # own analysis instead of absorbing it.
                state.setSanelyEnding(True)
            else:
                # AArch64 conditional branches are ordinary intra-function CFG edges.
                # Prologue-like slow paths can sit behind guards; do not split them
                # merely because the prologue scanner also found the target.
                state.addBlockToQueue(target)
            state.addCodeRef(i_address, target, by_jump=True)
        state.setBlockEndingInstruction(True)

    @classmethod
    def _isExceptionRecordStart(cls, d, addr):
        # An exception-record-seeded candidate (PE .pdata) is only treated as an
        # authoritative boundary when it also opens like a function entry: exception
        # records name funclets and function fragments too, and those continue the
        # enclosing function (their record start is a mid-body word, not an entry).
        candidate = d.fc_manager.candidates.get(addr)
        if candidate is None or not candidate.is_exception_handler:
            return False
        word = cls._wordAt(d, addr)
        return word is not None and is_exception_record_entry(word)

    @staticmethod
    def _isBackwardTailcallTarget(target, state):
        return target < state.start_addr

    def _isShortBranchStub(self, d, state, target):
        return (
            state.num_blocks_analyzed == 0
            and len(state.instructions) <= 4
            and abs(target - state.start_addr) >= 0x40
            and not self._isFunctionPrologueAt(d, state.start_addr)
        )

    def _analyzeUncondBranch(self, d, instruction, state):
        i_address, _i_size, _i_mnemonic, i_op_str = instruction
        target = self._branchTarget(i_op_str)
        if target is not None:
            d.tailcall_analyzer.addJump(i_address, target)
            if target in d.disassembly.functions:
                # case = "TAILCALL!"
                state.setSanelyEnding(True)
            elif self._isBackwardTailcallTarget(target, state) or self._isShortBranchStub(d, state, target):
                # A direct branch to code before the current entry, or from a short
                # no-frame stub, is a tailcall/shared thunk target, not a local block.
                d.fc_manager.addTailcallCandidate(target)
                state.setSanelyEnding(True)
            elif target in d.fc_manager.getFunctionStartCandidates():
                # case = "TAILCALL?" — leave for its own analysis
                pass
            else:
                got_slot = self._resolvePltGotSlot(d, target)
                if got_slot is not None and d._handleApiTarget(i_address, got_slot, got_slot, slot=got_slot):
                    # case = "STUB-TAILCALL-API!"
                    state.setSanelyEnding(True)
                elif state.isFirstInstruction():
                    # case = "STUB-TAILCALL!" — a lone branch stub to another function
                    pass
                else:
                    state.addBlockToQueue(target)
            state.addCodeRef(i_address, target, by_jump=True)
        # an unconditional branch does not fall through
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    @staticmethod
    def _recordDataRefs(d, instruction, state):
        i_address, i_size, i_mnemonic, i_op_str = instruction
        if i_mnemonic in CALL_INS or i_mnemonic in RET_INS or i_mnemonic in EXCEPTION_RETURN_INS:
            return
        if i_mnemonic in END_INS or i_mnemonic in ALWAYS_BRANCH_INS or i_mnemonic in UNCOND_JUMP_INS:
            return
        if (
            i_mnemonic.startswith(COND_BRANCH_PREFIXES)
            or i_mnemonic in COND_BRANCH_INS
            or i_mnemonic in INDIRECT_JUMP_INS
        ):
            return

        binary_info = d.disassembly.binary_info
        base_addr = binary_info.base_addr
        upper_addr = base_addr + binary_info.binary_size
        if not _hasDataRefImmediate(i_op_str, base_addr, upper_addr, binary_info.isInCodeAreas):
            # no printed immediate can yield a data ref, so the detail re-decode
            # below would record nothing.
            return
        ins_bytes = d.disassembly.getBytes(i_address, i_size)
        if not ins_bytes or len(ins_bytes) != i_size:
            return
        emitted = set()
        word_imms = _dataRefImmediatesFromWord(ins_bytes, i_address)
        if word_imms is None:
            detailed = next(d.capstone.disasm(ins_bytes, i_address), None)
            if detailed is None:
                return
            for operand in detailed.operands:
                value = None
                if operand.type == ARM64_OP_IMM:
                    value = operand.imm
                elif operand.type == ARM64_OP_MEM and operand.mem.base == 0:
                    value = operand.mem.disp
                if value is None or value in emitted:
                    continue
                if d.disassembly.isAddrWithinMemoryImage(value) and not binary_info.isInCodeAreas(value):
                    emitted.add(value)
                    state.addDataRef(i_address, value)
            return
        for value in word_imms:
            if value in emitted:
                continue
            if d.disassembly.isAddrWithinMemoryImage(value) and not binary_info.isInCodeAreas(value):
                emitted.add(value)
                state.addDataRef(i_address, value)

    @classmethod
    def _walkGotThunk(cls, d, addr):
        """Walk an optional nop/bti prefix, then adrp; [add;] ldr; br from addr.

        Returns (end_addr, target_register_value) if the raw words starting at
        addr decode to EXACTLY that shape (nothing interleaved) before hitting an
        unrecognized word, else None. end_addr is the address right after the
        terminating br — callers compare it against a specific instruction's end
        to confirm nothing else follows (used by both PLT/GOT slot resolution and
        API-thunk-body detection, which share this decode)."""
        cursor = addr
        for _ in range(2):
            prefix = cls._wordAt(d, cursor)
            if prefix is None:
                return None
            if prefix == NOP or is_bti_landing_pad(prefix):
                cursor += INSTRUCTION_SIZE
                continue
            break

        registers = {}
        for index in range(4):
            word_addr = cursor + index * INSTRUCTION_SIZE
            word = cls._wordAt(d, word_addr)
            if word is None:
                return None

            rd = rd_field(word)
            if (word & ADRP_MASK) == ADRP_VALUE:
                registers[rd] = adrp_page_value(word, word_addr)
            elif (word & ADD_IMM64_MASK) == ADD_IMM64_VALUE:
                rn = rn_field(word)
                if rn not in registers:
                    return None
                registers[rd] = registers[rn] + ((word >> 10) & 0xFFF)
            elif (word & LDR_UNSIGNED_64_MASK) == LDR_UNSIGNED_64_VALUE:
                rn = rn_field(word)
                if rn not in registers:
                    return None
                registers[rd] = registers[rn] + (((word >> 10) & 0xFFF) * 8)
            elif (word & BR_MASK) == BR_VALUE:
                rn = rn_field(word)
                return word_addr + INSTRUCTION_SIZE, registers.get(rn)
            else:
                return None
        return None

    @classmethod
    def _resolvePltGotSlot(cls, d, target):
        binary_info = d.disassembly.binary_info
        if not any(start <= target < end for start, end in cls._getImportStubRanges(binary_info)):
            return None
        walk = cls._walkGotThunk(d, target)
        return walk[1] if walk is not None else None

    # --- engine entry point ----------------------------------------------
    def analyzeInstruction(self, disassembler, instruction, state, previous_instruction, start_addr):
        del start_addr
        d = disassembler
        i_address, i_size, i_mnemonic, i_op_str = instruction
        # capstone arm64 mnemonics carry no prefixes, so the mnemonic is used as-is.

        self._recordDataRefs(d, instruction, state)

        if previous_instruction and previous_instruction[2] == "bl":
            boundary = self._callFallthroughFunctionStart(d, i_address)
            if boundary is not None:
                if d.config.RESOLVE_TAILCALLS:
                    # the cut below is what recovers the next function: it ends the caller
                    # here, and the ordinary candidate machinery then reaches the entry with
                    # better extents than a tailcall-flagged candidate does. Seeding one as
                    # well measured worse on both AArch64 corpora, so it follows the flag the
                    # shared engine gates its own tailcall work behind.
                    d.fc_manager.addTailcallCandidate(boundary)
                self._cutFunctionBeforeInstruction(state, previous_instruction[0], i_address)
                return True

        # Ordered, first-match-wins classifier (verified against capstone arm64).
        if i_mnemonic in RET_INS or i_mnemonic in EXCEPTION_RETURN_INS:
            # function return / exception-level return (incl. PAC retaa/retab, eret*)
            self._endFunction(state)
            LOGGER.debug("  analyzeFunction() found return @0x%08x", i_address)
        elif i_mnemonic in CALL_INS:
            state.setLeaf(False)
            if i_mnemonic == "bl":
                target = self._branchTarget(i_op_str)
                if target is not None:
                    got_slot = self._resolvePltGotSlot(d, target)
                    if got_slot is not None and d._handleApiTarget(i_address, got_slot, got_slot, slot=got_slot):
                        state.addCodeRef(i_address, target)
                    else:
                        d._handleCallTarget(state, i_address, target)
            else:
                # blr and the PAC indirect calls (blraa/blrab/blraaz/blrabz): the
                # target lives in a register, resolved by a future iterate-step.
                state.call_register_ins.append(i_address)
            # a call falls through: not block-ending, next instruction stays reachable
        elif i_mnemonic in END_INS:
            self._endFunction(state)
            LOGGER.debug("  analyzeFunction() found trap terminator @0x%08x", i_address)
        elif i_mnemonic in ALWAYS_BRANCH_INS:
            # b.al/b.nv and FEAT_HBC's bc.al/bc.nv are spelled b.<cond>/bc.<cond> but
            # always branch (no fall-through), so they are unconditional. Must precede
            # the generic "b."/"bc." test below.
            self._analyzeUncondBranch(d, instruction, state)
        elif i_mnemonic.startswith(COND_BRANCH_PREFIXES) or i_mnemonic in COND_BRANCH_INS:
            self._analyzeCondBranch(d, instruction, state)
        elif i_mnemonic in UNCOND_JUMP_INS:
            self._analyzeUncondBranch(d, instruction, state)
        elif i_mnemonic in INDIRECT_JUMP_INS:
            if i_mnemonic == "br":
                # a function whose ENTIRE body is the canonical GOT/API-import thunk
                # (optional nop/bti landing pad, then adrp; [add;] ldr; br) is a thunk,
                # not a real routine — same decode _resolvePltGotSlot uses for callers.
                thunk_walk = self._walkGotThunk(d, state.start_addr)
                if thunk_walk is not None and thunk_walk[0] == i_address + i_size:
                    state.setThunkCall(True)
            # br / bra*: import stubs (PLT/Mach-O) are multi-insn adrp+ldr+br sequences
            # whose entry is in a stub range — resolve the GOT slot and attribute the API
            # to this branch (mirrors x86 jmp [iat] thunk analysis).
            got_slot = self._resolvePltGotSlot(d, state.start_addr)
            if got_slot is not None and d._handleApiTarget(i_address, got_slot, got_slot, slot=got_slot):
                state.setSanelyEnding(True)
            else:
                jumptable_targets = d.jumptable_analyzer.getJumpTargets(instruction, state)
                for target in jumptable_targets:
                    if d.disassembly.isAddrWithinMemoryImage(target):
                        state.addBlockToQueue(target)
                        state.addCodeRef(i_address, target, by_jump=True)
            state.setNextInstructionReachable(False)
            state.setBlockEndingInstruction(True)
        # else: SEQUENTIAL — engine books it and continues to the next instruction.
        return False
