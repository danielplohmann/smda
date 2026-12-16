#!/usr/bin/python

import logging
import re

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs

from smda.common.arch.ArchBackend import ArchBackend

from .analyzers import ArmIndirectCallAnalyzer, ArmJumpTableAnalyzer, ArmTfIdf, resolveImportStub
from .definitions import (
    A32_INSTRUCTION_SIZE,
    BRANCH_BASES,
    CALL_BASES,
    COMPARE_BRANCH_BASES,
    EXCEPTION_RETURN_BASES,
    IT_MNEMONICS,
    LOAD_MULTIPLE_BASES,
    PC_WRITING_BASES,
    REGISTER_BRANCH_BASES,
    T16_INSTRUCTION_SIZE,
    TABLE_BRANCH_BASES,
    TRAP_BASES,
    a32_branch_target,
    is_a32_prologue,
    is_load_multiple_return,
    is_noreturn_api,
    is_t32_prologue,
    pc_value,
    split_mnemonic,
)
from .FunctionAnalysisState import FunctionAnalysisState
from .FunctionCandidateManager import MODE_DECODED, FunctionCandidateManager

LOGGER = logging.getLogger(__name__)

_HEX_OPERAND = re.compile(r"#(0x[0-9a-fA-F]+|\d+)$")
#: a literal-pool access: ``[pc]`` or ``[pc, #imm]`` (A8.8.64 LDR (literal) and friends)
_PC_RELATIVE_BASES = {"add": "add", "sub": "sub", "adr": "adr", "addw": "add", "subw": "sub"}
_PC_LITERAL = re.compile(r"\[pc(?:, #(-?(?:0x[0-9a-fA-F]+|\d+)))?\]")
_IMMEDIATE = re.compile(r"#(-?(?:0x[0-9a-fA-F]+|\d+))")
#: literal loads and the width of the datum each one reads
_LITERAL_LOAD_SIZES = {
    "ldr": 4,
    "ldrb": 1,
    "ldrsb": 1,
    "ldrh": 2,
    "ldrsh": 2,
    "ldrd": 8,
    "vldr": 8,
    "pld": 0,
    "pli": 0,
}
_VLDR_SIZES = {"h": 2, "s": 4, "d": 8}


def _decodeLazily(engine, code, address, first=16):
    """`engine.disasm_lite(code, address)`, for a reader that mostly stops early.

    capstone decodes the whole buffer before handing out the first instruction, so the first
    `first` are decoded on their own; the rest come from a second, full decode, which keeps
    IT state and every other decoding context exactly as one pass over the buffer has it."""
    decoded = 0
    for item in engine.disasm_lite(code, address, first):
        decoded += 1
        yield item
    if decoded < first:
        return
    for index, item in enumerate(engine.disasm_lite(code, address)):
        if index >= first:
            yield item


class ArmCapstone:
    """One capstone handle per instruction set, switched per function by the disassembler.

    The engine holds a single ``capstone`` attribute and decodes a small window at a time;
    this wrapper gives it the A32 or T32 decoder the current function needs and keeps T32
    IT blocks intact across window boundaries. Capstone only applies an IT instruction's
    conditions to the instructions decoded in the same call, so a window that opens inside
    an IT block is decoded again from the ``it`` itself and the already-seen part dropped.

    Only the traversal calls ``disasm_lite`` here and reads one window at a time, though it
    may hold on to others; the analyzers go to the ``arm`` and ``thumb`` engines directly.
    The IT bookkeeping below relies on that.
    """

    def __init__(self):
        self.arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self.arm.detail = True
        self.thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        self.thumb.detail = True
        # the traversal reads tuples only; with detail on capstone fills it in regardless
        self._arm_lite = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self._thumb_lite = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        self.is_thumb = False
        self.binary_info = None
        self._it_anchor = None
        self._it_remaining = 0
        self._next_address = None
        # an ``it`` has been read from the current window since it was opened or taken over, so
        # capstone may have conditions pending in it. Set whenever _it_remaining is, which
        # covers a window decoded again from its ``it`` as well
        self._window_has_it = False

    @property
    def detail(self):
        return True

    def setThumb(self, is_thumb):
        self.is_thumb = bool(is_thumb)
        self._it_remaining = 0
        self._window_has_it = False
        self._next_address = None

    def current(self):
        return self.thumb if self.is_thumb else self.arm

    def disasm(self, code, offset, count=0):
        return self.current().disasm(code, offset, count)

    def disasm_lite(self, code, offset, count=0):
        engine = self._thumb_lite if self.is_thumb else self._arm_lite
        binary_info = self.binary_info
        if (
            self.is_thumb
            and self._it_remaining
            and offset == self._next_address
            and binary_info is not None
            and self._it_anchor is not None
        ):
            start = self._it_anchor - binary_info.base_addr
            end = offset - binary_info.base_addr + len(code)
            if 0 <= start < end:
                return self._track(engine.disasm_lite(binary_info.binary[start:end], self._it_anchor), offset)
        self._it_remaining = 0
        self._window_has_it = False
        return self._track(engine.disasm_lite(code, offset, count), offset)

    def canKeepWindow(self):
        """Whether the Thumb window that yielded the last instruction can be continued later.

        Only while no ``it`` has been read from it. Capstone applies an IT block inside one
        call, and which instructions use up a slot of it is capstone's business: an ``it``
        inside an IT block does not, nor do some ARMv8 float instructions, so the count kept
        here cannot say whether conditions are still pending behind an ``it``. A fresh call at
        the next address would start without any, and before the first ``it`` so does the rest
        of this window.
        """
        return not self._window_has_it

    def resumeWindow(self, offset):
        """Whether a kept window may stand in for a fresh disasm_lite(code, offset) call.

        A fresh call right behind an IT block that is unfinished by the count kept here goes
        back to the ``it``, so it is left to do that. Any other one starts with no IT block
        open, which is the state a kept window was left in.
        """
        if self._it_remaining and offset == self._next_address:
            return False
        self._it_remaining = 0
        self._window_has_it = False
        return True

    def restOfWindow(self, code, start, offset):
        """What a window decoded fresh over ``code`` at ``start`` holds from ``offset`` on, or None.

        A kept window stops short of where a fresh one at the block's start would have, and a
        Thumb block has to be cut into windows at the same addresses either way, because what
        follows an ``it`` depends on where the call that decoded it began and ended. So a block
        that outruns its kept window gets the remainder of the fresh one before the usual refill.
        """
        if offset - start >= len(code):
            return None
        if self._window_has_it:
            # conditions may be pending at offset, and only a decode from the start has them
            return self._track(self._thumb_lite.disasm_lite(code, start), offset)
        return self._track(self._thumb_lite.disasm_lite(code[offset - start :], offset), offset)

    def _track(self, instructions, offset):
        for ins in instructions:
            if ins[0] < offset:
                continue
            if self.is_thumb:
                if ins[2] in IT_MNEMONICS:
                    self._window_has_it = True
                    self._it_anchor = ins[0]
                    self._it_remaining = len(ins[2]) - 1
                elif self._it_remaining:
                    self._it_remaining -= 1
            self._next_address = ins[0] + ins[1]
            yield ins


class ArmBackend(ArchBackend):
    """AArch32 backend: A32 and T32 (Thumb-2) decoding, interworking and CFG classification.

    Each function is decoded in one instruction set, chosen per entry by the candidate
    manager from the strongest evidence it holds (symbol and pointer bit 0, mapping
    symbols, the instruction that reached it, then the surrounding code). Control flow is
    classified from the capstone mnemonic split into base and condition (A8.3): any
    control transfer carrying a condition other than AL keeps its fall-through.

    A transfer is anything that writes pc (A2.3): the branch instructions, ``bx``/``blx``,
    a load or block load with pc as a destination and a data-processing instruction whose
    destination is pc. Returns are ``bx lr``, ``mov pc, lr`` and a load of pc from the stack
    (``pop {..., pc}``, ``ldm sp!, {..., pc}``, ``ldr pc, [sp], #4``); an ``ldm`` naming pc
    from any other base, as the APCS ``ldmdb fp, {..., pc}`` epilogue does, is also a return.
    """

    name = "arm"
    max_instruction_size = A32_INSTRUCTION_SIZE
    resumes_decode_windows = True

    # --- collaborator factories ------------------------------------------
    def createCapstone(self, bitness):
        del bitness
        return ArmCapstone()

    def decodeWindowGuard(self, disassembler):
        # A32 decodes every instruction on its own; only a Thumb function needs the IT guard
        capstone = disassembler.capstone
        return capstone if capstone is not None and capstone.is_thumb else None

    def createTfIdf(self, bitness):
        return ArmTfIdf(bitness=bitness)

    def createCandidateManager(self, config):
        return FunctionCandidateManager(config)

    def createAnalysisState(self, start_addr, disassembly):
        return FunctionAnalysisState(start_addr, disassembly)

    def createJumpTableAnalyzer(self, disassembler):
        return ArmJumpTableAnalyzer(disassembler)

    def createIndirectCallAnalyzer(self, disassembler):
        return ArmIndirectCallAnalyzer(disassembler)

    def probeBitness(self, disassembly):
        del disassembly
        return 32

    # --- helpers ----------------------------------------------------------
    @staticmethod
    def _immediateTarget(op_str):
        match = _HEX_OPERAND.search(op_str)
        if match is None:
            return None
        return int(match.group(1), 0)

    @staticmethod
    def _endFunction(state):
        state.setSanelyEnding(True)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    @staticmethod
    def _endBlockKeepingFallthrough(state, i_address, i_size):
        # a conditional transfer without a label (a conditional return or register branch)
        # still has two successors; marking the fall-through as a jump target is what makes
        # getBlocks() start a new block there
        fallthrough = i_address + i_size
        state.addCodeRef(i_address, fallthrough, by_jump=True)
        state.addBlockToQueue(fallthrough)
        state.setBlockEndingInstruction(True)

    @staticmethod
    def _entersOtherInstructionSet(d, address, size, thumb):
        fc_manager = d.fc_manager
        strong_starts = fc_manager.getStrongFunctionStarts()
        for addr in range(address, address + size, T16_INSTRUCTION_SIZE):
            if addr in strong_starts and fc_manager.notedThumb(addr, MODE_DECODED) is (not thumb):
                return True
        return False

    @staticmethod
    def _isKnownFunctionStart(d, addr):
        return addr in d.disassembly.functions or addr in d.fc_manager.getStrongFunctionStarts()

    def _callFallthroughFunctionStart(self, d, addr, thumb):
        """The function start a call's fall-through actually is, or None.

        A call to a function that does not return is the last instruction of its caller;
        without a return to stop at, decoding would run on into the next function and merge
        the two. The next function announces itself by independent evidence (a symbol, an
        exception record, an inbound call) or, after padding, by an entry prologue.
        """
        if self._isKnownFunctionStart(d, addr):
            return addr
        fc_manager = d.fc_manager
        step = T16_INSTRUCTION_SIZE if thumb else A32_INSTRUCTION_SIZE
        cursor = addr
        skipped = False
        for _ in range(8):
            if not d.disassembly.isAddrWithinMemoryImage(cursor) or not fc_manager.isPadding(cursor, thumb):
                break
            cursor += step
            skipped = True
        if not skipped:
            return None
        if self._isKnownFunctionStart(d, cursor):
            return cursor
        if (
            thumb
            and cursor % 4 == 0
            and is_t32_prologue(self._halfwordAt(d, cursor) or 0, self._halfwordAt(d, cursor + 2) or 0)
        ):
            return cursor
        if not thumb and cursor % 4 == 0 and is_a32_prologue(self._wordAt(d, cursor) or 0):
            return cursor
        return None

    @staticmethod
    def _bytesAt(d, addr, size):
        if not d.disassembly.isAddrWithinMemoryImage(addr):
            return None
        offset = addr - d.disassembly.binary_info.base_addr
        data = d.disassembly.binary_info.binary[offset : offset + size]
        return data if len(data) == size else None

    @classmethod
    def _wordAt(cls, d, addr):
        data = cls._bytesAt(d, addr, 4)
        return None if data is None else int.from_bytes(data, "little")

    @classmethod
    def _halfwordAt(cls, d, addr):
        data = cls._bytesAt(d, addr, 2)
        return None if data is None else int.from_bytes(data, "little")

    def _alignsPoolBehind(self, d, address):
        """Whether a T32 nop at `address` pads up to a literal pool behind a call that does not
        return: the word behind the nop is zero (a VFP constant wants 8-byte alignment) or a
        pc-relative load ahead of it reads that word."""
        head = self._bytesAt(d, address, 4)
        if not head:
            return False
        if head[:2] == b"\x00\xbf":
            pool = address + 2
        elif head == b"\xaf\xf3\x00\x80":
            pool = address + 4
        else:
            return False
        if self._bytesAt(d, pool, 4) == b"\x00\x00\x00\x00":
            return True
        return bool(d.fc_manager._literalTargets(pool, pool + 4, True))

    _POOL_CALLEE_RUN = 12

    def _calleeEndsInPool(self, d, target, thumb):
        """Whether the callee runs straight, with no branch or return, into a call that its own
        literal pool follows: the compiler knew that call does not return, so neither does
        the callee (Lua's luaM_toobig: load a message, push, call luaG_runerror, pool)."""
        # kept with the candidate manager, which lives as long as one analysis
        pool_callees = d.fc_manager.__dict__.setdefault("_pool_callees", {})
        cached = pool_callees.get(target)
        if cached is not None:
            return cached
        result = False
        data = self._bytesAt(d, target, 4 * self._POOL_CALLEE_RUN)
        literals = set()
        pc_bias = 4 if thumb else 8
        for count, (address, size, mnemonic, op_str) in enumerate(
            d.fc_manager._hoistDecoder(thumb).disasm_lite(bytes(data or b""), target)
        ):
            if count >= self._POOL_CALLEE_RUN:
                break
            base, condition, _ = split_mnemonic(mnemonic)
            match = _PC_LITERAL.search(op_str)
            if match and base.startswith(("ldr", "vldr")):
                literals.add(((address + pc_bias) & ~3) + int(match.group(1) or "0", 0))
            if base in ("bl", "blx") and condition in (None, "al"):
                end = address + size
                if thumb and self._bytesAt(d, end, 2) == b"\x00\xbf":
                    end += 2
                result = end in literals
                break
            if (
                base in BRANCH_BASES
                or base in ("bx", "cbz", "cbnz", "tbb", "tbh", "it", "svc", "udf", "bkpt")
                or base.startswith("it")
                or (condition not in (None, "al"))
                or "pc" in op_str.split(",")[0]
                or (base in ("pop", "ldm", "ldmia") and "pc" in op_str)
            ):
                break
        pool_callees[target] = result
        return result

    @staticmethod
    def _opensUnconditionally(d, start_addr):
        """Whether the word at an A32 start runs unconditionally. Code opens that way; a
        constant such as `0x00000254` decodes as a conditional `andeq` instead."""
        if d.capstone.is_thumb:
            return True
        raw = d.disassembly.getBytes(start_addr, 4)
        return bool(raw) and len(raw) == 4 and raw[3] >> 4 >= 0xE

    @staticmethod
    def _cutFunctionBeforeInstruction(state, previous_address, current_address):
        state.removeCodeRef(previous_address, current_address)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)
        state.endBlock()
        state.setSanelyEnding(True)

    # --- references ---------------------------------------------------------
    def _recordDataRefs(self, d, instruction, state, base, thumb):
        """Literal-pool loads, ``adr``, ``movw``/``movt`` pairs and the ``add rd, pc`` of PIC code.

        The pool word a literal load reads is data inside the code section; recording it
        keeps the gap scan from decoding it as an instruction. A word that holds an address
        of data is recorded as a reference as well, which is how string references are
        reached on ARM, and one that points into code is offered as a function candidate
        in the instruction set its bit 0 names.
        """
        i_address, _i_size, i_mnemonic, i_op_str = instruction
        pending = state.arm_pending
        if "pc" in i_op_str:
            literal = _PC_LITERAL.search(i_op_str)
            if literal is not None and base in _LITERAL_LOAD_SIZES and "!" not in i_op_str:
                size = _LITERAL_LOAD_SIZES[base]
                if base == "vldr":
                    size = _VLDR_SIZES.get(i_op_str[:1], size)
                offset = int(literal.group(1), 0) if literal.group(1) else 0
                pool = pc_value(i_address, thumb, aligned=True) + offset
                if size and d.disassembly.isAddrWithinMemoryImage(pool):
                    # a table to the engine: a path decoded into the pool before this load was
                    # seen (blocks run last-in first-out) is decoded again with the pool known
                    state.addDataRef(i_address, pool, size=size, is_table=True)
                    if size == 4:
                        value = self._wordAt(d, pool)
                        destination = i_op_str.split(",", 1)[0].strip()
                        if value is not None:
                            allow_code = destination != "pc" and d.fc_manager.holdsAddress(pool)
                            self._recordValue(d, state, i_address, value, allow_code=allow_code)
                            pending[destination] = value
                return
            if base in _PC_RELATIVE_BASES and not i_op_str.startswith("pc"):
                # ``adr.w`` reads as ``addw``/``subw rd, pc, #imm``
                self._recordPcRelative(d, instruction, state, _PC_RELATIVE_BASES[base], thumb, pending)
                return
        if base == "adr":
            immediate = _IMMEDIATE.search(i_op_str)
            if immediate is not None:
                value = pc_value(i_address, thumb, aligned=True) + int(immediate.group(1), 0)
                self._recordValue(d, state, i_address, value, pc_relative=True)
            return
        if base in ("movw", "movt", "mov"):
            destination, _, source = i_op_str.partition(",")
            destination = destination.strip()
            immediate = _IMMEDIATE.fullmatch(source.strip())
            if immediate is None:
                pending.pop(destination, None)
                return
            value = int(immediate.group(1), 0) & 0xFFFF
            if base == "movt":
                low = state.arm_movw.pop(destination, None)
                if low is not None:
                    value = (value << 16) | low
                    pending[destination] = value
                    if not self._followedByPcAdd(d, i_address + instruction[1], destination, thumb):
                        # a position-independent ELF cannot hold an absolute address in its code
                        # (no text relocations): there the pair builds a number (lz4's 150000)
                        allow_code = not d.disassembly.binary_info.isPositionIndependentElf()
                        self._recordValue(d, state, i_address, value, allow_code=allow_code)
                return
            if base == "movw":
                state.arm_movw[destination] = value
            pending.pop(destination, None)
            return
        if pending:
            destination = i_op_str.split(",", 1)[0].strip()
            pending.pop(destination, None)

    @staticmethod
    def _followedByPcAdd(d, address, register, thumb):
        """Whether one of the next two instructions adds pc to ``register``: the
        ``movw``/``movt`` pair then built an offset, not an address."""
        data = ArmBackend._bytesAt(d, address, 8)
        if data is None:
            return False
        engine = d.capstone.thumb if thumb else d.capstone.arm
        for _address, _size, mnemonic, op_str in engine.disasm_lite(bytes(data), address, 2):
            operands = [operand.strip() for operand in op_str.split(",")]
            if split_mnemonic(mnemonic)[0] == "add" and "pc" in operands and register in operands:
                return True
            if operands and operands[0] == register:
                return False
        return False

    def _recordPcRelative(self, d, instruction, state, base, thumb, pending):
        i_address, _i_size, _i_mnemonic, i_op_str = instruction
        operands = [operand.strip() for operand in i_op_str.split(",")]
        if len(operands) == 3 and operands[1] == "pc" and operands[2].startswith("#"):
            immediate = int(operands[2][1:], 0)
            value = pc_value(i_address, thumb, aligned=True)
            value = value + immediate if base == "add" else value - immediate
            self._recordValue(d, state, i_address, value, pc_relative=True)
            pending.pop(operands[0], None)
            return
        if base != "add":
            return
        if len(operands) == 2 and operands[1] == "pc":
            register = operands[0]
        elif len(operands) == 3 and operands[1] == "pc" and operands[2] in pending:
            register = operands[2]
        elif len(operands) == 3 and operands[2] == "pc" and operands[1] in pending:
            register = operands[1]
        else:
            return
        literal = pending.pop(register, None)
        pending.pop(operands[0], None)
        if literal is None:
            return
        value = (literal + pc_value(i_address, thumb)) & 0xFFFFFFFF
        self._recordValue(d, state, i_address, value, pc_relative=True)
        pending[operands[0]] = value

    @staticmethod
    def _recordValue(d, state, i_address, value, allow_code=True, pc_relative=False):
        value &= 0xFFFFFFFF
        disassembly = d.disassembly
        if not disassembly.isAddrWithinMemoryImage(value & ~1):
            return
        if not d.fc_manager.isExecutable(value & ~1):
            state.addDataRef(i_address, value)
        elif allow_code:
            d.fc_manager.addPointerCandidate(value, i_address, pc_relative=pc_relative, from_thumb=d.capstone.is_thumb)

    # --- control flow -------------------------------------------------------
    def _analyzeCall(self, d, instruction, state, base, thumb):
        i_address, _i_size, _i_mnemonic, i_op_str = instruction
        state.setLeaf(False)
        target = self._immediateTarget(i_op_str)
        if target is None:
            state.call_register_ins.append(i_address)
            return
        target_thumb = thumb if base == "bl" else not thumb
        if thumb and base == "bl" and self._isFarJumpTarget(d, state, target):
            # Thumb-1 has no long unconditional branch, so clang reaches a block more than 2 KB
            # away with `bl` in any function that saved lr: a jump that clobbers lr, not a call
            state.addBlockToQueue(target)
            state.addCodeRef(i_address, target, by_jump=True)
            state.setNextInstructionReachable(False)
            state.setBlockEndingInstruction(True)
            return False
        slot = self._resolvePltSlot(d, target)
        if slot is not None:
            resolved = d._handleApiTarget(i_address, slot, slot, slot=slot)
            if resolved:
                state.addCodeRef(i_address, target)
                return is_noreturn_api(resolved[1])
        d.fc_manager.addCallCandidate(target, target_thumb, i_address)
        d._handleCallTarget(state, i_address, target)
        if thumb and base == "bl":
            cases = d.jumptable_analyzer.getCaseTargets(instruction, state, target)
            if cases:
                # a switch through a libgcc case helper: the helper returns into a case, and
                # what follows the call is its table
                for case in cases:
                    state.addBlockToQueue(case)
                    state.addCodeRef(i_address, case, by_jump=True)
                state.setNextInstructionReachable(False)
                state.setBlockEndingInstruction(True)
        return False

    _FAR_JUMP_WALK = 512

    def _isFarJumpTarget(self, d, state, target, depth=0, budget=None):
        """Whether a Thumb `bl` lands in the caller's own frame rather than on an entry.

        The code there is read straight on. Undoing a frame it never built ("add sp, #92",
        "pop {r4-r7, pc}" with no push or "sub sp" first) or jumping back into the code already
        decoded for this function says it runs in this function's frame. A push, a sub sp, or
        a return through lr says it is an entry of its own, and anything unclear counts as one.
        """
        if (
            not state.start_addr < target
            or target in d.disassembly.functions
            or target in d.fc_manager.getDeclaredFunctionStarts()
        ):
            return False
        if target in state.instruction_start_bytes:
            # a call into a block this function has already decoded as its own
            return True
        # one step budget for a question and the `bl` chains it follows: nested walks from
        # every call otherwise multiply. A yes is kept per function; a no is not, as the code
        # decoded for the function so far can turn it into a yes later
        verdicts = state.__dict__.setdefault("arm_far_jump_verdicts", set())
        if target in verdicts:
            return True
        if budget is None:
            budget = [self._FAR_JUMP_WALK]
        verdict = self._walkFarJumpTarget(d, state, target, depth, budget)
        if verdict:
            verdicts.add(target)
        return verdict

    def _walkFarJumpTarget(self, d, state, target, depth, budget):
        engine = d.capstone.thumb
        cursor = target
        visited = set()
        steps = 0
        while steps < self._FAR_JUMP_WALK and cursor not in visited:
            visited.add(cursor)
            code = self._bytesAt(d, cursor, 2 * self._FAR_JUMP_WALK + 2)
            if not code:
                return False
            followed = None
            for _address, _size, mnemonic, op_str in _decodeLazily(engine, code, cursor):
                steps += 1
                budget[0] -= 1
                if steps > self._FAR_JUMP_WALK or budget[0] < 0:
                    return False
                base, condition, _ = split_mnemonic(mnemonic)
                if base == "push" or (base == "sub" and op_str.startswith("sp")):
                    return False
                if base == "bx" or (base == "mov" and op_str.startswith("pc")):
                    return False
                if base == "pop" or (base == "add" and op_str.startswith("sp, ")):
                    return True
                if base in ("ldm", "ldmia") and "pc" in op_str:
                    return False
                if base == "bl" and depth < 2:
                    # -Os shares one epilogue between paths and reaches it with `bl` as well
                    callee = self._immediateTarget(op_str)
                    if callee is not None and self._isFarJumpTarget(d, state, callee, depth + 1, budget):
                        return True
                if base == "b" and condition in (None, "al"):
                    destination = self._immediateTarget(op_str)
                    if destination is None:
                        return False
                    if destination == state.start_addr:
                        # a tail call back into the caller's entry (`visit: ...; b.w walk`)
                        # is what a separate function does, not a block of this one
                        return False
                    if destination in state.instruction_start_bytes:
                        return True
                    followed = destination
                    break
            if followed is None:
                return False
            cursor = followed
        return False

    def _analyzeCondBranch(self, d, instruction, state, target):
        i_address, i_size, _i_mnemonic, _i_op_str = instruction
        state.addBlockToQueue(i_address + i_size)
        d.tailcall_analyzer.addJump(i_address, target)
        if target in d.disassembly.functions:
            state.setSanelyEnding(True)
        elif target != state.start_addr and target in d.fc_manager.getDeclaredFunctionStarts():
            # a conditional tailcall into an entry a symbol or unwind record states
            d.fc_manager.noteMode(target, d.capstone.is_thumb)
            state.setSanelyEnding(True)
        elif d.capstone.is_thumb and d.fc_manager.isPredicatedByIt(i_address):
            # a branch an IT block predicates: compilers branch within a function with the
            # conditional encoding and predicate only the tailcall to another one this way
            d.fc_manager.addTailcallCandidate(target, True)
            state.setSanelyEnding(True)
        elif target < state.start_addr and d.fc_manager.continuesCodeBefore(target, d.capstone.is_thumb):
            # back past the own entry into code that runs on from the instructions ahead of it:
            # the body of another function, as libgcc's `__floatdidf` joins `__adddf3`
            state.setSanelyEnding(True)
        elif d.fc_manager.isSharedExit(i_address, target):
            # the check ahead of a hoisted push branching back into the function before
            state.setSanelyEnding(True)
        else:
            state.addBlockToQueue(target)
        state.addCodeRef(i_address, target, by_jump=True)
        state.setBlockEndingInstruction(True)

    @staticmethod
    def _restoresLinkRegister(previous_instruction):
        """Whether the instruction before a branch reloads lr from the stack: the frame is
        gone and the return address is the caller's again, so the branch is a tailcall."""
        if not previous_instruction:
            return False
        base, condition, _ = split_mnemonic(previous_instruction[2])
        if condition not in (None, "al"):
            return False
        op_str = previous_instruction[3]
        if base == "pop" or (base in LOAD_MULTIPLE_BASES and op_str.startswith("sp!")):
            return "lr" in ArmBackend._registerList(op_str)
        return base == "ldr" and op_str.startswith("lr, [sp], #")

    def _isPrologueCandidate(self, d, target):
        candidate = d.fc_manager.getFunctionCandidate(target)
        return candidate is not None and candidate.hasCommonFunctionStart()

    def _analyzeUncondBranch(self, d, instruction, state, target, thumb, previous_instruction=None):
        i_address, _i_size, _i_mnemonic, _i_op_str = instruction
        d.tailcall_analyzer.addJump(i_address, target)
        if target in d.disassembly.functions:
            state.setSanelyEnding(True)
        elif target in d.fc_manager.getStrongFunctionStarts():
            # an entry the image or a call instruction vouches for: a tailcall, and a direct
            # branch does not change the instruction set
            d.fc_manager.noteMode(target, thumb)
            state.setSanelyEnding(True)
        else:
            slot = self._resolvePltSlot(d, target)
            if slot is not None and d._handleApiTarget(i_address, slot, slot, slot=slot):
                state.setSanelyEnding(True)
            elif (
                (state.isFirstInstruction() and target != i_address + instruction[1])
                or target < state.start_addr
                or self._restoresLinkRegister(previous_instruction)
                or self._isPrologueCandidate(d, target)
                or self._isVeneer(d, target, thumb)
            ):
                # a lone branch is a stub into another function (unless it only skips to the next
                # instruction, as unoptimised code does); so is a branch that follows
                # the frame teardown, or lands on code before the entry, on an entry
                # prologue or in a linker veneer
                d.fc_manager.addTailcallCandidate(target, thumb)
                state.setSanelyEnding(True)
            else:
                state.addBlockToQueue(target)
        state.addCodeRef(i_address, target, by_jump=True)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    def _analyzeIndirectJump(self, d, instruction, state, conditional):
        i_address, i_size, _i_mnemonic, i_op_str = instruction
        if not conditional and i_op_str == "pc" and d.capstone.is_thumb:
            target = self._thumbVeneerTarget(d, i_address)
            if target is not None:
                self._analyzeThumbVeneer(d, instruction, state, target)
                return
        stub = resolveImportStub(d, state.start_addr, d.capstone.is_thumb)
        if stub is not None and stub[0] == i_address + i_size:
            state.setThunkCall(True)
            if stub[1] is not None and d._handleApiTarget(i_address, stub[1], stub[2], slot=stub[1]):
                state.setSanelyEnding(True)
            elif stub[1] is None and self._isCodeAddress(d, stub[2] & ~1):
                d.fc_manager.addTailcallCandidate(stub[2] & ~1, bool(stub[2] & 1))
                state.addCodeRef(i_address, stub[2] & ~1, by_jump=True)
                state.setSanelyEnding(True)
        else:
            targets = d.jumptable_analyzer.getJumpTargets(instruction, state)
            self._followDispatch(d, state, i_address, targets)
            if not targets:
                state.arm_indirect_jumps.append(i_address)
                state.deferred_dispatches.append(instruction)
                state.setSanelyEnding(True)
        if conditional:
            self._endBlockKeepingFallthrough(state, i_address, i_size)
        else:
            state.setNextInstructionReachable(False)
            state.setBlockEndingInstruction(True)

    @staticmethod
    def _registerList(op_str):
        start = op_str.find("{")
        end = op_str.find("}", start)
        if start < 0 or end < 0:
            return ()
        return tuple(reg.strip() for reg in op_str[start + 1 : end].split(","))

    def _analyzeReturn(self, state, instruction, conditional):
        i_address, i_size, _i_mnemonic, _i_op_str = instruction
        if conditional:
            state.setSanelyEnding(True)
            self._endBlockKeepingFallthrough(state, i_address, i_size)
        else:
            self._endFunction(state)

    @staticmethod
    def _isCodeAddress(d, addr):
        return d.disassembly.isAddrWithinMemoryImage(addr) and d.fc_manager._passesCodeFilter(addr)

    def _isVeneer(self, d, target, thumb):
        stub = resolveImportStub(d, target, thumb)
        return stub is not None and stub[1] is None and self._isCodeAddress(d, stub[2] & ~1)

    def _resolvePltSlot(self, d, target):
        ranges = self._getImportStubRanges(d.disassembly.binary_info)
        thumb = d.fc_manager.isThumb(target)
        if not any(start <= target < end for start, end in ranges):
            # a Thumb caller reaches an A32 PLT entry through a veneer of its own
            veneer, target = target, self._thumbVeneerTarget(d, target)
            if target is None or not any(start <= target < end for start, end in ranges):
                return None
            d.fc_manager.noteMode(veneer, True)
            thumb = False
        stub = resolveImportStub(d, target, thumb)
        return stub[1] if stub is not None else None

    @classmethod
    def _thumbVeneerTarget(cls, d, address):
        """Destination of the Thumb-to-A32 veneer at ``address``, or None.

        The veneer is ``bx pc``, which continues in A32 at the next word (padded with a
        ``nop`` when ``bx pc`` is not word aligned), followed by an A32 ``b``. The two halves
        are one stub in two instruction sets, not two functions.
        """
        if cls._bytesAt(d, address, 2) != b"\x78\x47":
            return None
        arm_address = pc_value(address, True, aligned=True)
        word = cls._wordAt(d, arm_address)
        if word is None or (word & 0xFF000000) != 0xEA000000:
            return None
        return a32_branch_target(word, arm_address)[0]

    def _analyzeThumbVeneer(self, d, instruction, state, target):
        i_address, i_size = instruction[0], instruction[1]
        state.setThunkCall(True)
        # the A32 half cannot be booked in a Thumb function; claiming it keeps the gap
        # sweep from reporting it as a function of its own
        arm_end = pc_value(i_address, True, aligned=True) + A32_INSTRUCTION_SIZE
        state.addDataRef(i_address, i_address + i_size, size=arm_end - i_address - i_size)
        slot = self._resolvePltSlot(d, i_address)
        if slot is not None and d._handleApiTarget(i_address, slot, slot, slot=slot):
            state.addCodeRef(i_address, target, by_jump=True)
        elif self._isCodeAddress(d, target):
            d.fc_manager.addTailcallCandidate(target, False)
            state.addCodeRef(i_address, target, by_jump=True)
        state.setSanelyEnding(True)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    # --- engine entry point ----------------------------------------------
    def resumeAnalysis(self, disassembler, state):
        pending = state.deferred_dispatches
        state.deferred_dispatches = []
        for instruction in pending:
            targets = disassembler.jumptable_analyzer.getDeferredTargets(instruction, state)
            if targets:
                self._followDispatch(disassembler, state, instruction[0], targets)
                state.arm_indirect_jumps.remove(instruction[0])
            else:
                state.deferred_dispatches.append(instruction)
        return state.hasUnprocessedBlocks()

    def analyzeInstruction(self, disassembler, instruction, state, previous_instruction, start_addr):
        del start_addr
        d = disassembler
        i_address, i_size, i_mnemonic, i_op_str = instruction
        thumb = d.capstone.is_thumb
        base, condition, _sets_flags = split_mnemonic(i_mnemonic)
        conditional = condition is not None and condition != "al"
        if previous_instruction is None:
            state.arm_pending.clear()
            state.arm_movw.clear()
            if state.arm_declared is None:
                state.arm_declared = state.start_addr in d.fc_manager.getDeclaredFunctionStarts()
        go_image = d.fc_manager.isGoImage()
        if go_image:
            # Go's A32 nop is ``andeq r0, r0, r0``, the all-zero word: the compiler emits one
            # for an inline mark without an instruction to sit on and after a final call that
            # does not return, so a zero word is code there
            state.suspicious_ins_count = 0
            if previous_instruction is not None and d.fc_manager.isGoFunctionStart(i_address):
                # pclntab is complete: running into a listed start leaves the function, as the
                # runtime's crash stubs (a store to a bad address) do
                self._cutFunctionBeforeInstruction(state, previous_instruction[0], i_address)
                return True

        self._recordDataRefs(d, instruction, state, base, thumb)

        if previous_instruction is not None and i_address != state.start_addr:
            if i_address in d.fc_manager.getDeclaredFunctionStarts() and i_address not in d.disassembly.code_map:
                # the code runs into an entry a symbol or unwind record states, not decoded yet:
                # that is another function, which this one reaches by falling through
                if d.config.RESOLVE_TAILCALLS:
                    d.fc_manager.addTailcallCandidate(i_address, thumb)
                self._cutFunctionBeforeInstruction(state, previous_instruction[0], i_address)
                return True

            if (
                i_address in d.disassembly.functions
                and previous_instruction[0] + previous_instruction[1] == i_address
                and d.fc_manager.isThumb(i_address) == d.capstone.is_thumb
                and self._opensUnconditionally(d, state.start_addr)
            ):
                # running into the entry of a function already recovered: a second entry point
                # ahead of it, as libgcc's `__aeabi_dsub` (`eor` the sign, then `__adddf3`). One
                # read in the other instruction set is a misread this decoding replaces.
                self._cutFunctionBeforeInstruction(state, previous_instruction[0], i_address)
                return True

            if self._entersOtherInstructionSet(d, i_address, i_size, thumb):
                # a start a decoded call or the image puts in the other instruction set begins
                # here: no function changes its instruction set without a branch, so this one
                # has ended
                self._cutFunctionBeforeInstruction(state, previous_instruction[0], i_address)
                return True

            if (
                go_image
                and not thumb
                and previous_instruction[0] + previous_instruction[1] == i_address
                and self._bytesAt(d, i_address, i_size) == b"\x00\x00\x00\x00"
                and split_mnemonic(previous_instruction[2])[0] not in ("bl", "blx")
                and d.fc_manager.isGoPaddingUntilNextStart(i_address)
            ):
                # Go pads between functions with zero words; running into one past an
                # instruction that faults (`runtime.abort` loads from address 0) leaves the
                # function. Go 1.16 also puts a zero word inside bodies (before an inlined
                # `nanotime1` call), so only zeros that run up to the next listed start are padding
                self._cutFunctionBeforeInstruction(state, previous_instruction[0], i_address)
                return True

        if previous_instruction is not None:
            previous_base, previous_condition, _ = split_mnemonic(previous_instruction[2])
            if (
                previous_base in ("bl", "blx")
                and previous_condition in (None, "al")
                and self._immediateTarget(previous_instruction[3]) is not None
            ):
                if (
                    i_address in state.data_bytes
                    or i_address in d.disassembly.data_map
                    or (not go_image and not any(self._bytesAt(d, i_address, i_size) or b"\x01"))
                    or (not go_image and thumb and self._alignsPoolBehind(d, i_address))
                    or (
                        not go_image
                        and self._calleeEndsInPool(
                            d,
                            self._immediateTarget(previous_instruction[3]) & ~1,
                            thumb == (previous_base == "bl"),
                        )
                    )
                ):
                    # the call is followed by a literal this code loads, or by a zero word that
                    # no compiler emits as an instruction (``movs r0, r0`` / ``andeq r0, r0, r0``):
                    # the callee does not return, and the compiler placed a pool straight after
                    # the call. The load reading the pool may sit in a block not decoded yet.
                    self._cutFunctionBeforeInstruction(state, previous_instruction[0], i_address)
                    return True
                boundary = self._callFallthroughFunctionStart(d, i_address, thumb)
                if boundary is not None:
                    if d.config.RESOLVE_TAILCALLS:
                        d.fc_manager.addTailcallCandidate(boundary, thumb)
                    self._cutFunctionBeforeInstruction(state, previous_instruction[0], i_address)
                    return True
                if d.fc_manager.isTrap(i_address, thumb):
                    # the linker's fill or a trap right behind the call (lld pads to the next
                    # section with ``0xd4d4``, which decodes as ``bmi``): the callee does not return
                    self._cutFunctionBeforeInstruction(state, previous_instruction[0], i_address)
                    return True

        if base in BRANCH_BASES:
            target = self._immediateTarget(i_op_str)
            if target is None:
                return False
            if not d.disassembly.isAddrWithinMemoryImage(target):
                # nothing to follow; the function is refused when it is finalized
                if conditional:
                    self._endBlockKeepingFallthrough(state, i_address, i_size)
                else:
                    state.setNextInstructionReachable(False)
                    state.setBlockEndingInstruction(True)
            elif conditional:
                self._analyzeCondBranch(d, instruction, state, target)
            else:
                self._analyzeUncondBranch(d, instruction, state, target, thumb, previous_instruction)
        elif base in COMPARE_BRANCH_BASES:
            target = self._immediateTarget(i_op_str)
            if target is not None:
                self._analyzeCondBranch(d, instruction, state, target)
        elif base in CALL_BASES:
            if self._analyzeCall(d, instruction, state, base, thumb) and not conditional:
                # an import that never returns: what follows the call is not this path's code
                state.setNextInstructionReachable(False)
                state.setBlockEndingInstruction(True)
            elif not conditional and self._isDataAfterCall(d, state, i_address + i_size, thumb):
                # a literal this function loads, or a word no instruction set decodes, right
                # behind the call: the callee does not return
                state.setNextInstructionReachable(False)
                state.setBlockEndingInstruction(True)
                state.setSanelyEnding(True)
        elif base in REGISTER_BRANCH_BASES:
            if i_op_str == "lr":
                self._analyzeReturn(state, instruction, conditional)
            elif self._isLinkedBranch(previous_instruction):
                state.setLeaf(False)
                state.call_register_ins.append(i_address)
            else:
                self._analyzeIndirectJump(d, instruction, state, conditional)
        elif base in TABLE_BRANCH_BASES:
            self._analyzeIndirectJump(d, instruction, state, conditional)
        elif base in LOAD_MULTIPLE_BASES:
            if is_load_multiple_return(base, i_op_str):
                self._analyzeReturn(state, instruction, conditional)
        elif base in PC_WRITING_BASES and i_op_str.startswith("pc,"):
            self._analyzePcWrite(d, instruction, state, base, conditional, previous_instruction)
        elif base in TRAP_BASES or base in EXCEPTION_RETURN_BASES:
            if conditional:
                self._endBlockKeepingFallthrough(state, i_address, i_size)
            else:
                if base == "bkpt" and d.capstone.is_thumb and i_size == 2:
                    following = self._bytesAt(d, i_address + 2, 2)
                    if following and len(following) == 2 and int.from_bytes(following, "little") == 0xE7FD:
                        # clang's abort() is `bkpt #0; b .-2`: the branch back is part of it
                        state.addUnreferencedBlock(i_address + 2)
                self._endFunction(state)
        return False

    def _isDataAfterCall(self, d, state, address, thumb):
        if address in state.data_bytes or address in d.disassembly.data_map:
            return True
        data = self._bytesAt(d, address, 4)
        if not data or len(data) != 4:
            return False
        engine = d.capstone.thumb if thumb else d.capstone.arm
        return next(engine.disasm_lite(bytes(data), address, 1), None) is None

    @staticmethod
    def _isLinkedBranch(previous_instruction):
        """Whether the previous instruction set lr for this transfer to return to.

        Before BLX <register> existed (ARMv5T), an indirect call was ``mov lr, pc``
        followed by a ``bx`` or pc-writing load; in A32 pc reads as the ``mov``'s address
        plus 8, which is exactly the instruction after the branch.
        """
        if previous_instruction is None:
            return False
        base, _condition, _ = split_mnemonic(previous_instruction[2])
        return base == "mov" and previous_instruction[3].replace(" ", "") == "lr,pc"

    def _analyzePcWrite(self, d, instruction, state, base, conditional, previous_instruction):
        i_address, i_size, _i_mnemonic, i_op_str = instruction
        operands = [operand.strip() for operand in i_op_str.split(",")]
        if self._isLinkedBranch(previous_instruction):
            state.setLeaf(False)
            state.call_register_ins.append(i_address)
            return
        if base == "mov" and operands[1:] == ["lr"]:
            self._analyzeReturn(state, instruction, conditional)
            return
        if base == "ldr" and len(operands) >= 2 and operands[1].startswith("[sp"):
            self._analyzeReturn(state, instruction, conditional)
            return
        if _sets_flags_to_pc(instruction) and "lr" in operands[1:]:
            # subs pc, lr, #imm / movs pc, lr: exception return (B9.3.20)
            self._analyzeReturn(state, instruction, conditional)
            return
        if base == "ldr" and len(operands) == 2 and _PC_LITERAL.fullmatch(operands[1]):
            # ldr pc, [pc, #imm]: an absolute branch through the literal pool (veneers)
            thumb = d.capstone.is_thumb
            offset = _PC_LITERAL.fullmatch(operands[1]).group(1)
            pool = pc_value(i_address, thumb, aligned=True) + (int(offset, 0) if offset else 0)
            value = self._wordAt(d, pool)
            if value is not None and d.disassembly.isAddrWithinMemoryImage(value & ~1):
                target = value & ~1
                d.fc_manager.addTailcallCandidate(target, bool(value & 1))
                state.addCodeRef(i_address, target, by_jump=True)
                if conditional:
                    self._endBlockKeepingFallthrough(state, i_address, i_size)
                else:
                    self._endFunction(state)
                return
        self._analyzeIndirectJump(d, instruction, state, conditional)


def _sets_flags_to_pc(instruction):
    mnemonic = instruction[2]
    base, _condition, sets_flags = split_mnemonic(mnemonic)
    return sets_flags and base in ("sub", "mov", "add", "rsb", "and", "orr", "eor", "bic", "mvn", "adc", "sbc", "rsc")
