#!/usr/bin/python

import logging
import re
import struct

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from smda.common.arch.ArchBackend import ArchBackend
from smda.common.noreturn import is_noreturn_api
from smda.utility.ElfFileLoader import ElfFileLoader

from .BitnessAnalyzer import BitnessAnalyzer
from .definitions import (
    CALL_INS,
    CJMP_INS,
    GAP_SEQUENCE_FIRST_BYTES,
    GAP_SEQUENCES,
    JMP_INS,
    LOOP_INS,
    MAX_GAP_SEQUENCE_LENGTH,
    REGS_32BIT,
    REGS_64BIT,
    RET_INS,
    SYSTEM_RETURN_INS,
    TRAP_INS,
    canonicalRegister,
    stripFlatSegmentOverride,
)
from .FunctionAnalysisState import FunctionAnalysisState
from .FunctionCandidateManager import FunctionCandidateManager
from .IndirectCallAnalyzer import IndirectCallAnalyzer
from .JumpTableAnalyzer import JumpTableAnalyzer
from .MnemonicTfIdf import MnemonicTfIdf
from .NoreturnAnalyzer import NoreturnAnalyzer

LOGGER = logging.getLogger(__name__)

# what MSVC and a toolchain that emits CET landing pads align a function entry to
_ENTRY_ALIGNMENT = 16
# the filler a compiler pads up to an aligned function entry with
_ALIGNMENT_PADDING = frozenset((0xCC, 0x90))
# what sits in front of a function that a tail jump reaches: fill or the return of the one before
_TAIL_ENTRY_PRECEDERS = frozenset((0xCC, 0x90, 0xC3))
# a stub that loads arguments and jumps on: how long it may be and what it may do
_ARGUMENT_STUB_LENGTH = 4
_ARGUMENT_STUB_MNEMONICS = frozenset(("mov", "movzx", "movsx", "movsxd", "lea", "xor"))


def _endsEpilogue(body, position, bitness):
    """Whether the bytes before `position` end an epilogue: a pop of a callee-saved register,
    `leave`, or the add that frees the frame."""
    if position >= 1 and body[position - 1] in (0x5B, 0x5D, 0x5E, 0x5F, 0xC9):
        return True
    if bitness == 64:
        if position >= 2 and body[position - 2] == 0x41 and 0x5C <= body[position - 1] <= 0x5F:
            return True
        if position >= 4 and body[position - 4 : position - 1] == b"\x48\x83\xc4":
            return True
        return position >= 7 and body[position - 7 : position - 4] == b"\x48\x81\xc4"
    if position >= 3 and body[position - 3 : position - 1] == b"\x83\xc4":
        return True
    return position >= 6 and body[position - 6 : position - 4] == b"\x81\xc4"


# the multi-byte nops compilers and assemblers align with, longest first so a shorter
# form that is the tail of a longer one does not split it
_MULTI_BYTE_NOPS = tuple(
    sorted(
        (
            b"\x66\x90",
            b"\x0f\x1f\x00",
            b"\x0f\x1f\x40\x00",
            b"\x0f\x1f\x44\x00\x00",
            b"\x66\x0f\x1f\x44\x00\x00",
            b"\x0f\x1f\x80\x00\x00\x00\x00",
            b"\x0f\x1f\x84\x00\x00\x00\x00\x00",
            b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00",
            # gcc pads with up to five more operand-size prefixes on the longest form
            *(b"\x66" * count + b"\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00" for count in range(6, 0, -1)),
        ),
        key=len,
        reverse=True,
    )
)
_LONGEST_NOP = max(len(nop) for nop in _MULTI_BYTE_NOPS)
# how far back the fill in front of an entry is followed to the end of the code before it
_FLOW_END_LOOKBACK = 0x40
# an MSVC x86 SEH scope table: at most this many records, its blocks this far behind the entry
_SCOPE_TABLE_MAX_RECORDS = 32
_SCOPE_BLOCK_REACH = 0x4000
# MSVC x86 C++ EH: FuncInfo magics (VC6, VC7 with ES type list, VC8 with EH flags), how far into
# the handler stub `mov eax, FuncInfo` sits (behind MSVC's /GS check), and a bound on map sizes
_CXX_FUNCINFO_MAGICS = frozenset((0x19930520, 0x19930521, 0x19930522))
_CXX_EH_STUB_REACH = 0x30
# incremental linking tables sit apart from the code they stand in for
_THUNK_TABLE_DISTANCE = 0x10000
_CXX_EH_MAX_ENTRIES = 1024


def _endsInMultiByteNop(window):
    return bool(window) and any(window.endswith(nop) for nop in _MULTI_BYTE_NOPS)


def _paddingFollowsFlowEnd(d, target):
    """Whether the fill in front of `target` follows a return or an unconditional jump, as
    between functions, and not code running on into it, as ahead of an aligned loop head."""
    window = d.disassembly.getBytes(target - _FLOW_END_LOOKBACK, _FLOW_END_LOOKBACK)
    if not window or len(window) != _FLOW_END_LOOKBACK:
        return False
    end = len(window)
    while end > 0:
        if window[end - 1] in (0x90, 0xCC):
            end -= 1
            continue
        nop = next((nop for nop in _MULTI_BYTE_NOPS if window[:end].endswith(nop)), None)
        if nop is None:
            break
        end -= len(nop)
    if end == len(window):
        return window[-1] == 0xC3
    return (
        (end >= 1 and window[end - 1] == 0xC3)
        or (end >= 3 and window[end - 3] == 0xC2)
        or (end >= 5 and window[end - 5] == 0xE9)
        or (end >= 2 and window[end - 2] == 0xEB)
    )


def _deadReturnFollows(tail):
    """Whether `tail` opens with an epilogue down to a `ret`: the dead exit MSVC keeps behind
    a __fastfail, still part of the function."""
    position = 0
    while tail and position < len(tail):
        if tail[position] == 0xC3:
            return True
        if 0x58 <= tail[position] <= 0x5F or tail[position] == 0xC9:
            position += 1
        elif tail[position] == 0x41 and position + 1 < len(tail) and 0x58 <= tail[position + 1] <= 0x5F:
            position += 2
        else:
            return False
    return False


def _isPaddedEntry(d, target):
    """Whether `target` sits behind padding or a return and opens by saving registers."""
    if not _paddingFollowsFlowEnd(d, target):
        return False
    head = d.disassembly.getBytes(target, 5)
    return bool(head) and len(head) == 5 and _savesCalleeRegisters(head)


def _savesCalleeRegisters(head):
    """Whether `head` opens with a push of a callee-saved register or a frame allocation,
    behind a hotpatch `mov edi, edi` or `xchg ax, ax` if there is one."""
    if head[:2] in (b"\x8b\xff", b"\x66\x90"):
        head = head[2:]
    if head[0] in (0x53, 0x55, 0x56, 0x57):
        return True
    if head[0] == 0x41 and 0x54 <= head[1] <= 0x57:
        return True
    if head[0] == 0x48:
        head = head[1:]
    return head[:2] in (b"\x83\xec", b"\x81\xec")


_GAP_SEQUENCE_FIRST_BYTE_VALUES = frozenset(first_byte[0] for first_byte in GAP_SEQUENCE_FIRST_BYTES)
# how far past a call a Go stack check reloads its spilled arguments before jumping back
_REENTRY_WINDOW = 128
_NORETURN_IMPORT = "import"
_NORETURN_LOCAL = "local"
_STRAIGHT_RUN_BREAKERS = frozenset(("call", "lcall", "push", "loop", "loope", "loopne", "int"))
_ZERO_EXTENDING_MOVES = frozenset((b"\x89\xc0", b"\x8b\xc0", b"\x89\xff", b"\x8b\xff", b"\x89\xc9", b"\x8b\xc9"))
_TRAP_OPCODES = (b"\x0f\x0b", b"\x0f\xb9")
# how far behind its entry an early-return body is taken back from a function of its own
_BODY_REACH = 0x100
_RET = 0xC3

# a call/jmp through a pointer slot the sample computes itself ("dword ptr [ebx + 0x2c]"),
# the shape a runtime-built import table is used through. An index register is excluded on
# purpose: the slot is then not a single address, and those operands belong to jump tables.
# capstone prints a displacement below 10 as a bare decimal digit, so "[esi + 8]" - the most
# common slot stride - has no 0x prefix to match on.
# an absolute memory operand: "dword ptr [0x401000]", "[0x401000]". A base or index
# register, or a rip-relative displacement, makes the effective address unknown here, so
# those forms deliberately do not match.
# A bracket whose first character is a hex prefix or a lone decimal digit: the only two forms
# the full operand pattern below can accept. Scanning for that once over the whole operand
# string is cheaper than splitting it and matching each part, and this runs per instruction.
ABSOLUTE_OPERAND_HINT = re.compile(r"\[(?:0x|[0-9]\])")

ABSOLUTE_MEM_OPERAND_RE = re.compile(
    r"^(?:(?P<width>byte|word|dword|qword|xword|tbyte|xmmword|ymmword|zmmword) ptr )?"
    r"\[(?P<address>0x[0-9a-fA-F]{1,16}|[0-9])\]$"
)

# What each size keyword capstone prints is worth in bytes, so a reference covers the whole
# datum rather than only its first byte. Both 80-bit keywords are here and they are not
# interchangeable: capstone prints `xword ptr` for the x87 extended-precision operand of
# fld/fstp, and `tbyte ptr` only for the packed-BCD operand of fbld/fbstp. An operand capstone
# prints with no size keyword names no width, and stays at one byte.
_OPERAND_WIDTHS = {
    "byte": 1,
    "word": 2,
    "dword": 4,
    "qword": 8,
    "xword": 10,
    "tbyte": 10,
    "xmmword": 16,
    "ymmword": 32,
    "zmmword": 64,
}

MEM_REG_SLOT_RE = re.compile(
    r"^(?P<size>dword|qword) ptr \[(?P<reg>[a-z][a-z0-9]{1,3})"
    r"(?: (?P<sign>[+-]) (?P<disp>0x[0-9a-f]{1,16}|[0-9]))?\]$"
)

# a load of an import slot into a register: "mov rax, qword ptr [rip + 0x...]" (64-bit) or
# "mov eax, dword ptr [0x...]" (32-bit). The memory operand must be the source - a store to a
# slot is IAT patching, which is a different fact and is deliberately not recorded here.
IMPORT_SLOT_LOAD_RE = re.compile(
    r"^[a-z][a-z0-9]{1,4}, (?P<size>dword|qword) ptr \[(?P<rip>rip [+-] )?0x[0-9a-f]{1,16}\]$"
)

SYSCALL_BACKTRACK_BOUNDARY = (
    set(CALL_INS)
    | set(JMP_INS)
    | set(CJMP_INS)
    | set(LOOP_INS)
    | set(RET_INS)
    | {"syscall", "sysenter", "int", "int3", "hlt"}
)

SYSCALL_IMPLICIT_RAX_WRITERS = {
    "cpuid",
    "rdtsc",
    "rdtscp",
    "rdmsr",
    "rdpmc",
    "xgetbv",
    "lodsb",
    "lodsw",
    "lodsd",
    "lodsq",
    "cbw",
    "cwde",
    "cdqe",
    "lahf",
    "xlat",
    "xlatb",
    "mul",
    "div",
    "idiv",
    "in",
    "ins",
    "insb",
    "insw",
    "insd",
    "cmpxchg",
    "cmpxchg8b",
    "cmpxchg16b",
    "aaa",
    "aas",
    "aad",
    "aam",
    "daa",
    "das",
    # capstone spells the 32-bit pop-all forms popal/popad and popaw; both restore eax
    # from the stack with no explicit operand, so nothing else here can see the write.
    "popal",
    "popaw",
}

SYSCALL_READ_ONLY_INS = {"cmp", "test", "push", "bt"}

# process-terminating syscall numbers (Linux x86_64 syscall convention: rax/eax)
SYSCALL_EXIT_NUMBERS = {60, 231}  # exit, exit_group
# process-terminating syscall numbers via the 32-bit ABI int 0x80 gate (always eax, even
# from a 64-bit process)
INT80_EXIT_NUMBERS = {1, 252}  # exit, exit_group

# hoisted membership tables for the per-instruction dispatch in analyzeInstruction()
_TRAP_TERMINATOR_INS = TRAP_INS | SYSTEM_RETURN_INS
# `00 00`: what zeroed data decodes to
_ZERO_FILL_OPERANDS = frozenset(("byte ptr [rax], al", "byte ptr [eax], al"))
_SYSCALL_INS = frozenset({"syscall"})

_KIND_CALL, _KIND_JMP, _KIND_LOOP, _KIND_CJMP, _KIND_RET, _KIND_TRAP, _KIND_SYSCALL = range(7)
_KIND_TABLES = (
    (CALL_INS, _KIND_CALL),
    (JMP_INS, _KIND_JMP),
    (LOOP_INS, _KIND_LOOP),
    (CJMP_INS, _KIND_CJMP),
    (RET_INS, _KIND_RET),
    (_TRAP_TERMINATOR_INS, _KIND_TRAP),
    (_SYSCALL_INS, _KIND_SYSCALL),
)
# one lookup replaces the membership chain that 77% of instructions fell all the way through;
# collapsing to a single dict is only valid while the tables stay disjoint
_INS_KIND = {mnemonic: kind for table, kind in _KIND_TABLES for mnemonic in table}
if len(_INS_KIND) != sum(len(table) for table, _ in _KIND_TABLES):
    raise AssertionError("intel control-flow mnemonic tables overlap")


_UNSETTLED = object()
# a function no unwind record or declared routine start can end early
_UNWATCHED = (None, frozenset())


# the filler encodings by their first byte, longest first: the first one a window starts
# with is the one a step-by-step read takes
def _gapSequencesByFirstByte():
    table: dict[int, list[bytes]] = {}
    for sequence in sorted((s for sequences in GAP_SEQUENCES.values() for s in sequences), key=len, reverse=True):
        table.setdefault(sequence[0], []).append(sequence)
    return table


_GAP_SEQUENCES_BY_FIRST_BYTE = _gapSequencesByFirstByte()
# the first two bytes of each filler encoding (one for the single-byte fillers): `mov ecx, [ebp-8]`
# shares its first byte with `mov edi, edi` but not its second
_GAP_SEQUENCE_OPENINGS = frozenset(s[:2] for sequences in GAP_SEQUENCES.values() for s in sequences)


def _gapSequenceAt(window, offset, end):
    """Length of the longest filler encoding at `offset` that ends by `end`, or 0."""
    if offset >= end:
        return 0
    for sequence in _GAP_SEQUENCES_BY_FIRST_BYTE.get(window[offset], ()):
        if window.startswith(sequence, offset, end):
            return len(sequence)
    return 0


# one-byte opcodes whose next byte is a ModRM: a `c3` behind one of them is no `ret`
_MODRM_OPCODES = frozenset(
    [op for row in range(0x00, 0x40, 0x08) for op in range(row, row + 4)]
    + list(range(0x84, 0x8C))
    + [0x8D, 0xD0, 0xD1, 0xD2, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF]
)


def _behindFlowEnd(d, address):
    """Whether `address` sits behind an int3 run or a `ret`.

    One byte alone says little: `c3` and `cc` are also the last byte of `mov ebx, eax` or of
    a `[ebp - 0x34]` operand, so the byte before it has to fit as well."""
    before = d.disassembly.getBytes(address - 3, 3)
    if not before or len(before) != 3:
        return False
    before = bytes(before)
    if before[2] == 0xCC:
        # an int3 run, or a single one behind a return or a short jump
        return before[1] in (0xCC, 0xC3) or before[0] == 0xEB
    # `c3` as a register-register ModRM byte: `mov ebx, eax` is `89 c3`
    return before[2] == 0xC3 and before[1] not in _MODRM_OPCODES


def _behindFill(d, address):
    """Whether alignment fill (an int3 or nop run, or a multi-byte nop) ends right at `address`."""
    before = d.disassembly.getBytes(address - 2, 2)
    if before and len(before) == 2 and before in (b"\xcc\xcc", b"\x90\x90"):
        return True
    return _endsInMultiByteNop(d.disassembly.getBytes(address - _LONGEST_NOP, _LONGEST_NOP))


def _returnsConstant(code):
    """Whether `code` opens with `mov eax, imm32; ret`, `xor eax, eax; ret` or
    `push imm8; pop eax; ret`: a getter that returns a constant."""
    if not code:
        return False
    code = bytes(code)
    return (
        (len(code) >= 6 and code[0] == 0xB8 and code[5] == 0xC3)
        or code[:3] in (b"\x31\xc0\xc3", b"\x33\xc0\xc3")
        or (len(code) >= 4 and code[0] == 0x6A and code[2:4] == b"\x58\xc3")
    )


def _fillRunReaches(d, address, declared):
    """Whether alignment fill starting at `address` runs up to a declared routine start.

    Compilers pad with one long nop or several, so the run is followed to its end."""
    for _ in range(8):
        if address in declared:
            return True
        for size in range(MAX_GAP_SEQUENCE_LENGTH, 0, -1):
            if d.disassembly.getBytes(address, size) in GAP_SEQUENCES.get(size, ()):
                address += size
                break
        else:
            return False
    return False


class X86Backend(ArchBackend):
    """x86/x64 backend: capstone setup, x86 collaborators and the x86 control-flow
    semantics (call/jmp/cond-jmp/loop/ret classification plus the push-ret,
    syscall-exit and alignment-after-call idioms) used by the recursive engine."""

    name = "intel"
    # maximum x86/x64 instruction size in bytes (used to size the look-ahead window)
    max_instruction_size = 15
    resumes_decode_windows = True

    # --- collaborator factories ------------------------------------------
    def createCapstone(self, bitness):
        return Cs(CS_ARCH_X86, CS_MODE_64) if bitness == 64 else Cs(CS_ARCH_X86, CS_MODE_32)

    def createTfIdf(self, bitness):
        return MnemonicTfIdf(bitness=64) if bitness == 64 else MnemonicTfIdf(bitness=32)

    def createCandidateManager(self, config):
        return FunctionCandidateManager(config)

    def createAnalysisState(self, start_addr, disassembly):
        return FunctionAnalysisState(start_addr, disassembly)

    def createJumpTableAnalyzer(self, disassembler):
        return JumpTableAnalyzer(disassembler)

    def createIndirectCallAnalyzer(self, disassembler):
        return IndirectCallAnalyzer(disassembler)

    def probeBitness(self, disassembly):
        return BitnessAnalyzer().determineBitnessFromDisassembly(disassembly)

    @staticmethod
    def _getElfGotBases(binary_info):
        if not hasattr(binary_info, "_elf_got_bases"):
            binary_info._elf_got_bases = ElfFileLoader.getGotBases(
                binary_info.raw_data or binary_info.binary,
                parsed=binary_info.getLiefBinary(),
            )
        return binary_info._elf_got_bases

    @classmethod
    def _resolveImportSlot(cls, d, target):
        binary_info = d.disassembly.binary_info
        if not any(start <= target < end for start, end in cls._getImportStubRanges(binary_info)):
            return None

        for address, size, mnemonic, op_str in d.capstone.disasm_lite(d.getDisasmWindowBuffer(target), target):
            mnemonic = mnemonic.split(" ")[-1]
            if mnemonic in ("endbr32", "endbr64", "nop"):
                continue
            if mnemonic != "jmp":
                return None
            op_str = stripFlatSegmentOverride(op_str)
            if op_str.startswith("qword ptr [rip"):
                return address + size + d.getReferencedAddr(op_str)
            if op_str.startswith("dword ptr [0x"):
                return d.getReferencedAddr(op_str)
            if op_str.startswith("dword ptr [ebx"):
                displacement = d.getReferencedAddr(op_str)
                candidates = [base + displacement for base in cls._getElfGotBases(binary_info)]
                imported_functions = binary_info.getImportedFunctions() or {}
                return next((candidate for candidate in candidates if candidate in imported_functions), None)
            return None
        return None

    @staticmethod
    def _resolvePeImportThunk(d, target):
        """The IAT slot a PE `jmp dword ptr [slot]` thunk in .text at `target` goes through.

        mingw links one such thunk per CRT import, `_abort` among them, and calls it directly,
        so the call says no more than the thunk's slot does."""
        if d.disassembly.binary_info.bitness != 32 or d.disassembly.getBytes(target, 2) != b"\xff\x25":
            return None
        raw = d.disassembly.getBytes(target + 2, 4)
        if not raw or len(raw) != 4:
            return None
        slot = int.from_bytes(raw, "little")
        dll, api = d.resolveApi(slot, slot)
        return slot if dll or api else None

    @staticmethod
    def _getElfRelativeSlots(binary_info):
        if not hasattr(binary_info, "_elf_relative_slots"):
            binary_info._elf_relative_slots = ElfFileLoader.getRelativeRelocationTargets(
                binary_info.getLiefBinary(), binary_info.base_addr
            )
        return binary_info._elf_relative_slots

    @classmethod
    def _localSlotTarget(cls, d, slot, pointee):
        """The in-image function a pointer slot leads to, if any.

        A position-independent image leaves such a slot zero on disk and has the loader fill it
        from a RELATIVE relocation, so the relocation's addend stands in for the pointer."""
        if pointee and d.disassembly.isAddrWithinMemoryImage(pointee):
            return pointee
        if pointee:
            return None
        target = cls._getElfRelativeSlots(d.disassembly.binary_info).get(slot)
        return target if target is not None and d.disassembly.isAddrWithinMemoryImage(target) else None

    @staticmethod
    def _noreturnAnalyzer(d):
        # kept with the candidate manager, which each file gets afresh: the verdicts are
        # addresses of one image
        owner = d.fc_manager if getattr(d, "fc_manager", None) is not None else d
        analyzer = owner.__dict__.get("_x86_noreturn_analyzer")
        if analyzer is None or analyzer._d is not d:
            analyzer = owner._x86_noreturn_analyzer = NoreturnAnalyzer(d, X86Backend)
        return analyzer

    def decodedInstructions(self, disassembler):
        # what the noreturn walk decoded ahead of the analysis, which reaches the same code later
        fc_manager = getattr(disassembler, "fc_manager", None)
        analyzer = fc_manager.__dict__.get("_x86_noreturn_analyzer") if fc_manager is not None else None
        if analyzer is None or analyzer._d is not disassembler:
            return None
        return analyzer.decoded_instructions

    # --- per-kind instruction analysis -----------------------------------
    def _analyzeCallInstruction(self, d, i, state):
        i_address, i_size, i_mnemonic, i_op_str = i
        state.setLeaf(False)
        resolved = None
        # case = "FALLTHROUGH"
        # case = "LONG-CALL": a far call names a segment and an offset. capstone separates
        # the pair with a comma for lcall (a colon only for ljmp), so the operand string
        # still starts with "0x" and the direct-call arm below would book a code ref to the
        # segment selector. There is no in-image target to book, so drop it like _analyzeJmp.
        if i_mnemonic.split(" ")[-1] == "lcall":
            return False
        i_op_str = stripFlatSegmentOverride(i_op_str)
        # case = "LONG-CALL-INDIRECT": FF /3 loads a seg:offset pair from memory. capstone
        # renders it with a bare "ptr " where a near indirect call (FF /2) always names its
        # width, and that is the only difference between them once a segment override is
        # normalized away. No arm below claims it today; saying so keeps it that way.
        if i_op_str.startswith("ptr "):
            return False
        call_destination = d.getReferencedAddr(i_op_str)
        local_target = None
        if i_op_str.startswith("dword ptr ["):
            if i_op_str.startswith("dword ptr [0x"):
                # case = "DWORD-PTR"
                dereferenced = d.disassembly.dereferenceDword(call_destination)
                if dereferenced and d.disassembly.isAddrWithinMemoryImage(dereferenced):
                    state.addCodeRef(i_address, dereferenced)
                    d._handleCallTarget(state, i_address, dereferenced)
                    resolved = d._handleApiTarget(i_address, call_destination, dereferenced, slot=call_destination)
                    local_target = dereferenced
                else:
                    # import-like case: keep the reference on the slot itself
                    state.addCodeRef(i_address, call_destination)
                    if dereferenced is not None:
                        resolved = d._handleApiTarget(i_address, call_destination, dereferenced, slot=call_destination)
            else:
                # case = "DWORD-PTR-REG"
                self._collectMemRegSlot(state, i_address, i_op_str)
        elif i_op_str.startswith("qword ptr [rip"):
            rip = i_address + i_size
            call_destination = rip + d.getReferencedAddr(i_op_str)
            dereferenced = d.disassembly.dereferenceQword(call_destination)
            local_target = self._localSlotTarget(d, call_destination, dereferenced)
            if local_target is not None:
                # the slot holds an in-image target (thunk/local function): book the call
                # against the real destination, like the 32-bit dword-ptr path does
                state.addCodeRef(i_address, local_target)
                d._handleCallTarget(state, i_address, local_target)
                resolved = d._handleApiTarget(i_address, call_destination, local_target, slot=call_destination)
            else:
                # import-like case: keep the reference on the slot itself
                state.addCodeRef(i_address, call_destination)
                if dereferenced is not None:
                    resolved = d._handleApiTarget(i_address, call_destination, dereferenced, slot=call_destination)
        elif i_op_str.startswith("0x"):
            # case = "DIRECT"
            import_slot = self._resolveImportSlot(d, call_destination)
            resolved = (
                d._handleApiTarget(i_address, import_slot, import_slot, slot=import_slot)
                if import_slot is not None
                else None
            )
            if resolved:
                state.addCodeRef(i_address, call_destination)
            else:
                d._handleCallTarget(state, i_address, call_destination)
                resolved = d._handleApiTarget(i_address, call_destination, call_destination)
                local_target = call_destination
        elif i_op_str.lower() in REGS_32BIT or i_op_str.lower() in REGS_64BIT:
            # case = "REG"
            # this is resolved by backtracking at the end of function analysis.
            state.call_register_ins.append(i_address)
        elif i_op_str.startswith("qword ptr ["):
            # case = "QWORD-PTR-REG"
            self._collectMemRegSlot(state, i_address, i_op_str)
        if resolved:
            return _NORETURN_IMPORT if is_noreturn_api(resolved[1]) else None
        if local_target == i_address + i_size and self._popsReturnAddress(d, local_target):
            # the target is the caller's own code, which runs whether or not it ever returns
            return None
        if local_target is not None:
            analyzer = self._noreturnAnalyzer(d)
            # functions are called many times over: what a target is gets settled once
            thunk = analyzer.thunk_verdicts.get(local_target, _UNSETTLED)
            if thunk is _UNSETTLED:
                thunk = False
                thunk_slot = self._resolvePeImportThunk(d, local_target)
                if thunk_slot is not None:
                    thunk = _NORETURN_IMPORT if is_noreturn_api(d.resolveApi(thunk_slot, thunk_slot)[1]) else None
                analyzer.thunk_verdicts[local_target] = thunk
            if thunk is not False:
                return thunk
            if (
                not analyzer.isSettledReturning(local_target)
                and not self._returnHandledAfterCall(d, i_address + i_size)
                and analyzer.isNoreturn(local_target)
            ):
                return _NORETURN_LOCAL
        return None

    @staticmethod
    def _popsReturnAddress(d, address):
        """Whether `pop reg` opens at `address`, as in the `call $+5; pop reg` 32-bit code reads the program
        counter with. Without the pop it can be a call to a function placed right behind its caller."""
        return d.disassembly.binary_info.bitness == 32 and 0x58 <= (d.disassembly.getByte(address) or 0) <= 0x5F

    @staticmethod
    def _straightRunReturns(d, address):
        """Whether the code at `address`, decoded straight on, returns before it jumps."""
        window = d.getDisasmWindowBuffer(address, 0x200)
        for _i_address, _i_size, mnemonic, _op_str in d.capstone.disasm_lite(window, address):
            mnemonic = mnemonic.split(" ")[-1]
            if mnemonic in ("ret", "retn"):
                return True
            if mnemonic in ("jmp", "int3", "hlt", "ud2"):
                return False
        return False

    @staticmethod
    def _callReachesReturn(d, call_instruction):
        """Whether a direct call's target is an analyzed function that reaches a return."""
        operand = call_instruction[3]
        if not operand.startswith("0x"):
            # only a direct call names its callee
            return False
        return X86Backend._noreturnAnalyzer(d)._analyzedWithReturn(int(operand, 16))

    @staticmethod
    def _returnHandledAfterCall(d, following):
        """Whether the code right behind a call takes the callee's result or its arguments back.

        `test eax, eax`, a store of eax or `add esp, n` there is code the compiler emitted for
        a call it expected to return, so it is the caller's own code whatever the callee does,
        and there is no need to walk the callee to find out."""
        head = d.disassembly.getBytes(following, 3)
        if not head or len(head) < 3:
            return False
        if head[0] == 0x48 and d.disassembly.binary_info.bitness == 64:
            head = head[1:]
        first, second = head[0], head[1]
        if first in (0x85, 0x84):
            # test eax, eax / test al, al
            return second == 0xC0
        if first == 0x89:
            # mov r/m, eax
            return (second >> 3) & 7 == 0
        if first == 0x8B:
            # mov r32, eax
            return second & 0xC7 == 0xC0
        if first == 0x3B:
            # cmp eax, r32
            return second & 0xF8 == 0xC0
        if first == 0x83:
            # add esp, imm8 / cmp eax, imm8
            return second in (0xC4, 0xF8)
        if first == 0x0F:
            # movzx eax, al
            return second == 0xB6 and len(head) > 2 and head[2] == 0xC0
        if first == 0x88:
            # mov r/m8, al
            return (second >> 3) & 7 == 0
        if first in (0x24, 0xA8, 0x3C, 0x3D, 0xE9):
            # and al, imm8 / test al, imm8 / cmp al, imm8 / cmp eax, imm32, or a jump on to
            # where the caller goes after the call
            return True
        # pop ecx: a cdecl caller taking its one argument back
        return first == 0x59 and d.disassembly.binary_info.bitness == 32

    @staticmethod
    def _opensWithFillerByte(d, addr):
        """Whether the byte at `addr` can open an alignment filler sequence.

        Nearly every instruction is asked whether padding starts at it and nearly none opens
        with such a byte, so it is read in place before a window is sliced out for the full test.
        """
        binary_info = d.disassembly.binary_info
        if binary_info is None:
            return False
        offset = addr - binary_info.base_addr
        binary = binary_info.binary
        return (
            0 <= offset < len(binary)
            and binary[offset] in _GAP_SEQUENCE_FIRST_BYTE_VALUES
            and (
                binary[offset : offset + 1] in _GAP_SEQUENCE_OPENINGS
                or binary[offset : offset + 2] in _GAP_SEQUENCE_OPENINGS
            )
        )

    def _keepsCodeAfterNoreturnCall(self, d, state, addr, noreturn_kind):
        """Whether the code after a call that never returns still belongs to the function.

        A compiler can plant a trap there, which ends the block by itself. Past an import the
        compiler knew never returns, that is all. Past a local callee it may not have known, and
        then it emitted the caller's own continuation there, which the function owns though no
        branch reaches it: Go's stack check calls `runtime.morestack`, which re-enters the
        function instead of returning, and follows the call with a straight run that reloads
        spilled arguments and jumps back to the entry; `runtime.mcall` and a deferred call's
        recovery point resume after the call; a call into a local fatal routine is followed by
        the caller's epilogue. A compiler that knew leaves padding there, or the next function or
        cold block, which the straight-run test below does not accept."""
        if self._opensWithTrap(d, addr):
            return True
        if noreturn_kind != _NORETURN_LOCAL:
            return False
        candidates = d.fc_manager.getFunctionStartCandidates()
        # Go aligns the deferred-return call it plants behind a panic with multi-byte nops
        filler_ends_run = getattr(d.disassembly, "language_guess", None) != "go"
        window = d.getDisasmWindowBuffer(addr, _REENTRY_WINDOW)
        for ins_addr, ins_size, mnemonic, op_str in d.capstone.disasm_lite(window, addr):
            mnemonic = mnemonic.split(" ")[-1]
            if mnemonic == "add" and op_str.startswith("esp, ") and d.disassembly.binary_info.bitness == 32:
                # the caller pops the arguments it pushed: the compiler expected a return
                return True
            if mnemonic == "jmp":
                if not op_str.startswith("0x"):
                    return False
                destination = d.getReferencedAddr(op_str)
                # back to the entry, or back into code the function already ran, as to the
                # shared epilogue the caller would have reached had the call returned
                return destination == state.start_addr or (
                    state.start_addr < destination < addr
                    and (
                        destination in state.instruction_start_bytes
                        or state.isQueued(destination)
                        or not d.fc_manager.calledEntryBetween(state.start_addr, addr)
                    )
                )
            if (
                filler_ends_run
                and ins_size >= 3
                and window[ins_addr - addr : ins_addr - addr + ins_size] in GAP_SEQUENCES.get(ins_size, ())
            ):
                # a multi-byte filler is alignment in front of the next function; the nop the
                # x64 Windows unwinder wants after a call is a single byte
                return False
            if any(address in candidates for address in range(ins_addr, ins_addr + ins_size)):
                # the run has reached the next function, or decodes across its entry (clang's
                # sanitizer signature in front of a function reads as instructions)
                return False
            if mnemonic == "nop" or (mnemonic == "xchg" and op_str == "ax, ax"):
                # Go places a nop in front of its re-entry jump, and an x64 Windows epilogue
                # after a call carries one for the unwinder
                continue
            if mnemonic in RET_INS:
                return True
            if mnemonic == "call":
                if not op_str.startswith("0x") or self._callsNoreturn(d, d.getReferencedAddr(op_str)):
                    return False
                continue
            if mnemonic in _STRAIGHT_RUN_BREAKERS or mnemonic.startswith("j") or mnemonic in TRAP_INS:
                return False
        return False

    def _callsNoreturn(self, d, target):
        slot = self._resolveImportSlot(d, target)
        if slot is not None:
            dll, api = d.resolveApi(slot, slot)
            return bool(dll or api) and is_noreturn_api(api)
        slot = self._resolvePeImportThunk(d, target)
        if slot is not None:
            return is_noreturn_api(d.resolveApi(slot, slot)[1])
        return self._noreturnAnalyzer(d).isNoreturn(target)

    @staticmethod
    def _opensWithTrap(d, addr):
        """Whether a `ud2` or `ud1` opens at `addr`."""
        binary_info = d.disassembly.binary_info
        if binary_info is None:
            return False
        offset = addr - binary_info.base_addr
        head = binary_info.binary[offset : offset + 3] if offset >= 0 else b""
        return head[:2] in _TRAP_OPCODES or (head[:1] == b"\x67" and head[1:3] in _TRAP_OPCODES)

    @staticmethod
    def _paddingFillsToAlignment(d, addr):
        """Whether the bytes from `addr` to the next 16-byte boundary are all alignment filler.

        Padding that separates two functions runs from wherever the previous one ended up to
        the boundary the next one is aligned to, and stops there. Two things disqualify a run:
        anything that is not filler before the boundary -- a nop inside a function, a
        scheduling slot or a patch point, does not fill the rest of the line -- and filler that
        carries on past it, which means the boundary is in the middle of the run rather than
        the entry it aligns.

        Reading the whole run rather than its first encoding is what carries this: of the
        addresses it refuses that a bare "not on a boundary" test would have cut, 1,598 of
        1,778 are not functions, and on Go the split is 1,364 of 1,365.
        """
        distance = -addr % 16
        if not distance:
            return False
        window = d.getDisasmWindowBuffer(addr)
        if len(window) <= distance or window[:1] not in GAP_SEQUENCE_FIRST_BYTES:
            return False
        # more filler at the boundary means the run did not end there, so the boundary aligns
        # nothing and cutting on it would seed an entry in the middle of the padding
        if _gapSequenceAt(window, distance, len(window)):
            return False
        offset = 0
        while offset < distance:
            size = _gapSequenceAt(window, offset, distance)
            if not size:
                return False
            offset += size
        return True

    @staticmethod
    def _seedAddressTakenCode(d, target, state):
        """Seed code whose address a function takes, such as a continuation it passes on.

        Without it, a function that also tail-jumps there absorbs the target when no other
        reference has made it a candidate yet. A target inside the function being decoded, or
        inside a routine the image's unwind records declare, is a label, not an entry. Code
        passed on this way is an aligned entry in the code it was taken from; Go marks its
        read-only data executable, and the type descriptors there are taken the same way."""
        fc_manager = d.fc_manager
        if (
            target % 16
            or target in d.disassembly.ins2fn
            or target in state.instruction_start_bytes
            or fc_manager.isFunctionCandidate(target)
            or fc_manager.declaredFdeRangeContaining(target)
            or X86Backend._looksLikeRelativeTable(d, target, state.start_addr)
            or not fc_manager.sharesSection(state.start_addr, target)
            or X86Backend._looksLikeStringLiteral(d, target)
            or not X86Backend._decodesAsEntry(d, target)
        ):
            return
        fc_manager.addCandidate(target)

    @staticmethod
    def _decodesAsEntry(d, target):
        """Whether the first instructions at target read as code: no zero-byte filler, no trap
        and no decode failure before the first few instructions are through."""
        decoded = 0
        for _address, _size, mnemonic, op_str in d.capstone.disasm_lite(d.getDisasmWindowBuffer(target, 24), target, 4):
            if mnemonic in TRAP_INS or (mnemonic == "add" and op_str in _ZERO_FILL_OPERANDS):
                return False
            decoded += 1
            if mnemonic in RET_INS or mnemonic in ("jmp", "call"):
                # a trap may follow a call that does not return
                return True
        return decoded == 4

    @staticmethod
    def _looksLikeStringLiteral(d, target):
        """Whether target is the payload of a string constant kept in the code.

        Delphi x64 keeps its string literals in the code section behind a 16-byte header, which
        makes every payload 16-aligned; the header's reference count of -1 marks a constant. Text
        reads as ASCII, or as UTF-16 with every second byte zero."""
        around = d.disassembly.getBytes(target - 8, 16)
        if not around or len(around) < 16:
            return False
        if around[:4] == b"\xff\xff\xff\xff" and 0 < int.from_bytes(around[4:8], "little") < 0x10000:
            return True
        text = around[8:]
        if all(0x20 <= byte < 0x7F for byte in text[::2]) and not any(text[1::2]):
            return True
        # a register-push prologue (`AWAVAUAT`) is printable too, but has no lowercase or space
        return all(0x20 <= byte < 0x7F for byte in text) and any(byte == 0x20 or 0x61 <= byte <= 0x7A for byte in text)

    @staticmethod
    def _looksLikeRelativeTable(d, target, start_addr):
        """Whether target opens a table of offsets relative to itself, as clang's switches do.

        The table base is loaded with the same `lea` a taken code address is, and clang puts the
        table right after the function, so its first entries point back between the function's
        start and the table."""
        if not start_addr < target:
            return False
        head = d.disassembly.getBytes(target, 8)
        if not head or len(head) < 8:
            return False
        for index in (0, 4):
            case = target + int.from_bytes(head[index : index + 4], "little", signed=True)
            if not start_addr <= case < target:
                return False
        return True

    @staticmethod
    def _recordAbsoluteDataRefs(d, i_address, i_op_str, state):
        """Book a data reference for every absolute memory operand naming an image address.

        Until now the intel backend recorded a data reference only from JumpTableAnalyzer, so
        an address a function loads outright - a dispatch table, a global, a stored method
        pointer - left no trace in the report at all, and nothing downstream could see it.
        The AArch64 backend has always recorded these from its own operands.

        A direct branch names its target as a bare immediate, so it cannot match the bracketed
        form read here. A bracketed branch operand names the pointer slot the branch reads
        through, which is data whatever the branch analyzers do with the value found in it.
        """
        # This runs for every instruction the engine decodes, so the two cheapest facts about
        # the form being looked for come first: an absolute memory operand is written in
        # brackets, and only an operand carrying a segment override needs one stripped. On a
        # static x86-64 ELF two thirds of operands have no bracket at all.
        if not i_op_str or ABSOLUTE_OPERAND_HINT.search(i_op_str) is None:
            return
        binary_info = d.disassembly.binary_info
        if binary_info is None:
            return
        declares_code_areas = bool(getattr(binary_info, "code_areas", None))
        emitted = set()
        normalized = stripFlatSegmentOverride(i_op_str) if ":" in i_op_str else i_op_str
        for operand in normalized.split(", "):
            match = ABSOLUTE_MEM_OPERAND_RE.match(operand.strip())
            if match is None:
                continue
            address = int(match.group("address"), 0)
            if address in emitted or not d.disassembly.isAddrWithinMemoryImage(address):
                continue
            if declares_code_areas and binary_info.isInCodeAreas(address):
                continue
            emitted.add(address)
            state.addDataRef(i_address, address, size=_OPERAND_WIDTHS.get(match.group("width"), 1))

    @staticmethod
    def _collectMemRegSlot(state, i_address, i_op_str):
        match = MEM_REG_SLOT_RE.match(i_op_str)
        if match is None:
            return
        displacement = int(match.group("disp"), 0) if match.group("disp") else 0
        if match.group("sign") == "-":
            displacement = -displacement
        state.call_memreg_ins.append(
            (i_address, match.group("reg"), displacement, 8 if match.group("size") == "qword" else 4)
        )

    def recordImportSlotLoads(self, disassembler, state):
        d = disassembler
        for i_address, i_size, i_mnemonic, i_op_str, _ in state.instructions:
            if i_mnemonic.split(" ")[-1] != "mov":
                continue
            i_op_str = stripFlatSegmentOverride(i_op_str)
            match = IMPORT_SLOT_LOAD_RE.match(i_op_str)
            if match is None:
                continue
            displacement = d.getReferencedAddr(i_op_str)
            slot = i_address + i_size + displacement if match.group("rip") else displacement
            if match.group("size") == "qword":
                dereferenced = d.disassembly.dereferenceQword(slot)
            else:
                dereferenced = d.disassembly.dereferenceDword(slot)
            # resolveApi() gates this: a slot that names no import resolves to (None, None)
            # and books nothing, so a non-import load costs one map lookup
            if dereferenced is not None:
                d._handleApiTarget(i_address, slot, dereferenced, slot=slot)

    def _analyzeCondJmpInstruction(self, d, i, state):
        i_address, i_size, i_mnemonic, i_op_str = i
        state.addBlockToQueue(i_address + i_size)
        # capstone always prints a bare "0x..." rel8/rel32 target here, which the queue and the
        # code ref below already parsed with int(op_str, 16); one parse serves all three.
        # See _analyzeLoopInstruction for why this parse is deliberately unguarded and what
        # would have to change if capstone ever printed a Jcc operand in another form.
        jump_destination = int(i_op_str, 16)
        # case = "FALLTHROUGH"
        d.tailcall_analyzer.addJump(i_address, jump_destination)
        if jump_destination:
            if jump_destination in d.disassembly.functions:
                if (
                    self._isEvidencedEntry(d, jump_destination)
                    or not self._isBodyBehindReturn(d, jump_destination, state.start_addr, i_address + i_size)
                    or not d.absorbFunction(jump_destination, state)
                ):
                    # case = "TAILCALL!"
                    state.setSanelyEnding(True)
                else:
                    # case = "BODY-ANALYZED-FIRST": the body's prologue ranked it ahead of this
                    # function in the candidate order; it is undone and decoded here instead
                    state.addBlockToQueue(jump_destination)
            elif (
                jump_destination in d.fc_manager.getFunctionStartCandidates()
                and self._isEvidencedEntry(d, jump_destination)
                and not self._jumpsBackToEntry(d, jump_destination, state.start_addr)
                # a candidate inside a declared routine is refused as an entry, so its code is
                # this function's (Rust's `jne` to a `jmp [got]` in its own FDE)
                and d.fc_manager.declaredRoutineInterior(jump_destination) is None
            ):
                # it's tough to decide whether this should be disassembled here or not. topic of "code-sharing functions".
                # case = "TAILCALL?"
                pass
            elif jump_destination != state.start_addr and self._isIncrementalLinkThunk(d, i_address, jump_destination):
                # case = "TAILCALL-LINK-THUNK?": a conditional tail call through the table entry
                d.fc_manager.addCandidate(jump_destination)
                state.setSanelyEnding(True)
            elif (
                (declared := d.fc_manager.declaredRoutineStartSet())
                and jump_destination != state.start_addr
                and jump_destination in declared
                and state.start_addr in declared
            ):
                # case = "TAILCALL-DECLARED?": a conditional tail call to a routine the FDEs open
                d.fc_manager.addCandidate(jump_destination)
                state.setSanelyEnding(True)
            elif declared and self._entersOtherDeclaredRoutine(d, state.start_addr, jump_destination):
                # case = "TAILCALL-INTO-BODY?": a conditional branch past the entry of another
                # routine the FDEs declare whole
                d.tailcall_analyzer.dropJump(i_address, jump_destination)
            elif (declared or d.fc_manager._pdata_ranges) and self._leavesOwnDeclaredRange(
                d, state.start_addr, i_address, jump_destination
            ):
                # case = "TAILCALL-OUT-OF-RANGE?": the function's own unwind record ends before
                # the target, so the branch leaves it. Without a record of its own, the branch
                # only crosses another routine's start, which nearly any forward branch does in an
                # image with records: that says nothing about whether this is code at all
                d.fc_manager.addCandidate(jump_destination)
                if self._ownDeclaredExtent(d, state.start_addr) is not None:
                    state.setSanelyEnding(True)
            elif jump_destination != state.start_addr and self._leavesForPaddedEntry(
                d, state, i_address, jump_destination
            ):
                # case = "TAILCALL-PADDED-ENTRY?": MSVC's `__security_check_cookie` jumps to
                # `__report_gsfailure` this way
                d.fc_manager.addCandidate(jump_destination)
                state.setSanelyEnding(True)
            else:
                # case = "OFFSET-QUEUE"
                state.addBlockToQueue(jump_destination)
            state.addCodeRef(i_address, jump_destination, by_jump=True)
        state.setBlockEndingInstruction(True)

    @staticmethod
    def _jumpsBackToEntry(d, addr, start_addr):
        """Whether the straight run at `addr` ends in a jump to `start_addr`.

        Go's stack check branches from the entry to a block that calls `runtime.morestack` and
        jumps back to the entry. A block that returns to this function's entry is this function's
        own, whatever else (such as a stray e8 byte read as a call) names it as a candidate."""
        window = d.getDisasmWindowBuffer(addr, _REENTRY_WINDOW)
        for _, _, mnemonic, op_str in d.capstone.disasm_lite(window, addr):
            mnemonic = mnemonic.split(" ")[-1]
            if mnemonic == "jmp":
                return op_str.startswith("0x") and d.getReferencedAddr(op_str) == start_addr
            if mnemonic in RET_INS or mnemonic in TRAP_INS or mnemonic.startswith("j"):
                return False
        return False

    @staticmethod
    def _isEvidencedEntry(d, addr):
        """Whether a jump target that is a candidate is more than a prologue-shaped block.

        MSVC places the body of a function behind an early `ret` and branches to it with a
        jcc; the body opens with a prologue, which makes it a candidate. A candidate with
        nothing but its bytes behind it is such a block and belongs to the function jumping
        to it, unless it sits on an aligned address behind padding: the body follows its `ret`
        directly, while padding is what a compiler leaves in front of a function of its own,
        such as one that only a pointer (a callback, a vtable slot) reaches. A candidate
        without a record (one gap analysis found) is kept as before.
        """
        candidate = d.fc_manager.getFunctionCandidate(addr)
        if candidate is None or candidate.hasEntryEvidence():
            return True
        return addr % _ENTRY_ALIGNMENT == 0 and d.disassembly.getByte(addr - 1) in _ALIGNMENT_PADDING

    @staticmethod
    def _isBodyBehindReturn(d, addr, start_addr, fall_through):
        """Whether a function the jcc reaches sits where an early-return body does.

        The body follows the `ret` of the check right after the entry: the code from the jcc's
        fall-through decodes without a gap up to the body, ends in that `ret`, and holds no
        padding and no start of another function. A function further away, before the entry,
        behind padding (`_ftol2` behind `lea ecx, [ecx]`, a hotpatchable `mov edi, edi` entry)
        or behind a function of its own is kept even without evidence.
        """
        if not 0 < addr - start_addr <= _BODY_REACH or not start_addr < fall_through < addr:
            return False
        if d.disassembly.getByte(addr - 1) != _RET:
            return False
        binary_info = d.disassembly.binary_info
        code = binary_info.binary[fall_through - binary_info.base_addr : addr - binary_info.base_addr]
        functions = d.disassembly.functions
        end = fall_through
        mnemonic = None
        for i_address, i_size, mnemonic, _ in d.capstone.disasm_lite(code, fall_through):
            if i_address != end or i_address in functions or mnemonic in ("int3", "nop"):
                return False
            end += i_size
        return end == addr and mnemonic is not None and mnemonic.split(" ")[-1] == "ret"

    def _analyzeLoopInstruction(self, d, i, state):
        i_address, i_size, i_mnemonic, i_op_str = i
        # loop/loope/loopne take a rel8 target, which capstone prints as a bare "0x...", so the
        # direct parse is safe. It is not tolerant, though: getReferencedAddr() used to return 0
        # for an operand carrying no hex at all and the guard below then skipped the
        # instruction, where int() raises. A ValueError here degrades the whole report to
        # status="error", and the fuzzing oracle will not flag it because ValueError is on its
        # allowlist - so widen this back to a guarded parse if capstone ever prints another form.
        jump_destination = int(i_op_str, 16)
        if jump_destination:
            # loops are conditional branches: queue the taken edge as well
            state.addBlockToQueue(jump_destination)
            state.addCodeRef(i_address, jump_destination, by_jump=True)
        # loops have two exits and should thus be handled as block ending instruction
        state.addBlockToQueue(i_address + i_size)
        state.setBlockEndingInstruction(True)

    def _analyzeJmpInstruction(self, d, i, state):
        i_address, i_size, i_mnemonic, i_op_str = i
        i_op_str = stripFlatSegmentOverride(i_op_str)
        i = (i_address, i_size, i_mnemonic, i_op_str)
        # case = "FALLTHROUGH"
        if i_op_str.startswith("ptr ") or ":" in i_op_str:
            # case = "LONG-JMP": a far branch names a segment and an offset, so it reaches no
            # address in this image. The direct form (ljmp) holds a colon; the indirect form
            # (FF /5) is told from a near indirect branch by the missing width - capstone
            # renders "ptr [0x402000]" where a near one renders "dword ptr [0x402000]".
            # Also the arm for an fs:/gs: operand whose base is not in the image.
            pass
        elif i_op_str.startswith("dword ptr [0x"):
            # case = "DWORD-PTR"
            # Handles mostly jmp-to-api, stubs or tailcalls, all should be handled sanely this way.
            jump_destination = d.getReferencedAddr(i_op_str)
            dereferenced = d.disassembly.dereferenceDword(jump_destination)
            state.addCodeRef(i_address, jump_destination, by_jump=True)
            d.tailcall_analyzer.addJump(i_address, jump_destination)
            if dereferenced is not None:
                self._handleApiJumpTarget(d, state, i_address, jump_destination, dereferenced)
        elif i_op_str.startswith("qword ptr [rip"):
            # case = "QWORD-PTR, RIP-relative"
            # Handles mostly jmp-to-api, stubs or tailcalls, all should be handled sanely this way.
            rip = i_address + i_size
            jump_destination = rip + d.getReferencedAddr(i_op_str)
            dereferenced = d.disassembly.dereferenceQword(jump_destination)
            state.addCodeRef(i_address, jump_destination, by_jump=True)
            d.tailcall_analyzer.addJump(i_address, jump_destination)
            if dereferenced is not None:
                self._handleApiJumpTarget(d, state, i_address, jump_destination, dereferenced)
        elif (
            i_op_str.startswith("0x")
            and self._jumpsOntoOwnCode(d, i_address + i_size, int(i_op_str, 16))
            and not (state.isFirstInstruction() and self._straightRunReturns(d, i_address + i_size))
        ):
            # case = "JUMP-TO-NEXT": `jmp $+N` onto the next instruction (MSVC's delay-load
            # thunks end their unwind record right behind one) only continues the code; as the
            # first instruction in front of code that returns, it tail-calls the function behind
            state.addBlockToQueue(i_address + i_size)
            state.addCodeRef(i_address, i_address + i_size, by_jump=True)
        elif i_op_str.startswith("0x"):
            jump_destination = int(i_op_str, 16)
            d.tailcall_analyzer.addJump(i_address, jump_destination)
            if jump_destination in d.disassembly.functions:
                # case = "TAILCALL!"
                state.setSanelyEnding(True)
            elif jump_destination in d.fc_manager.getFunctionStartCandidates():
                # case = "TAILCALL?"
                pass
            else:
                import_slot = self._resolveImportSlot(d, jump_destination)
                if import_slot is not None and self._handleApiJumpTarget(d, state, i_address, import_slot, import_slot):
                    # case = "STUB-TAILCALL-API!"
                    state.setSanelyEnding(True)
                elif (
                    # a short forward jump at the entry is a rotated loop entering at its test,
                    # unless it skips fill to reach the code
                    (
                        state.isFirstInstruction()
                        # a jump to the next byte only reaches the code behind it (clang-cl -Od),
                        # unless that code returns on its own: a function laid out right in front
                        # of the one it tail-calls
                        and (jump_destination != i_address + i[1] or self._straightRunReturns(d, jump_destination))
                        and (
                            d.disassembly.getByte(i_address) != 0xEB
                            or jump_destination < i_address
                            or _behindFill(d, jump_destination)
                        )
                    )
                    or self._followsEntryLandingPad(d, state, i_address)
                    or self._isUnwindActionFunclet(d, state, i_address, jump_destination)
                ):
                    # case = "STUB-TAILCALL!": a function that is only a jump hands over to the
                    # entry of another one, which others may reach by jumps alone
                    if (
                        state.isFirstInstruction()
                        and d.disassembly.isAddrWithinMemoryImage(jump_destination)
                        and (
                            jump_destination < i_address
                            or _behindFill(d, jump_destination)
                            or jump_destination == i_address + i[1]
                        )
                    ):
                        # only where the target looks like an entry: a rotated loop's long jump
                        # to its test is no function of its own
                        d.fc_manager.addCandidate(jump_destination)
                elif jump_destination != state.start_addr and d.fc_manager.isDeclaredRoutineStart(jump_destination):
                    # case = "TAILCALL-DECLARED!": the unwind records open a routine of its own there
                    d.fc_manager.addCandidate(jump_destination)
                    state.setSanelyEnding(True)
                elif self._isUnrelaxedTailJump(d, i, jump_destination):
                    # case = "TAILCALL-UNRELAXED!"
                    d.fc_manager.addCandidate(jump_destination)
                    state.setSanelyEnding(True)
                elif jump_destination != state.start_addr and self._isInt3LedTailJump(d, i, jump_destination):
                    # case = "TAILCALL-INT3-LED!"
                    d.fc_manager.addCandidate(jump_destination)
                    state.setSanelyEnding(True)
                elif jump_destination != state.start_addr and (
                    self._isEpilogueTailJump(d, i, state, jump_destination)
                    or self._leavesForPaddedEntry(d, state, i_address, jump_destination)
                    or (
                        jump_destination < state.start_addr
                        and d.disassembly.getBytes(jump_destination - 5, 5) == b"\xe9\x00\x00\x00\x00"
                        and d.fc_manager.isFunctionCandidate(jump_destination - 5)
                    )
                ):
                    # case = "TAILCALL-EPILOGUE!": the frame is torn down and the jump lands on
                    # an aligned entry that saves registers of its own
                    d.fc_manager.addCandidate(jump_destination)
                    state.setSanelyEnding(True)
                elif self._entersOtherDeclaredRoutine(d, state.start_addr, jump_destination):
                    # case = "TAILCALL-INTO-BODY!": glibc's mempcpy variants jump past the entry
                    # of the memmove they share a body with; the FDEs keep the two apart, and
                    # the target is no new function either
                    d.tailcall_analyzer.dropJump(i_address, jump_destination)
                    state.setSanelyEnding(True)
                elif self._leavesOwnDeclaredRange(d, state.start_addr, i_address, jump_destination):
                    # case = "TAILCALL-OUT-OF-RANGE!": clang's epilogue `pop; jmp` to a leaf
                    # that carries no unwind record of its own
                    d.fc_manager.addCandidate(jump_destination)
                    state.setSanelyEnding(True)
                elif jump_destination != state.start_addr and (
                    self._isImportThunk(d, jump_destination)
                    or self._isIncrementalLinkThunk(d, i_address, jump_destination)
                ):
                    # case = "TAILCALL-IMPORT-THUNK!": a linker-made `jmp [iat slot]` in .text
                    d.fc_manager.addCandidate(jump_destination)
                    state.setSanelyEnding(True)
                else:
                    # case = "OFFSET-QUEUE"
                    state.addBlockToQueue(jump_destination)
            state.addCodeRef(i_address, jump_destination, by_jump=True)
        else:
            continuation = self._resolveDelphiFinallyContinuation(d, i, state) if i_op_str == "eax" else None
            if continuation is not None:
                state.addBlockToQueue(continuation)
                state.addCodeRef(i_address, continuation, by_jump=True)
                state.setNextInstructionReachable(False)
                state.setBlockEndingInstruction(True)
                return
            self._collectMemRegSlot(state, i_address, i_op_str)
            jumptable_targets = d.jumptable_analyzer.getJumpTargets(i, state)
            if not jumptable_targets and canonicalRegister(i_op_str):
                jumptable_targets = self._sharedDispatchTargets(d, i, state)
            for target in jumptable_targets:
                if self._landsOnTrailingPadding(d, target):
                    # clang points an unreachable default at the end of the function: the
                    # padding there leads into the next function, not to a case
                    continue
                if d.disassembly.isAddrWithinMemoryImage(target):
                    state.addBlockToQueue(target)
                    state.addCodeRef(i_address, target, by_jump=True)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    def _landsOnTrailingPadding(self, d, target):
        """Whether `target` is alignment filler that runs up to the next function's entry."""
        if not self._opensWithFillerByte(d, target):
            return False
        if d.disassembly.binary_info.bitness == 64 and d.disassembly.getByte(target) in (0x89, 0x8B):
            # `mov eax, eax` clears the upper half on x64: a case that does it is code
            return False
        if self._paddingFillsToAlignment(d, target):
            return True
        distance = -target % 16
        if not distance:
            return False
        window = d.getDisasmWindowBuffer(target, distance + 5)
        run = window[:distance]
        return (
            len(window) >= distance + 5
            and run[:1] in (b"\x90", b"\xcc")
            and run == run[:1] * distance
            and (
                window[distance : distance + 2] == b"\x66\x90"
                or d.fc_manager.isHotpatchPrologue(window[distance : distance + 5])
            )
        )

    @staticmethod
    def _int3RunReachesAlignment(d, address):
        """Whether int3 bytes run from `address` up to a 16-byte boundary."""
        distance = -address % 16 or 16
        run = d.disassembly.getBytes(address, distance)
        return bool(run) and run == b"\xcc" * distance

    @staticmethod
    def _entersOtherDeclaredRoutine(d, start_addr, target):
        """Whether `target` is interior to an FDE range that does not hold the function itself,
        while the function opens an FDE of its own."""
        fcm = d.fc_manager
        if not fcm.config.USE_ELF_FDE_INTERIOR_GAPS or not fcm.isDeclaredRoutineStart(start_addr):
            return False
        declared = fcm.declaredFdeRangeContaining(target)
        return (
            declared is not None
            and not declared[0] <= start_addr < declared[1]
            and fcm.isDeclaredRoutineStart(declared[0])
        )

    @staticmethod
    def _jumpsOntoOwnCode(d, next_address, target):
        """Whether a jump to the very next instruction just continues the function: it does
        unless something says a function starts there (clang -Os tail-jumps to the one behind)."""
        fcm = d.fc_manager
        return (
            target == next_address
            and next_address not in d.disassembly.functions
            and next_address not in fcm.getFunctionStartCandidates()
            and not fcm.isDeclaredRoutineStart(next_address)
            and (not fcm._pdata_ranges or fcm.primaryExceptionExtent(next_address) is None)
        )

    @staticmethod
    def _ownDeclaredExtent(d, start_addr):
        """The range the function's own unwind record declares, or None."""
        fcm = d.fc_manager
        own = None
        if fcm.config.USE_ELF_FDE_INTERIOR_GAPS and fcm.isDeclaredRoutineStart(start_addr):
            own = fcm.declaredRoutineExtent(start_addr)
        if own is None and fcm._pdata_ranges and fcm._pdataInteriorRefusalEnabled():
            own = fcm.primaryExceptionExtent(start_addr)
        return own

    @staticmethod
    def _leavesOwnDeclaredRange(d, start_addr, source, target):
        """Whether a branch from `source` to `target` leaves the function at `start_addr`.

        An FDE or a primary RUNTIME_FUNCTION spans all of its function's code but split-off
        parts, which carry records of their own; a branch out of it goes to another function.
        A function without a record of its own (a leaf on x64) still cannot reach past one
        that opens another routine between the branch and its target."""
        fcm = d.fc_manager
        if not fcm._pdata_ranges and not fcm.sortedDeclaredRoutineStarts():
            # no unwind records: nothing below can find a range to leave
            return False
        own = X86Backend._ownDeclaredExtent(d, start_addr)
        if own is not None and not own[0] <= source < own[1]:
            # the branch is already outside the record: the record is too short (a function
            # patched longer than its unwind data) and says nothing about where it may go
            own = None
        if own is not None and own[0] <= target < own[1]:
            return False
        if own is None and not fcm.declaredRoutineStartBetween(min(source, target), max(source, target), start_addr):
            return False
        if target in fcm.ehFrameFragmentStarts():
            return False
        fragment = fcm.declaredFdeRangeContaining(target)
        if fragment is not None and (
            fragment[0] in fcm.ehFrameFragmentStarts()
            # inside an FDE that opens no routine of its own: a split-off part, not an entry
            or (fragment[0] < target and not fcm.isDeclaredRoutineStart(fragment[0]))
        ):
            return False
        if fcm._pdata_ranges:
            record = fcm.declaredExceptionRangeContaining(target)
            if record is not None and record[2]:
                return False
            if fcm.isPdataFragmentStart(target):
                return False
        return True

    @staticmethod
    def _isIncrementalLinkThunk(d, source, address):
        """Whether `address` holds a `jmp rel32` amid a run of them that lies far away or whose
        neighbours are function candidates already: an entry of an incremental linking table,
        which stands in for a function."""
        window = d.disassembly.getBytes(address - 5, 15)
        if not window or len(window) != 15 or window[5] != 0xE9:
            return False
        if not window[0] == window[10] == 0xE9:
            return False
        if abs(address - source) > _THUNK_TABLE_DISTANCE:
            # a run of jumps far from the function: a jump chain of its own sits close by
            return True
        candidates = d.fc_manager.candidates
        return address - 5 in candidates and address + 5 in candidates

    @staticmethod
    def _isImportThunk(d, address):
        """Whether `address` holds a lone `jmp [slot]` through an import address table entry."""
        imported = d.disassembly.binary_info.getImportedFunctions() or {}
        if not imported:
            return False
        head = d.disassembly.getBytes(address, 6)
        if not head or len(head) != 6 or head[:2] != b"\xff\x25":
            return False
        displacement = int.from_bytes(head[2:6], "little", signed=d.disassembly.binary_info.bitness == 64)
        slot = address + 6 + displacement if d.disassembly.binary_info.bitness == 64 else displacement
        return slot in imported

    @staticmethod
    def _insideOwnDeclaredRange(d, start_addr, address):
        """Whether the unwind data declares `address` part of the function at `start_addr`.

        An FDE or a primary RUNTIME_FUNCTION that begins at or before the function and runs past
        `address` says the padding after a call aligns a loop head, not the next function."""
        fcm = d.fc_manager
        declared = None
        if fcm.config.USE_ELF_FDE_INTERIOR_GAPS:
            declared = fcm.declaredFdeRangeContaining(address)
        if declared is None and fcm._pdata_ranges:
            pdata = fcm.declaredExceptionRangeContaining(address)
            if pdata is not None and not pdata[2]:
                declared = pdata[:2]
        return declared is not None and declared[0] <= start_addr < declared[1]

    @staticmethod
    def _isUnwindActionFunclet(d, state, address, jump_destination):
        """Whether this jump leaves an x86 MSVC unwind action for the destructor it calls, or a
        frame handler stub for the handler.

        The actions run on the frame of the function they belong to, so they open on an
        `[ebp - x]` operand without building a frame, and end in a jump far away."""
        instructions = state.instructions
        if not instructions or d.disassembly.binary_info.bitness != 32:
            return False
        funclets = getattr(state, "cxx_funclet_blocks", None)
        if funclets and state.current_block and state.current_block[0][0] in funclets:
            # a funclet taken into the function it belongs to: its far jump is the destructor
            return not state.start_addr <= jump_destination <= address + 0x80
        # the entry is decoded first
        first = instructions[0]
        if len(instructions) == 1 and first[2] == "mov" and first[3].startswith("eax, 0x"):
            # the frame handler stub, `mov eax, FuncInfo; jmp __CxxFrameHandler3`
            magic = d.disassembly.getBytes(int(first[3][5:], 16), 4)
            return bool(magic) and len(magic) == 4 and struct.unpack("<I", bytes(magic))[0] in _CXX_FUNCINFO_MAGICS
        return (
            first[0] == state.start_addr
            and first[2] in ("lea", "mov", "and", "cmp", "test")
            and ("[ebp - " in first[3] or "[ebp + " in first[3])
            and not state.start_addr <= jump_destination <= address + 0x80
        )

    @staticmethod
    def _followsEntryLandingPad(d, state, address):
        """Whether only the function's endbr precedes this instruction: a CET stub's jump."""
        return address - state.start_addr == 4 and d.disassembly.getBytes(state.start_addr, 4) in (
            b"\xf3\x0f\x1e\xfa",
            b"\xf3\x0f\x1e\xfb",
        )

    @staticmethod
    def _isUnrelaxedTailJump(d, instruction, jump_destination):
        """Whether a near jmp went to a symbol rather than a label of its own function.

        Assemblers shrink a jump to a local label to the 2-byte form when the distance fits, but
        leave a jump to a function symbol at 5 bytes, since the linker resolves it. A 5-byte
        jump that would have fit, landing on an aligned address behind padding, is a tail call.
        """
        address, size, _, _ = instruction
        if size != 5 or not address < jump_destination <= address + size + 127:
            return False
        if d.disassembly.getByte(address) != 0xE9 or jump_destination % _ENTRY_ALIGNMENT:
            return False
        return d.disassembly.getByte(jump_destination - 1) in _ALIGNMENT_PADDING

    @staticmethod
    def _isInt3LedTailJump(d, instruction, jump_destination):
        """Whether an i386 `jmp rel32` lands behind int3 fill. MSVC fills between functions
        with int3, and a block of the own function never opens behind it, so the target is
        the entry of a function this one tail-calls (one that is only ever jumped to)."""
        address, size, _, _ = instruction
        if size != 5 or d.disassembly.binary_info.bitness != 32 or d.disassembly.getByte(address) != 0xE9:
            return False
        return d.disassembly.getBytes(jump_destination - 2, 2) == b"\xcc\xcc"

    @staticmethod
    def _isEpilogueTailJump(d, instruction, state, jump_destination):
        """Whether a `jmp rel32` with no frame of its own reaches the entry of another function.

        clang tail-calls a callee that way after popping the registers it saved, or from a
        stub that only loads arguments. The callee is often reached by nothing else, and
        following the jump would absorb it. A label of the own function is no entry: it does
        not sit aligned behind padding or a return and save callee-saved registers again
        with the caller's frame already gone."""
        address, size, _, _ = instruction
        if size != 5 or d.disassembly.getByte(address) != 0xE9:
            return False
        # a function can end in a tail jump to the one right behind it (`jmp` with a zero
        # displacement), which marks the next address as an entry for every jump that reaches it
        adjacent = (
            jump_destination == address + size
            or d.disassembly.getBytes(jump_destination - 5, 5) == b"\xe9\x00\x00\x00\x00"
        )
        if jump_destination == address + size and jump_destination in d.fc_manager.candidates:
            # a jump over nothing to where another function's tail call already pointed
            return True
        if jump_destination % _ENTRY_ALIGNMENT and not adjacent and not _behindFlowEnd(d, jump_destination):
            # code built for size (MSVC /O1) packs functions without alignment, each straight
            # behind the previous one's return or a short int3 run; gcc -Os leaves a nop or two
            # between them, and what saves registers behind those is no part of this function
            # (a short `jmp` over a nop is gcc -O0 code inside one function, not this)
            window = d.disassembly.getBytes(jump_destination - 8, 13)
            if not window or len(window) != 13:
                return False
            fill = window[:8].rstrip(b"\x90")
            return (
                len(fill) < 8
                and (fill.endswith(b"\xc3") or fill[-5:-4] == b"\xe9")
                and _savesCalleeRegisters(window[8:])
            )
        before = d.disassembly.getBytes(address - 7, 7)
        if not before or len(before) != 7:
            return False
        if (
            not adjacent
            and d.disassembly.getByte(jump_destination - 1) not in _TAIL_ENTRY_PRECEDERS
            and not _endsInMultiByteNop(d.disassembly.getBytes(jump_destination - _LONGEST_NOP, _LONGEST_NOP))
        ):
            return False
        if jump_destination < state.start_addr and _paddingFollowsFlowEnd(d, jump_destination):
            # a function's code does not sit ahead of its entry, aligned behind padding that
            # follows a return: a jump back there has left the function
            return True
        if not _endsEpilogue(before, 7, d.disassembly.binary_info.bitness) and not X86Backend._isArgumentStub(
            state, address
        ):
            return False
        head = d.disassembly.getBytes(jump_destination, 5)
        return bool(head) and len(head) == 5 and _savesCalleeRegisters(head)

    @staticmethod
    def _leavesForPaddedEntry(d, state, source, target):
        """Whether a direct branch reaches an entry of another function: an aligned address
        behind padding or a return that saves callee-saved registers, with the own entry or
        an entry something calls lying between the branch and it."""
        if (
            target < state.start_addr
            and d.disassembly.getByte(target - 1) == 0xC3
            and _returnsConstant(d.disassembly.getBytes(target, 6))
        ):
            # code built for size is not aligned, and a function's code does not sit ahead of
            # its entry straight behind another one's return (clang-cl /O1 tail-calls the
            # constant getters a switch returns from with `je`). MSVC's __finally bodies sit
            # there too, so only a getter counts
            return True
        if target % _ENTRY_ALIGNMENT or not _isPaddedEntry(d, target):
            return False
        if target < state.start_addr:
            return True
        return d.fc_manager.calledEntryBetween(min(source, target), max(source, target))

    @staticmethod
    def _isArgumentStub(state, address):
        """Whether the function so far is a straight run of at most four moves and loads
        from its entry up to `address`, touching neither the stack pointer nor control flow."""
        run = state.backtrackInstructions(address, _ARGUMENT_STUB_LENGTH + 1)
        if not run or len(run) > _ARGUMENT_STUB_LENGTH or run[0][0] != state.start_addr:
            return False
        cursor = state.start_addr
        for i_address, i_size, i_mnemonic, i_op_str, *_rest in run:
            if i_address != cursor or i_mnemonic not in _ARGUMENT_STUB_MNEMONICS:
                return False
            if i_op_str.split(",", 1)[0].strip() in ("esp", "rsp"):
                return False
            cursor += i_size
        return cursor == address

    @staticmethod
    def _sharedDispatchTargets(d, instruction, state):
        """Targets of a `jmp reg` that every case reaches by a jump, as gcc -O0 emits computed gotos.

        Each dispatch site loads the target ("mov eax, [eax*4 + table]") and jumps to one shared
        `jmp eax`, so the table read sits in front of the jumps leading here and not in front of
        this instruction. Each of those windows is read as if the jump were the dispatch.
        """
        address, _, mnemonic, operand = instruction
        targets = set()
        for source in sorted(state.code_refs_to.get(address, ())):
            if (source, address) not in state.jump_refs:
                continue
            preceding = state.backtrackInstructions(source + 1, 1)
            if not preceding or preceding[-1][0] != source or preceding[-1][2] != "jmp":
                continue
            jump = (source, preceding[-1][1], mnemonic, operand)
            targets.update(d.jumptable_analyzer.getJumpTargets(jump, state))
        return sorted(targets)

    @staticmethod
    def _resolveDelphiFinallyContinuation(d, instruction, state):
        """Recover the saved continuation past a Delphi HandleFinally thunk."""
        address, size, _, operand = instruction
        if (
            operand != "eax"
            or d.disassembly.binary_info.bitness != 32
            or not getattr(d.fc_manager, "_delphi_detected", False)
        ):
            return None
        block = state.current_block
        if not block or block[-1][2:4] != ("pop", "eax") or block[-1][0] + block[-1][1] != address:
            return None
        handler = d.disassembly.getBytes(address + size, 7)
        if not handler or len(handler) != 7 or handler[0] != 0xE9 or handler[5] != 0xEB:
            return None
        handler_target = (address + size + 5 + int.from_bytes(handler[1:5], "little", signed=True)) & 0xFFFFFFFF
        if not d.disassembly.binary_info.isInCodeAreas(handler_target):
            return None
        continuation = address + size + 7
        displacement = handler[6] - 256 if handler[6] >= 128 else handler[6]
        cleanup = continuation + displacement
        for index in range(len(block) - 2, -1, -1):
            previous = block[index]
            if previous[0] >= cleanup:
                mnemonic = previous[2].rpartition(" ")[2]
                if (
                    mnemonic.startswith(("push", "pop"))
                    or mnemonic in ("enter", "leave")
                    or re.search(r"\b(?:esp|sp)\b", previous[3])
                ):
                    return None
                continue
            if previous[0] + previous[1] != cleanup:
                return None
            if previous[2] != "push" or previous[1] != 5 or previous[3] != hex(continuation):
                return None
            if d.disassembly.binary_info.isInCodeAreas(continuation):
                return continuation
            return None
        return None

    @staticmethod
    def _handleApiJumpTarget(d, state, instruction_addr, import_slot, dereferenced):
        resolved_api = d._handleApiTarget(instruction_addr, import_slot, dereferenced, slot=import_slot)
        if resolved_api and state.isFirstInstruction():
            # the entire function body is this one jmp-to-import: a thunk, not a real routine
            state.setThunkCall(True)
        return resolved_api

    @staticmethod
    def _isPaddedLandingPad(d, state, i_address, previous_instruction, start_addr):
        """Whether this landing pad starts the function the decode is about to absorb.

        Only a pad reached by falling through padding qualifies. One that begins a block is
        the target of a branch already inside this function - which is how a switch case body
        is spelled in CET code - and cutting there would carve every one of them out.

        A function that has already booked an instruction past this address wraps around it,
        so cutting there would leave one function nested inside another. The alignment cut
        below declines for the same reason.

        Being a candidate is the weakest of these: every landing pad inside a code area is one,
        because the prologue scan seeds them all. It only rules out an address that candidate
        discovery already refused - one outside the code areas, or past the candidate cap.
        """
        if (
            previous_instruction is None
            or i_address == start_addr
            or i_address % _ENTRY_ALIGNMENT
            or previous_instruction[2].rpartition(" ")[2] != "nop"
            or not d.fc_manager.isFunctionCandidate(i_address)
        ):
            return False
        return state.max_instruction_start <= i_address

    def _analyzeEndInstruction(self, state):
        state.setSanelyEnding(True)
        state.setNextInstructionReachable(False)
        state.setBlockEndingInstruction(True)

    def _resolveSyscallNumber(self, preceding_instructions, bitness):
        """Conservatively recover the syscall-number register (rax on 64-bit,
        eax on 32-bit) by backtracking over the preceding block-local
        instructions.
        """
        if bitness == 64:
            # a 32-bit write (e.g. ``mov eax, 0x3c``) zero-extends into rax,
            # so eax also carries the syscall number on 64-bit.
            target_regs = ("rax", "eax")
            clobber_regs = ("rax", "eax", "ax", "al", "ah")
        else:
            target_regs = ("eax",)
            clobber_regs = ("eax", "ax", "al", "ah")
        for instruction in reversed(preceding_instructions):
            mnemonic = instruction[2].split(" ")[-1]
            if mnemonic in SYSCALL_BACKTRACK_BOUNDARY or mnemonic.startswith("j"):
                return None
            # instructions that implicitly modify rax/eax (no explicit destination
            # operand) must stop resolution, or a write could be silently skipped
            if mnemonic in SYSCALL_IMPLICIT_RAX_WRITERS:
                return None
            operands = [operand.strip().lower() for operand in instruction[3].split(",") if operand.strip()]
            # single-operand imul writes rdx:rax implicitly (the multi-operand
            # forms write only their explicit destination, handled below)
            if mnemonic == "imul" and len(operands) == 1:
                return None
            # xchg/xadd write both operands, so the target register being written is
            # not necessarily the first operand
            if mnemonic in ("xchg", "xadd") and any(operand in clobber_regs for operand in operands):
                return None
            # read-only instructions whose first operand is a source do not clobber
            if mnemonic in SYSCALL_READ_ONLY_INS:
                continue
            if not operands:
                # operand-less and not a known implicit writer (nop, cld, leave, ...)
                continue
            destination = operands[0]
            if destination not in clobber_regs:
                # this instruction does not touch the syscall register; keep going
                continue
            if mnemonic in ("mov", "movabs") and len(operands) == 2 and destination in target_regs:
                try:
                    # base 0 handles capstone's 0x-prefixed hex as well as decimal
                    return int(operands[1], 0)
                except ValueError:
                    # source is a register, memory operand, or expression -> unresolved
                    return None
            # any other write to the register family cannot be tracked conservatively
            return None
        return None

    @staticmethod
    def _scopeTableBlocks(d, start_addr, table):
        """The filter and handler blocks an MSVC x86 SEH scope table at `table` names, or ().

        The function pushes the table (with `push -2` for `_except_handler4`, `push -1` for
        `_except_handler3`, or ahead of a call to `__SEH_prolog4`). The blocks are part of that
        function: `__try` bodies run inside its frame, and it calls its own `__finally` blocks.
        SEH4 tables open with four cookie offsets ahead of the records; each record holds the
        enclosing level, the filter (0 for a `__finally`) and the handler."""
        # Windows' own x86 DLLs merge .rdata into .text, so the table may sit in a code area:
        # the record checks below are what tell a table from a pushed constant
        if not d.disassembly.isAddrWithinMemoryImage(table):
            return ()
        for records, top_level in ((table + 16, 0xFFFFFFFE), (table, 0xFFFFFFFF)):
            blocks = []
            for index in range(_SCOPE_TABLE_MAX_RECORDS):
                record = d.disassembly.getBytes(records + 12 * index, 12)
                if not record or len(record) != 12:
                    break
                enclosing, filter_block, handler = struct.unpack("<III", record)
                if enclosing != top_level and enclosing >= index:
                    break
                if not start_addr < handler < start_addr + _SCOPE_BLOCK_REACH:
                    break
                if filter_block and not start_addr < filter_block < start_addr + _SCOPE_BLOCK_REACH:
                    break
                blocks.append(handler)
                if filter_block:
                    blocks.append(filter_block)
            if blocks:
                return blocks
        return ()

    @staticmethod
    def _calledElsewhere(d, start_addr, address):
        """Whether a call from outside the function at `start_addr` names `address`. The runtime
        reaches a funclet or a scope table block through its table; at most the function itself,
        which lies in front of them, calls one (an SEH `__finally`)."""
        candidate = d.fc_manager.candidates.get(address)
        return candidate is not None and any(
            not start_addr <= source < address for source in candidate.call_ref_sources
        )

    def _queueScopeTableBlocks(self, d, state, table):
        for block in self._scopeTableBlocks(d, state.start_addr, table):
            if self._calledElsewhere(d, state.start_addr, block):
                continue
            # like a C++ funclet, a filter or handler behind a noreturn call may have been
            # analysed as a function of its own before this one
            d.absorbFunction(block, state)
            state.addUnreferencedBlock(block)

    def _queueCxxFunclets(self, d, state, handler):
        # every push of an address in range asks; one function answers each handler once
        seen = state.__dict__.setdefault("cxx_eh_handlers_seen", set())
        if handler in seen:
            return
        seen.add(handler)
        blocks, frame_handler = self._cxxFrameHandlerBlocks(d, state.start_addr, handler)
        blocks = [block for block in blocks if not self._calledElsewhere(d, state.start_addr, block)]
        if frame_handler is not None and d.disassembly.isAddrWithinMemoryImage(frame_handler):
            d.fc_manager.addCandidate(frame_handler)
        if blocks:
            state.cxx_funclet_blocks = getattr(state, "cxx_funclet_blocks", set()) | set(blocks)
        for block in blocks:
            # a funclet right behind a noreturn call opens like a function and can win the
            # candidate order against the function it belongs to
            d.absorbFunction(block, state)
            state.addUnreferencedBlock(block)

    @staticmethod
    def _cxxFrameHandlerBlocks(d, start_addr, handler):
        """The funclets the MSVC x86 C++ EH data behind `handler` names, and the frame handler.

        A function with C++ EH registers a per-function stub, pushed (MSVC) or stored into its
        registration node (clang-cl), that loads its FuncInfo into eax and jumps to
        __CxxFrameHandler3: `mov eax, FuncInfo; jmp`, behind a /GS cookie check in MSVC builds.
        The runtime calls the funclets the FuncInfo lists with the function's own frame, so
        they are part of it: the unwind map's cleanup actions and each try block's handlers.
        The stub's jump goes to the frame handler, a function of its own."""
        if not start_addr < handler < start_addr + _SCOPE_BLOCK_REACH:
            return (), None
        stub = d.disassembly.getBytes(handler, _CXX_EH_STUB_REACH)
        if not stub:
            return (), None
        stub = bytes(stub)
        position = stub.find(b"\xb8")
        while position != -1 and position + 6 <= len(stub):
            if stub[position + 5] in (0xE9, 0xEB):
                func_info = struct.unpack_from("<I", stub, position + 1)[0]
                blocks = X86Backend._cxxFuncInfoBlocks(d, start_addr, func_info)
                if blocks is not None:
                    return blocks, X86Backend._stubJumpTarget(handler + position + 5, stub[position + 5 :])
            position = stub.find(b"\xb8", position + 1)
        return (), None

    @staticmethod
    def _stubJumpTarget(address, code):
        if code[0] == 0xEB and len(code) >= 2:
            return (address + 2 + struct.unpack_from("<b", code, 1)[0]) & 0xFFFFFFFF
        if code[0] == 0xE9 and len(code) >= 5:
            return (address + 5 + struct.unpack_from("<i", code, 1)[0]) & 0xFFFFFFFF
        return None

    @staticmethod
    def _cxxFuncInfoBlocks(d, start_addr, func_info):
        """Funclet addresses a FuncInfo at `func_info` lists, or None if it is no FuncInfo."""
        header = d.disassembly.getBytes(func_info, 20)
        if not header or len(header) != 20:
            return None
        magic, max_state, unwind_map, n_try, try_map = struct.unpack("<5I", bytes(header))
        if magic not in _CXX_FUNCINFO_MAGICS or max_state > _CXX_EH_MAX_ENTRIES or n_try > _CXX_EH_MAX_ENTRIES:
            return None

        def local(address):
            return start_addr < address < start_addr + _SCOPE_BLOCK_REACH

        blocks = []
        entries = d.disassembly.getBytes(unwind_map, 8 * max_state) if max_state else b""
        if max_state and (not entries or len(entries) != 8 * max_state):
            return None
        for index in range(max_state):
            action = struct.unpack_from("<I", entries, 8 * index + 4)[0]
            if action and local(action):
                blocks.append(action)
        tries = d.disassembly.getBytes(try_map, 20 * n_try) if n_try else b""
        if n_try and (not tries or len(tries) != 20 * n_try):
            return None
        budget = _CXX_EH_MAX_ENTRIES
        for index in range(n_try):
            n_catches, handlers = struct.unpack_from("<II", tries, 20 * index + 12)
            # a real FuncInfo lists a handful of catches; bound the reads over all try blocks
            budget -= n_catches
            if budget < 0:
                return None
            entries = d.disassembly.getBytes(handlers, 16 * n_catches) if n_catches else b""
            if n_catches and (not entries or len(entries) != 16 * n_catches):
                return None
            for catch in range(n_catches):
                address = struct.unpack_from("<I", entries, 16 * catch + 12)[0]
                if local(address):
                    blocks.append(address)
        return blocks

    @staticmethod
    def _frameHandlerBlocks(d, push_address, handler):
        """The blocks of a Delphi exception frame whose handler `push_address` pushes, or ().

        `push handler; push dword ptr fs:[reg]; mov fs:[reg], esp` links a frame whose handler
        is a stub inside the same routine: `jmp` to the runtime's HandleFinally,
        HandleAnyException or HandleOnException, followed by the `finally` jump, the `except`
        body, or a table of (class, handler) pairs. The runtime returns into those, nothing
        branches there, and they belong to the routine that set the frame up."""
        if not push_address < handler < push_address + _SCOPE_BLOCK_REACH:
            return ()
        link = d.disassembly.getBytes(push_address + 5, 3)
        stub = d.disassembly.getBytes(handler, 17)
        if (
            not link
            or len(link) != 3
            or link[:2] != b"\x64\xff"
            or not 0x30 <= link[2] <= 0x37
            or not stub
            or len(stub) != 17
            or stub[0] != 0xE9
        ):
            return ()
        body = handler + 5
        if stub[5] in (0xEB, 0xE9):
            # try/finally: `push after` ahead of the finally code, which returns there; the stub
            # jumps back to that code, and `after` sits right behind the stub
            if stub[5] == 0xEB:
                after = body + 2
                finally_code = after + struct.unpack("<b", stub[6:7])[0]
            else:
                after = body + 5
                finally_code = after + struct.unpack("<i", stub[6:10])[0]
            if d.disassembly.getBytes(finally_code - 5, 5) == b"\x68" + struct.pack("<I", after):
                return (handler, body, after)
        count, _class, first_block = struct.unpack("<III", stub[5:17])
        if not 0 < count <= _SCOPE_TABLE_MAX_RECORDS or not body < first_block < body + _SCOPE_BLOCK_REACH:
            return (handler, body)
        blocks = [handler]
        for index in range(count):
            pair = d.disassembly.getBytes(body + 4 + 8 * index, 8)
            if not pair or len(pair) != 8:
                return (handler,)
            block = struct.unpack("<II", pair)[1]
            if not body < block < body + _SCOPE_BLOCK_REACH:
                return (handler,)
            blocks.append(block)
        return tuple(blocks)

    @staticmethod
    def _declaredWatch(fcm, start_addr):
        """What `_endsAtDeclaredBoundary` can act on for one function, so that the instructions
        it cannot act on are passed over without a call: the end of the function's own primary
        RUNTIME_FUNCTION and the declared routine starts."""
        if not fcm.has_declared_layout:
            return _UNWATCHED
        own_extent = fcm.primaryExceptionExtent(start_addr) if fcm._pdata_ranges else None
        if own_extent is None and not fcm._pdata_ranges:
            own_fde = fcm.declaredFdeRangeContaining(start_addr + 1)
            own_extent = own_fde if own_fde is not None and own_fde[0] == start_addr else None
        own_end = own_extent[1] if own_extent is not None else None
        declared = fcm.declaredRoutineStartSet()
        if own_end is None and not declared:
            return _UNWATCHED
        return own_end, declared

    @staticmethod
    def _endsAtDeclaredBoundary(
        d, state, i_address, i_size, i_mnemonic, previous_address, previous_mnemonic, start_addr
    ):
        """Whether the unwind records end the function in front of this instruction.

        Most images declare no routines at all, so the per-instruction checks are skipped
        for them with one test."""
        fcm = d.fc_manager
        declared = fcm.declaredRoutineStartSet()
        if declared:
            if previous_mnemonic == "call" and i_address in declared and start_addr in declared:
                # the FDEs open another routine right behind the call, so the callee does not
                # return (clang -Os packs functions with no padding in between)
                state.removeCodeRef(previous_address, i_address)
                state.setBlockEndingInstruction(True)
                state.endBlock()
                state.setSanelyEnding(True)
                fcm.addCandidate(i_address)
                return True
            if (
                i_size >= 2
                and i_mnemonic.endswith("nop")
                and d.disassembly.getBytes(i_address, i_size) in GAP_SEQUENCES.get(i_size, ())
                and _fillRunReaches(d, i_address + i_size, declared)
            ):
                # alignment fill in front of the routine the FDEs open next: glibc's
                # `__memcpy_chk` runs on into `__memcpy` through it, but the fill belongs to neither
                if previous_address is not None:
                    state.removeCodeRef(previous_address, i_address)
                state.setBlockEndingInstruction(True)
                state.endBlock()
                state.setSanelyEnding(True)
                return True
        if previous_address is None:
            return False
        if not fcm._pdata_ranges:
            own_fde = fcm.declaredFdeRangeContaining(start_addr + 1)
            if previous_mnemonic == "call" and own_fde is not None and own_fde == (start_addr, i_address):
                # falling out of the own FDE behind a call: the callee does not return, and
                # what the bytes there decode to is not the function's (Zig debug builds)
                state.removeCodeRef(previous_address, i_address)
                state.setBlockEndingInstruction(True)
                state.endBlock()
                state.setSanelyEnding(True)
                return True
            return False
        own_extent = fcm.primaryExceptionExtent(start_addr)
        if (
            own_extent is not None
            and own_extent[1] == i_address
            and not fcm.isPdataFragmentStart(i_address)
            # only a call that never returns (or mingw -O0's `nop` behind one) runs out of a
            # function; plain code running on past the record says the record is too short
            and (previous_mnemonic == "call" or previous_mnemonic.endswith("nop"))
        ):
            # running out of the own RUNTIME_FUNCTION: whatever came last (a call that never
            # returns, mingw -O0's `nop` behind it, MSVC's rethrow in a catch funclet) ended
            # it, and what follows is the next routine, with or without a record of its own
            state.removeCodeRef(previous_address, i_address)
            state.setBlockEndingInstruction(True)
            state.endBlock()
            state.setSanelyEnding(True)
            if fcm.primaryExceptionExtent(i_address) is not None:
                fcm.addCandidate(i_address)
            return True
        if (
            previous_mnemonic == "nop"
            and i_address - previous_address == 1
            and d.disassembly.getBytes(previous_address - 5, 1) == b"\xe8"
            and fcm.primaryExceptionExtent(i_address) is not None
        ):
            fragment = fcm.declaredExceptionRangeContaining(previous_address)
            if fragment is not None and fragment[2] and fragment[1] == i_address:
                # MSVC's `call; nop` closing a chained part of the function, with the next
                # primary record right behind: the callee throws, and what follows is a funclet
                state.removeCodeRef(previous_address, i_address)
                state.setBlockEndingInstruction(True)
                state.endBlock()
                state.setSanelyEnding(True)
                fcm.addCandidate(i_address)
                return True
        return False

    def _analyzeInterrupt(self, d, state, i_address, i_size, i_op_str):
        """Handle the interrupts that end a function; whether this one was such a gate."""
        if (
            i_op_str == "0x29"
            and d.disassembly.binary_info._getLiefType() == "PE"
            and not _deadReturnFollows(d.disassembly.getBytes(i_address + i_size, 8))
        ):
            # __fastfail: Windows ends the process there, nothing runs after it. MSVC may
            # still emit the dead `ret` of the function behind it, which stays its own
            self._analyzeEndInstruction(state)
            return True
        if i_op_str != "0x80":
            return False
        # int 0x80 is always the 32-bit ABI syscall gate (eax), even from a 64-bit process.
        # Backtrack with bitness=64 regardless: its register set (rax/eax/ax/al/ah) is a
        # strict superset of the 32-bit one, so it also catches a full-width "mov rax, N"
        # write that a 64-bit binary may still use before dropping into int 0x80 -- forcing
        # 32 here would drop "rax" from the clobber set and silently walk past that write.
        syscall_number = self._resolveSyscallNumber(state.current_block, 64)
        # int 0x80 only reads the low 32 bits (eax); truncate in case a full-width
        # "mov rax, N" write resolved a value wider than that (e.g. mov rax, 0x100000001).
        if syscall_number is not None and (syscall_number & 0xFFFFFFFF) in INT80_EXIT_NUMBERS:
            self._analyzeEndInstruction(state)
            if LOGGER.isEnabledFor(logging.DEBUG):
                LOGGER.debug("  analyzeFunction() found program ending instruction @0x%08x", i_address)
        return True

    # --- engine entry point ----------------------------------------------
    def analyzeInstruction(self, disassembler, instruction, state, previous_instruction, start_addr):
        d = disassembler
        i = instruction
        i_address, i_size, i_mnemonic, i_op_str = i
        if previous_instruction is not None:
            previous_address = previous_instruction[0]
            previous_mnemonic = previous_instruction[2]
            if " " in previous_mnemonic:
                previous_mnemonic = previous_mnemonic.rpartition(" ")[2]
        else:
            previous_address = None
            previous_mnemonic = None
        # remove potential "bnd" prefix
        i_mnemonic_noprefix = i_mnemonic
        if " " in i_mnemonic_noprefix:
            i_mnemonic_noprefix = i_mnemonic_noprefix.rpartition(" ")[2]
        if i_mnemonic_noprefix == "endbr64" and self._isPaddedLandingPad(
            d, state, i_address, previous_instruction, start_addr
        ):
            # The alignment cut below fires only where the padding follows a call, so a
            # function that ends any other way and is padded up to the next entry runs
            # straight into it and reports the pair as one. A CET landing pad is emitted only
            # where an indirect branch can arrive, which is the entry-shape evidence that
            # alignment and padding alone do not carry.
            #
            # The fall-through reference is deliberately kept. Where the pad belongs to
            # another function this edge is what a tail call into it looks like, and where it
            # is a switch case body the dispatch already owns, removing it would delete a real
            # edge and leave the block before it with no successor at all.
            state.setBlockEndingInstruction(True)
            state.endBlock()
            state.setSanelyEnding(True)
            return True
        if state.declared_watch is not _UNWATCHED and i_address != start_addr:
            watch = state.declared_watch
            if watch is None:
                watch = state.declared_watch = self._declaredWatch(d.fc_manager, start_addr)
            own_end, declared = watch
            if (
                (own_end is not None and previous_address is not None and i_address <= own_end < i_address + i_size)
                # a one-byte `nop` behind a call may close a chained part of the function
                or (own_end is not None and previous_mnemonic == "nop" and i_address - previous_address == 1)
                or (
                    declared
                    and (
                        i_address in declared
                        or i_address + i_size in declared
                        or (
                            i_size >= 2
                            and i_mnemonic.endswith("nop")
                            and (previous_address is None or previous_mnemonic == "call")
                        )
                    )
                )
            ) and self._endsAtDeclaredBoundary(
                d, state, i_address, i_size, i_mnemonic, previous_address, previous_mnemonic, start_addr
            ):
                return True
        i_kind = _INS_KIND.get(i_mnemonic_noprefix)
        # the engine calls this for every decoded instruction, so the operand is screened for a
        # bracket here rather than paying a call to find out there is nothing to record
        if i_op_str and "[" in i_op_str:
            self._recordAbsoluteDataRefs(d, i_address, i_op_str, state)
            if i_mnemonic_noprefix == "lea" and "[rip + 0x" in i_op_str:
                self._seedAddressTakenCode(d, i_address + i_size + d.getReferencedAddr(i_op_str), state)
        if i_kind is None:
            if (
                i_mnemonic_noprefix == "push"
                and i_size == 5
                and i_op_str.startswith("0x")
                and d.disassembly.binary_info.bitness == 32
            ):
                pushed = int(i_op_str, 16)
                self._queueScopeTableBlocks(d, state, pushed)
                self._queueCxxFunclets(d, state, pushed)
                frame_blocks = self._frameHandlerBlocks(d, i_address, pushed)
                if frame_blocks:
                    # the stub's jump goes to the runtime: a candidate before the stub is
                    # decoded, or the first frame to reach it absorbs the runtime routine
                    stub_jump = pushed + 5 + struct.unpack("<i", d.disassembly.getBytes(pushed + 1, 4))[0]
                    if (
                        stub_jump not in d.disassembly.ins2fn
                        and stub_jump not in state.instruction_start_bytes
                        and d.fc_manager.addCandidate(stub_jump) is not False
                        and d.fc_manager.isFunctionCandidate(stub_jump)
                    ):
                        # the jump analysis reads the start set, which addCandidate leaves alone
                        d.fc_manager.getFunctionStartCandidates().add(stub_jump)
                for block in frame_blocks:
                    state.addUnreferencedBlock(block)
            elif (
                i_mnemonic_noprefix == "mov"
                and i_size == 7
                and i_op_str.startswith("dword ptr [e")
                and d.disassembly.binary_info.bitness == 32
            ):
                # clang-cl stores the C++ EH handler stub into the registration node instead, through ebp
                # or a register pointing at the node
                stored = i_op_str.rpartition(", ")[2]
                if stored.startswith("0x"):
                    self._queueCxxFunclets(d, state, int(stored, 16))
            if i_mnemonic_noprefix.startswith("j"):
                LOGGER.error(
                    "unsupported jump @0x%08x (0x%08x): %s %s",
                    i_address,
                    start_addr,
                    i_mnemonic,
                    i_op_str,
                )
            elif i_mnemonic_noprefix == "int" and self._analyzeInterrupt(d, state, i_address, i_size, i_op_str):
                pass
            elif (
                previous_address is not None
                and i_address != start_addr
                # a call used to be the only way in, on the theory that padding follows a function
                # that ended in a noreturn call; GCC pads between functions whatever the previous
                # one ended with, and those were swallowed into their predecessor
                and (
                    previous_mnemonic == "call"
                    or (self._opensWithFillerByte(d, i_address) and self._paddingFillsToAlignment(d, i_address))
                )
            ):
                reached_by_call = previous_mnemonic == "call"
                instruction_bytes = d.getDisasmWindowBuffer(i_address)
                # isAlignmentSequence can only return True when the FIRST decoded instruction's bytes
                # are in GAP_SEQUENCES (otherwise it breaks with instructions_analyzed == 0, and the
                # trailing-mnemonic check can only force False), so this byte-level test is a
                # necessary condition and rejecting on its negation cannot change any outcome.
                # Measured on the bundled fixtures: rejects 99.0% of 3616 calls with zero false rejects.
                has_alignment_sequence = False
                if d.disassembly.binary_info.bitness == 64 and instruction_bytes[:2] in _ZERO_EXTENDING_MOVES:
                    # in 64-bit code `mov r32, r32` clears the upper half, which is how a callee's
                    # 32-bit result gets widened: an instruction, not padding
                    pass
                elif instruction_bytes[:1] in GAP_SEQUENCE_FIRST_BYTES:
                    for size, sequences in GAP_SEQUENCES.items():
                        if instruction_bytes[:size] in sequences:
                            instruction_sequence = list(d.capstone.disasm_lite(instruction_bytes, i_address))
                            has_alignment_sequence = d.fc_manager.isAlignmentSequence(
                                instruction_sequence, instruction_bytes
                            )
                            break
                is_alignment_evidence = (
                    getattr(d.disassembly, "language_guess", None) != "go" and has_alignment_sequence
                )
                # the entry the padding leads to: a hotpatch prologue is its own entry
                seed_address = (
                    i_address if d.fc_manager.isHotpatchPrologue(instruction_bytes[:5]) else (i_address + 15) & ~15
                )
                # after a call, a candidate at the entry the padding leads to is as much evidence as
                # one at the padding itself; asking only the padding's address swallowed
                # prologue-less candidates behind a noreturn call. Padding reached by falling
                # through can be loop-head alignment, so it keeps the entry-shape gate below.
                # a candidate inside a whole routine's FDE range is a stray reference, no entry
                is_candidate_evidence = (
                    d.fc_manager.isFunctionCandidate(i_address)
                    and d.fc_manager.declaredRoutineInterior(i_address) is None
                ) or (
                    has_alignment_sequence
                    and reached_by_call
                    and (
                        d.fc_manager.isFunctionCandidate(seed_address)
                        # the FDEs open a routine where the padding ends
                        or d.fc_manager.isDeclaredRoutineStart(seed_address)
                    )
                )
                # padding reached by falling through carries no prior that the function ended, so it
                # is gated on every format, not only on PE
                needs_entry_shape = d.disassembly.binary_info._getLiefType() == "PE" or not reached_by_call
                # MSVC also int3/nop-pads mid-function (after noreturn calls, loop-head
                # alignment) on PE images, so alignment-only evidence (no candidate hit at
                # i_address) needs its seed to actually decode as a function entry before
                # cutting -- real PE starts are seeded by exports/pdata/candidates anyway.
                # GCC aligns loop heads with the encodings it pads between functions with, so
                # a fall-through cut needs the same on any format; after a call the other
                # formats stay exempt, where clang/GCC/Go pad between real functions with
                # prologue-less entries the cut would lose.
                if (
                    is_alignment_evidence
                    and not is_candidate_evidence
                    and needs_entry_shape
                    and not d.fc_manager.hasCommonPrologue(seed_address)
                ):
                    if LOGGER.isEnabledFor(logging.DEBUG):
                        LOGGER.debug(
                            "    current function: 0x%x ---> alignment sequence after call seeds non-entry-shaped 0x%08x, NOT cutting block at -> 0x%08x.",
                            start_addr,
                            seed_address,
                            i_address,
                        )
                    return False
                if (
                    is_alignment_evidence
                    and not is_candidate_evidence
                    and self._insideOwnDeclaredRange(d, start_addr, seed_address)
                ):
                    return False
                if (
                    is_alignment_evidence
                    and not is_candidate_evidence
                    and reached_by_call
                    and self._callReachesReturn(d, previous_instruction)
                ):
                    # a callee whose own code returns gives control back here: the padding
                    # aligns a label of this function (Free Pascal aligns those behind calls)
                    return False
                if is_alignment_evidence or is_candidate_evidence:
                    # LLVM and GCC sometimes tends to produce lots of tailcalls that basically mess with function end detection, we cut whenever we find effective nops after calls
                    # however, Go tends to insert alignment NOPs after calls, too, but in this case, they are no tailcall indicator
                    # apparently calls are frequently padded with NOPs, so one last chance to continue disassembly is when we already have instructions for our function beyond this call.
                    max_instruction_start = getattr(state, "max_instruction_start", None)
                    if max_instruction_start is None:
                        max_instruction_start = max(state.instruction_start_bytes, default=-1)
                    if max_instruction_start <= i_address:
                        if LOGGER.isEnabledFor(logging.DEBUG):
                            LOGGER.debug(
                                "    current function: 0x%x ---> ran into alignment sequence after call -> 0x%08x, cutting block here.",
                                start_addr,
                                i_address,
                            )
                        # remove next instruction from references
                        state.removeCodeRef(previous_address, i_address)
                        # end block
                        state.setBlockEndingInstruction(True)
                        state.endBlock()
                        state.setSanelyEnding(True)
                        if has_alignment_sequence:
                            # A hotpatch stub right after a call can look like alignment padding
                            # (its leading `mov edi, edi` is an effective NOP), but that byte pair
                            # is the next function's true entry. Seed it directly rather than the
                            # 16-byte-rounded address, which would land two bytes late.
                            if d.fc_manager.isHotpatchPrologue(instruction_bytes[:5]):
                                next_candidate_address = i_address
                            else:
                                next_candidate_address = (i_address + 15) & ~15
                            if LOGGER.isEnabledFor(logging.DEBUG):
                                LOGGER.debug(
                                    "  Adding: 0x%x as candidate.",
                                    next_candidate_address,
                                )
                            next_candidate_address = d.fc_manager.entryBehindSanitizerPrefix(next_candidate_address)
                            d.fc_manager.addCandidate(next_candidate_address, is_gap=True)
                        return True
                    elif LOGGER.isEnabledFor(logging.DEBUG):
                        LOGGER.debug(
                            "    current function: 0x%x ---> alignment sequence seems to just pad a call -> 0x%08x, NOT cutting block here.",
                            start_addr,
                            i_address,
                        )
        elif i_kind == _KIND_CALL:
            following = i_address + i_size
            noreturn_kind = self._analyzeCallInstruction(d, i, state)
            if noreturn_kind and not self._keepsCodeAfterNoreturnCall(d, state, following, noreturn_kind):
                # a call that never returns: what follows the call is not this path's code
                self._analyzeEndInstruction(state)
                if (
                    getattr(d.disassembly, "language_guess", None) != "go"
                    and self._opensWithFillerByte(d, following)
                    and self._paddingFillsToAlignment(d, following)
                ):
                    # and filler up to the next boundary puts the next function's entry there,
                    # as the alignment-after-call rule above seeds it
                    window = d.getDisasmWindowBuffer(following)
                    entry = following if d.fc_manager.isHotpatchPrologue(window[:5]) else (following + 15) & ~15
                    d.fc_manager.addCandidate(d.fc_manager.entryBehindSanitizerPrefix(entry), is_gap=True)
        elif i_kind == _KIND_JMP:
            self._analyzeJmpInstruction(d, i, state)
        elif i_kind == _KIND_LOOP:
            self._analyzeLoopInstruction(d, i, state)
        elif i_kind == _KIND_CJMP:
            self._analyzeCondJmpInstruction(d, i, state)
            # we do not analyze any potential exception handler (tricks), so treat breakpoints as exit condition
        elif i_kind == _KIND_RET:
            self._analyzeEndInstruction(state)
            if LOGGER.isEnabledFor(logging.DEBUG):
                LOGGER.debug(
                    "  analyzeFunction() found ending instruction @0x%08x",
                    i_address,
                )
            if previous_address is not None and previous_mnemonic == "push":
                push_ret_destination = d.getReferencedAddr(previous_instruction[3].strip())
                if push_ret_destination and d.disassembly.isAddrWithinMemoryImage(push_ret_destination):
                    LOGGER.debug(
                        "  analyzeFunction() found push-return jump obfuscation: @0x%08x",
                        i_address,
                    )
                    state.addBlockToQueue(push_ret_destination)
                    state.addCodeRef(i_address, push_ret_destination, by_jump=True)
        elif i_kind == _KIND_TRAP:
            if (
                i_mnemonic_noprefix == "int3"
                and (
                    previous_mnemonic in ("nop", "call", "int")
                    # Go breaks with `int $3` (cd 03) and pads with int3: its crash store
                    # (`mov dword ptr [0x1005], 0x1234`) is followed by fill alone
                    or getattr(d.disassembly, "language_guess", None) == "go"
                )
                and i_address != start_addr
                and self._int3RunReachesAlignment(d, i_address)
            ):
                # a function that ends in a call that does not return (Go adds a `nop` behind
                # it, MSVC ends on `int 0x29`) is followed by int3 filler up to the next entry:
                # the filler is not the function's
                state.removeCodeRef(previous_address, i_address)
                state.setBlockEndingInstruction(True)
                state.endBlock()
                state.setSanelyEnding(True)
                return True
            self._analyzeEndInstruction(state)
            if LOGGER.isEnabledFor(logging.DEBUG):
                LOGGER.debug(
                    "  analyzeFunction() found ending instruction @0x%08x",
                    i_address,
                )
        elif i_kind == _KIND_SYSCALL:
            syscall_number = self._resolveSyscallNumber(state.current_block, d.disassembly.binary_info.bitness)
            if syscall_number in SYSCALL_EXIT_NUMBERS:
                self._analyzeEndInstruction(state)
                if LOGGER.isEnabledFor(logging.DEBUG):
                    LOGGER.debug(
                        "  analyzeFunction() found program ending instruction @0x%08x",
                        i_address,
                    )
        return False
