"""x86/x64 function-candidate discovery.

The candidate registry, priority queue, evidence bookkeeping and gap
bookkeeping live in the architecture-neutral base under :mod:`smda.common`;
this subclass supplies the x86 byte-level scans: 0xE8 call-reference discovery,
prologue byte-pattern seeding, jmp/call-pointer and PLT stub-chain discovery,
PE x64 ``.pdata`` exception-record seeding, and the NOP/padding-aware gap scan.
"""

import bisect
import logging
import re
import struct

import lief
from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from smda.common.ExceptionHandling import reraise_non_operational_exception
from smda.common.FunctionCandidateManager import FunctionCandidateManager as _CommonFunctionCandidateManager
from smda.common.FunctionCandidateManager import relocationTypeName as _relocationTypeName
from smda.utility.ElfFileLoader import ElfFileLoader

from .definitions import (
    COMMON_PROLOGUES,
    DEFAULT_PROLOGUES,
    DEFAULT_PROLOGUES_64,
    END_INS,
    ENDBR64_BYTES,
    GAP_SEQUENCES,
    JMP_INS,
)
from .FunctionCandidate import FunctionCandidate

LOGGER = logging.getLogger(__name__)

# a run of adjacent relocated slots this long, its targets within this span, reads as a switch table
_SWITCH_TABLE_MIN_SLOTS = 4
_SWITCH_TABLE_SPAN = 0x4000
# how far behind a candidate a call into it is checked against decoding from the candidate
_SELF_CALL_WINDOW = 0x100

# bytes.lstrip() can skip long runs of one-byte padding in C instead of
# crawling them byte-by-byte in the gap scanner.
_PADDING_STRIP_BYTES = bytes(sorted(seq[0] for seq in GAP_SEQUENCES[1]))
# the nop encodings `.p2align` pads code with; `66 90` stays out, it is a hotpatch entry
_ALIGNMENT_NOPS = {
    size: frozenset(seq for seq in sequences if seq == b"\x90" or b"\x0f\x1f" in seq)
    for size, sequences in GAP_SEQUENCES.items()
}
# first bytes of encodings capstone spells `nop` (0x90 is already consumed as
# one-byte padding above). anything else cannot be a nop, so the 15-byte
# disasm_lite probe is skippable.
_NOP_START_BYTES = frozenset({0x0F, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF2, 0xF3})
# in 64-bit every REX prefix opens one too -- `40 90`, `48 0f 1f 00`, and
# `41 0f 1f 00` which capstone spells `nop dword ptr [r8]`. Without them the scan
# books a candidate on REX-padded alignment filler where it used to step over it.
# Kept off the 32-bit set because 0x40-0x4F are inc/dec there and never a nop, so
# admitting them would spend a 15-byte disassembly on every one. Swept against
# capstone over all 256 first bytes in both modes: 32-bit needs nothing beyond the
# set above, 64-bit needs exactly this range on top of it.
_NOP_START_BYTES_64 = _NOP_START_BYTES | frozenset(range(0x40, 0x50))

# The lowest score any multi-byte (length 3/4/5) COMMON_PROLOGUES entry carries, across
# both bitnesses. Used as the "looks like a real function entry" floor for hasCommonPrologue:
# excludes the single-opcode-byte fallback table's weak entries (score as low as 1) while
# still admitting its one strong signal (0x55 "push ebp/rbp", scored 51/33).
_ENTRY_SHAPE_MIN_SCORE = 30

# Byte pairs GAP_SEQUENCES treats as skippable filler that a function is also emitted with as
# its own first instruction. Per bitness and deliberately narrow: on x86 only `mov edi, edi`,
# the hotpatch landing pad; widening either set was measured to cost true positives. `mov ecx,
# ecx` is not inert in 64-bit mode -- it truncates rcx, and MSVC opens argument-forwarding
# thunks with it.
_ENTRY_PAD_SEQUENCES = {
    32: frozenset({b"\x8b\xff", b"\x89\xff"}),
    64: frozenset({b"\x66\x90", b"\x8b\xc9"}),
}

# MSVC aligns function entries to 16 bytes.
_CODE_ALIGNMENT = 16

# Delphi method tables are runs of 32-bit pointers into code. A run is only read as a table
# when most of its entries are already recovered functions and code takes a data reference to
# it; measured on a PE corpus, the self-validation test alone admits a thousand addresses that
# point at data. The scan polls the analysis budget once per 64 KiB rather than per entry.
_POINTER_TABLE_ENTRY_SIZE = 4
_POINTER_TABLE_MIN_RUN = 4
_POINTER_TABLE_MIN_KNOWN_RATIO = 0.8
_POINTER_TABLE_POLL_BYTES = 0x10000

# Written as `A(BA)+B` rather than the equivalent `(AB){2,}` so the pattern starts with a literal:
# only then does the regex engine emit a prefix fast-search instead of entering the matcher at
# every offset of the mapped image.
_RE_STUB_BLOCK = re.compile(b"\xff\x25(?:[\x00-\xff]{4}\xff\x25)+[\x00-\xff]{4}")
_RE_STUB_ENTRY = re.compile(b"\xff\x25(?P<function>[\x00-\xff]{4})")
_RE_PLT_BLOCK = re.compile(
    b"\xff\x25(?:[\x00-\xff]{4}\x68[\x00-\xff]{4}\xe9[\x00-\xff]{4}\xff\x25)+[\x00-\xff]{4}\x68[\x00-\xff]{4}\xe9[\x00-\xff]{4}"
)
_RE_PLTSEC_BLOCK = re.compile(
    b"\xf3\x0f\x1e\xfa\xf2\xff\x25(?:[\x00-\xff]{4}\x0f\x1f\x44\x00\x00\xf3\x0f\x1e\xfa\xf2\xff\x25)+[\x00-\xff]{4}\x0f\x1f\x44\x00\x00"
)
_RE_PLTSEC_ENTRY = re.compile(b"\xf3\x0f\x1e\xfa\xf2\xff\x25(?P<function>[\x00-\xff]{4})")

_PDATA_ENTRY_SIZE = 12
# items (candidates, matches or exception records) a scan steps over between budget polls, mirroring
# _TIMEOUT_POLL_BLOCKS in the engine. A whole exception table is walked inside one call, so
# the poll in the pass around it never comes round again while that walk is running
_TIMEOUT_POLL_INTERVAL = 4096
_PUSH_RBP = 0x55
_PUSH_PAIR_PROLOGUE = b"\x41\x57\x41\x56"  # push r15; push r14
_PUSH_RETURN_ADDRESS_COPY = b"\xff\x71\xfc"  # push dword [ecx-4]
_REALIGN_STACK = b"\x8d\x4c\x24\x04\x83\xe4\xf0"  # lea ecx, [esp+4]; and esp, -16
_UBSAN_FUNCTION_SIGNATURE = b"\xfe\xca\x05\xc1"  # 0xc105cafe
_UBSAN_FUNCTION_PREFIX_SIZE = 8
_ENDBR_INSTRUCTIONS = (b"\xf3\x0f\x1e\xfa", b"\xf3\x0f\x1e\xfb")
# a ret, int3 or nop right before a match reads as the end of the previous routine
_FUNCTION_END_BYTES = frozenset((0xC3, 0xCC, 0x90))
# how long a failed gap candidate's straight run may be for the scan to resume right behind it
_SHORT_FAILED_RUN = 16
_FLAG_SETTERS = frozenset(("test", "cmp", "and", "or", "xor", "sub", "add", "dec", "inc", "bt", "neg"))
# How far back a declared entry has to sit for the byte in question to be inside it rather
# than an entry itself: one instruction's worth of the openings this pattern appears behind.
_DECLARED_START_WINDOW = 8
_PDATA_MIN_ENTRIES = 16
_PDATA_SEED_ENTRIES = 4
# A sample only finds a table if it lands inside one with a whole seed window left, so this
# must stay <= (_PDATA_MIN_ENTRIES - _PDATA_SEED_ENTRIES) * _PDATA_ENTRY_SIZE.
_PDATA_SAMPLE_STRIDE = 128
_PDATA_MAX_FUNCTION_SIZE = 0x100000
# UNWIND_INFO byte 0 packs Version (bits 0-2, always 1) and Flags (bits 3-7), and only
# EHANDLER/UHANDLER/CHAININFO are defined -- so just these eight byte values are legal.
_UNWIND_INFO_FIRST_BYTES = frozenset(0x01 | (flags << 3) for flags in range(8))

_INT3 = b"\xcc"
#: How far past a failed gap candidate to look for the padding run that ends it. A failed
#: candidate whose gap holds no padding within this costs nothing and keeps the old behaviour.
_FAILED_GAP_RESUME_WINDOW = 4096
#: Alignment a resumed entry has to already sit on. Compilers align function entries; a byte
#: that follows padding without being aligned is padding inside something else.
_ENTRY_ALIGNMENT = 16
#: Instructions after which straight-line code has nowhere to fall through to.
_STRAIGHT_LINE_TERMINATORS = END_INS | JMP_INS


def _endsEpilogue(body, position):
    """Whether the bytes before `position` end an x64 epilogue: a pop of a callee-saved register
    or the `add rsp` that frees the frame."""
    if position >= 1 and body[position - 1] in (0x5B, 0x5D, 0x5E, 0x5F):
        return True
    if position >= 2 and body[position - 2] == 0x41 and 0x5C <= body[position - 1] <= 0x5F:
        return True
    if position >= 4 and body[position - 4 : position - 1] == b"\x48\x83\xc4":
        return True
    return position >= 7 and body[position - 7 : position - 4] == b"\x48\x81\xc4"


def _lastAlignedWord(raw, word, size):
    """Offset of the last `size`-aligned occurrence of `word` in `raw`, or -1."""
    end = len(raw)
    while True:
        found = raw.rfind(word, 0, end)
        if found < 0 or not found % size:
            return found
        # a match that starts off the word grid can hide an aligned one that overlaps it
        end = found + size - 1


_IMAGE_GUARD_XFG_ENABLED = 0x00800000


class FunctionCandidateManager(_CommonFunctionCandidateManager):
    RESUME_AFTER_LEADING_RUN = True

    CANDIDATE_CLASS = FunctionCandidate

    def __init__(self, config):
        super().__init__(config)
        self.pdata_start_addresses = set()
        self.pdata_end_addresses = set()
        #: the prologue byte strings this scan seeds, so a later match can tell whether it
        #: begins where an earlier one ends and is therefore inside that function's body
        self._seeded_prologues = ()
        self._retained_pad = None
        #: where the straight-line code of the last gap candidate that failed ends, if it did
        self.failed_gap_extent_end = None
        self.failed_gap_is_stub = False

    def init(self, disassembly, cbAnalysisTimeout=None):
        self._retained_pad = None
        self.failed_gap_extent_end = None
        # the gap scan decodes potential NOP instructions, so it needs an x86 capstone
        # matching the binary's bitness; build it before the base init runs discovery
        self.capstone = Cs(CS_ARCH_X86, CS_MODE_32)
        if disassembly.binary_info.bitness == 64:
            self.capstone = Cs(CS_ARCH_X86, CS_MODE_64)
        super().init(disassembly, cbAnalysisTimeout)

    def isEffectiveNop(self, byte_sequence):
        return byte_sequence in GAP_SEQUENCES[len(byte_sequence)]

    def isHotpatchPrologue(self, byte_window):
        # An MSVC hotpatch stub (`mov edi, edi; push ebp; mov ebp, esp`) opens with a
        # `mov edi, edi` that is byte-identical to a 2-byte effective NOP, yet it IS the
        # function's true entry. Recognizing the 5-byte prologue lets callers avoid
        # skipping/rounding past that leading NOP and mislocating the start two bytes late.
        return byte_window in COMMON_PROLOGUES["5"].get(self.bitness, {})

    def _isAlignedHotpatchPad(self, gap_offset, get_window_slice):
        """Whether the `xchg ax, ax` at this gap offset is a function's hotpatch pad.

        clang's -fms-hotpatch opens a function whose first instruction is shorter than two bytes
        with `66 90`. Alignment filler ends at the 16-byte boundary a function starts on, so a
        two-byte NOP that starts on that boundary, behind filler, with no more filler after it,
        is the first instruction of the function there.
        """
        if self.gap_pointer is None or self.gap_pointer % _CODE_ALIGNMENT:
            return False
        if get_window_slice(gap_offset, 2) != b"\x66\x90":
            return False
        following = get_window_slice(gap_offset + 2, max(GAP_SEQUENCES.keys()))
        if not following or following[:1] in (b"\x90", b"\xcc", b"\x00"):
            return False
        return not any(following[:length] in sequences for length, sequences in GAP_SEQUENCES.items())

    def isUnalignedEntryPad(self, byte_sequence, next_addr, next_bytes):
        # Filler exists only to reach the next 16-byte boundary and is always the tail of the
        # NOP run, so a pad that ends off that boundary with real code behind it is an entry.
        if byte_sequence not in _ENTRY_PAD_SEQUENCES.get(self.bitness, frozenset()):
            return False
        if next_addr % _CODE_ALIGNMENT == 0:
            return False
        return not any(next_bytes[:length] in sequences for length, sequences in GAP_SEQUENCES.items())

    def hasCommonPrologue(self, addr):
        # reuses FunctionCandidate's longest-first COMMON_PROLOGUES lookup (and endbr64
        # strip) to check whether an address, not necessarily a tracked candidate, is
        # entry-shaped -- e.g. a seed address about to be cut to from alignment padding.
        # A bare score > 0 (hasCommonFunctionStart) also passes on the single-opcode-byte
        # fallback table's weak entries (score as low as 1 -- a lone REX prefix or a
        # "mov"/"lea"/"test" opcode byte says nothing about being a function entry, it's
        # just a common byte anywhere in code). Require the multi-byte tables' natural
        # score floor so this gate isn't satisfied by ordinary mid-function bytes; the
        # single strong single-byte case (0x55 "push ebp/rbp") clears it too.
        if self.disassembly.binary_info is None:
            return False
        return FunctionCandidate(self.disassembly.binary_info, addr).getFunctionStartScore() >= _ENTRY_SHAPE_MIN_SCORE

    def isAlignmentSequence(self, instruction_sequence, raw_bytes=None):
        is_alignment_sequence = False
        instructions_analyzed = 0
        if len(instruction_sequence) > 0:
            start_addr = instruction_sequence[0].address if raw_bytes is None else instruction_sequence[0][0]
            current_offset = start_addr
            for instruction in instruction_sequence:
                if raw_bytes is None:
                    size = len(instruction.bytes)
                    instruction_bytes = instruction.bytes
                else:
                    address, size, _mnemonic, _operands = instruction
                    instruction_bytes = raw_bytes[address - start_addr : address - start_addr + size]
                if instruction_bytes in GAP_SEQUENCES[size]:
                    instructions_analyzed += 1
                    current_offset += size
                    if current_offset % 16 == 0:
                        is_alignment_sequence = True
                        break
                else:
                    break
        if len(instruction_sequence) > instructions_analyzed:
            trailing_instruction = instruction_sequence[instructions_analyzed]
            trailing_mnemonic = trailing_instruction.mnemonic if raw_bytes is None else trailing_instruction[2]
        else:
            trailing_mnemonic = ""
        if trailing_mnemonic.split(" ")[-1] in [
            "leave",
            "ret",
            "retn",
        ]:
            is_alignment_sequence = False
        return is_alignment_sequence

    def noteFailedGapCandidate(self, state, start_addr):
        """Record where the adjacent instructions the candidate decoded from its start end.

        Only a run ending in a ret or jmp counts. Anything else ends because the next byte was
        never decoded, not because the code stopped there, so the bytes after it say nothing
        about where the next function begins.
        """
        decoded = {ins[0]: ins for ins in state.instructions} if state is not None else {}
        end = start_addr
        last_mnemonic, last_operands, count = None, "", 0
        while end in decoded:
            _, size, mnemonic, last_operands, *_ = decoded[end]
            end += size
            count += 1
            last_mnemonic = mnemonic.split(" ")[-1]
        self.failed_gap_extent_end = end if last_mnemonic in _STRAIGHT_LINE_TERMINATORS else None
        # a stub ends in a ret or in a jmp away from it: a tail call, or a landing pad's return
        # to its body; a jmp back into the same gap (around an exit syscall, say) is a loop, and
        # a lone jmp into a body is that body's dead back edge
        target = int(last_operands, 16) if last_mnemonic == "jmp" and last_operands.startswith("0x") else None
        gaps = self.function_gaps
        index = bisect.bisect_right(gaps, start_addr, key=lambda gap: gap[0]) - 1
        gap_start = gaps[index][0] if index >= 0 else start_addr
        self.failed_gap_is_stub = (
            target is None
            or target in self.disassembly.functions
            or (count > 1 and not gap_start <= target < start_addr)
        )

    def _skipCodeInGap(self, address):
        """The next address past the code at `address`, while still inside the gap it sits in.

        The gap map is snapshotted once, so functions analysed since can cover the start of a
        gap and leave the rest of it open. Jumping to the next gap from there abandons that rest.
        """
        gaps = self.function_gaps
        index = bisect.bisect_right(gaps, address, key=lambda gap: gap[0]) - 1
        if index < 0 or address >= gaps[index][1]:
            return self.getNextGap()
        gap_end = gaps[index][1]
        code_map = self.disassembly.code_map
        if gap_end not in code_map:
            # only a gap closed by code on both sides: the scan has no end of its own and stops
            # where it meets code, which the edge gaps of a code area do not provide
            return self.getNextGap()
        while address < gap_end and address in code_map:
            address += 1
        return address if address < gap_end else self.getNextGap()

    def _failedGapResumeTarget(self):
        """The first address past the next int3 run after the failed candidate, when aligned.

        A candidate that failed leaves the rest of its gap unscanned. Resuming one byte along
        instead walks the interior of whatever the failed candidate was, byte by byte, which
        costs an order of magnitude in runtime; the padding run a compiler leaves between two
        adjacent functions steps over it in one move. The answer can fall past the end of the
        gap, which is why the caller takes the nearer of it and the next gap.
        """
        # consumed here whatever the answer, so it never carries over to a later candidate
        extent_end = self.failed_gap_extent_end
        self.failed_gap_extent_end = None
        if self.gap_pointer is None or self.disassembly is None:
            return None
        binary_info = self.disassembly.binary_info
        if binary_info is None:
            return None
        gap_pointer = self.gap_pointer
        start = gap_pointer + 1 - binary_info.base_addr
        if start < 0:
            # a slice from a negative offset reads the tail of the image instead of failing
            return None
        padded_end = self._paddedExtentEnd(extent_end, gap_pointer, binary_info.base_addr)
        targets = [padded_end, self._int3ResumeTarget(gap_pointer, start)]
        if (
            padded_end is None
            and extent_end is not None
            and self.failed_gap_is_stub
            and gap_pointer < extent_end <= gap_pointer + _SHORT_FAILED_RUN
        ):
            # a short run that ends in a jmp or ret is a stub of its own (mingw's landing pads,
            # `mov ebx, eax; jmp`, sit back to back with no padding); what follows it is next
            targets.append(extent_end)
        targets = [target for target in targets if target is not None]
        return min(targets) if targets else None

    def _paddedExtentEnd(self, end, gap_pointer, base_addr):
        """The aligned address the failed candidate's own code runs up to, through nop padding.

        GCC and Clang pad ELF functions with nops rather than int3, so the int3 rule below never
        fires there and a failed candidate abandoned the rest of its gap - on a static binary,
        often a whole run of functions behind a tail fragment that the scan offered first. When
        the code the candidate decoded straight from its start ends in nothing but padding up to
        an aligned address, that address is where the next function starts.
        """
        if end is None or end <= gap_pointer:
            return None
        offset = end - base_addr
        padding = self.disassembly.getRawBytes(offset, _ENTRY_ALIGNMENT) or b""
        cursor = 0
        while (end + cursor) % _ENTRY_ALIGNMENT:
            if cursor < len(padding) and padding[cursor] == _INT3[0]:
                cursor += 1
                continue
            decoded = next(self.capstone.disasm_lite(padding[cursor:], end + cursor, 1), None)
            if decoded is None or decoded[2] != "nop":
                return None
            cursor += decoded[1]
        # no padding at all is just as likely the middle of whatever the candidate overlapped
        return end + cursor if cursor else None

    def _int3ResumeTarget(self, gap_pointer, start):
        window = self.disassembly.getRawBytes(start, _FAILED_GAP_RESUME_WINDOW) or b""
        run_start = window.find(_INT3)
        if run_start < 0:
            return None
        cursor = run_start
        while cursor < len(window) and window[cursor] == _INT3[0]:
            cursor += 1
        if cursor >= len(window):
            return None
        target = gap_pointer + 1 + cursor
        # Decline rather than round up. Rounding moves the resume point to the next aligned
        # address, which resumes somewhere else instead of not resuming -- measured, that keeps
        # every unaligned candidate and finds more of them. Requiring the byte after the padding
        # to be aligned already is what separates the two populations: a lone 0xCC inside a data
        # structure leaves the remainder of that structure unaligned, while a compiler-emitted
        # entry after real padding is aligned by construction.
        if target % _ENTRY_ALIGNMENT:
            return None
        return target

    def _pdataInteriorRefusalEnabled(self):
        """The flag this backend's gap scan already answers to, for the analysis-time rule."""
        return self.config.USE_PE_X64_PDATA_INTERIOR_GAPS

    def nextGapCandidate(self, start_gap_pointer=None):
        if self.language_candidates_only:
            return None
        if self.gap_pointer is None:
            self.initGapSearch()
        # Explicit None test: a gap start at VA 0x0 (valid for a base-0 buffer) is a
        # real argument, not "unset", so a truthiness check would wrongly drop it.
        if start_gap_pointer is not None:
            # A retained pad that produced no function was padding after all; resuming past it
            # keeps getNextGap() from abandoning the rest of this gap over the wrong guess.
            if (
                self._retained_pad is not None
                and start_gap_pointer > self._retained_pad
                and self._retained_pad not in self.disassembly.code_map
            ):
                start_gap_pointer = self._retained_pad + 2
            self.gap_pointer = start_gap_pointer
        self._retained_pad = None
        if self.gap_pointer is None:
            return None
        LOGGER.debug(
            "nextGapCandidate() finding new gap candidate, current gap_ptr: 0x%08x",
            self.gap_pointer,
        )
        window_offset = -1
        window_bytes = b""

        def get_window_slice(offset, length):
            nonlocal window_offset, window_bytes
            if window_offset <= offset and offset + length <= window_offset + len(window_bytes):
                start = offset - window_offset
                return window_bytes[start : start + length]
            window_offset = offset
            window_bytes = self.disassembly.getRawBytes(offset, max(256, length))
            return window_bytes[:length]

        nop_start_bytes = _NOP_START_BYTES_64 if self.bitness == 64 else _NOP_START_BYTES
        scanned = 0
        while True:
            scanned += 1
            if scanned % 4096 == 0 and self._candidateTimeoutTripped():
                return None
            unskipped_pad = False
            if self.disassembly.binary_info.base_addr + self.disassembly.binary_info.binary_size < self.gap_pointer:
                LOGGER.debug("nextGapCandidate() gap_ptr: 0x%08x - finishing", self.gap_pointer)
                return None
            gap_offset = self.gap_pointer - self.disassembly.binary_info.base_addr
            if gap_offset >= self.disassembly.binary_info.binary_size:
                return None
            # compatibility with python2/3...
            byte = b""
            try:
                byte = get_window_slice(gap_offset, 1)
            except Exception as exc:
                reraise_non_operational_exception(exc)
                LOGGER.warning("could not fetch raw byte for gap pointer.")
            if (
                self.bitness == 64
                and self.gap_pointer % 16 == 8
                and byte
                and byte[0] & 1
                and self._usesXfg()
                and gap_offset
                and (
                    get_window_slice(gap_offset - 1, 1) in (b"\xcc", b"\xc3")
                    or (self.gap_pointer - 1) in self.disassembly.code_map
                )
                and self.gap_pointer + 8 not in self.disassembly.code_map
                # an import thunk at the 8-byte slot of the fill is code, not a hash
                and not get_window_slice(gap_offset, 4).startswith(
                    (b"\xff\x25", b"\x48\xff\x25", b"\xe9", b"\xf3\x0f\x1e\xfa")
                )
                and get_window_slice(gap_offset + 8, 1) not in (b"\xcc", b"")
                # the hash sits between functions, never inside an unwind record's extent
                and self.declaredExceptionRangeContaining(self.gap_pointer) is None
            ):
                # MSVC /guard:xfg: the 8-byte type hash (low bit set) in front of an entry
                self.gap_pointer += 8
                continue
            # try to find padding symbols and skip them
            if byte in GAP_SEQUENCES[1]:
                window = get_window_slice(gap_offset, 256)
                run = len(window) - len(window.lstrip(_PADDING_STRIP_BYTES))
                LOGGER.debug(
                    "nextGapCandidate() found %d-byte padding run - gap_ptr += %d: 0x%08x",
                    run,
                    run,
                    self.gap_pointer,
                )
                self.gap_pointer += run if run else 1
                continue
            if byte == b"\xfe" and get_window_slice(gap_offset, 4) == _UBSAN_FUNCTION_SIGNATURE:
                # clang's -fsanitize=function puts a signature word and a type hash in front of
                # each function; the entry is the byte after them
                self.gap_pointer += _UBSAN_FUNCTION_PREFIX_SIZE
                continue
            # try to find instructions that directly encode as NOP and skip them
            if byte == b"\x66" and (
                self._isAlignedHotpatchPad(gap_offset, get_window_slice)
                # MSVC's TraceLogging annotation functions are `xchg ax, ax; ret`: no fill
                # ends in a return
                or (
                    get_window_slice(gap_offset, 3) == b"\x66\x90\xc3"
                    and gap_offset
                    and get_window_slice(gap_offset - 1, 1) == b"\xcc"
                )
            ):
                unskipped_pad = True
            elif byte and byte[0] in nop_start_bytes:
                ins_buf = list(self.capstone.disasm_lite(get_window_slice(gap_offset, 15), gap_offset))
                if ins_buf:
                    i_address, i_size, i_mnemonic, i_op_str = ins_buf[0]
                    if i_mnemonic == "nop":
                        nop_instruction = i_mnemonic + " " + i_op_str
                        nop_length = i_size
                        LOGGER.debug(
                            "nextGapCandidate() found nop instruction (%s) - gap_ptr += %d: 0x%08x",
                            nop_instruction,
                            nop_length,
                            self.gap_pointer,
                        )
                        self.gap_pointer += nop_length
                        continue
            # try to find effective NOPs and skip them.
            found_multi_byte_nop = False
            for gap_length in range(max(GAP_SEQUENCES.keys()) if not unskipped_pad else 1, 1, -1):
                sequence = get_window_slice(gap_offset, gap_length)
                if sequence in GAP_SEQUENCES[gap_length]:
                    # Do not skip a `mov edi, edi` effective NOP when it is the landing pad of
                    # a hotpatch stub: that byte pair is the function's true start, and skipping
                    # it would mislocate the function two bytes late (at the `push ebp`).
                    if self.isHotpatchPrologue(get_window_slice(gap_offset, 5)):
                        break
                    if self.isUnalignedEntryPad(
                        sequence,
                        self.gap_pointer + gap_length,
                        get_window_slice(gap_offset + gap_length, max(GAP_SEQUENCES.keys())),
                    ):
                        unskipped_pad = True
                        break
                    LOGGER.debug(
                        "nextGapCandidate() found %d byte effective nop - gap_ptr += %d: 0x%08x",
                        gap_length,
                        gap_length,
                        self.gap_pointer,
                    )
                    self.gap_pointer += gap_length
                    found_multi_byte_nop = True
                    break
            if found_multi_byte_nop:
                continue
            # we know this place from data already
            if self.gap_pointer in self.disassembly.data_map:
                LOGGER.debug(
                    "nextGapCandidate() gap_ptr is already inside data map: 0x%08x",
                    self.gap_pointer,
                )
                self.gap_pointer += 1
                continue
            if self.gap_pointer in self.disassembly.code_map:
                LOGGER.debug(
                    "nextGapCandidate() gap_ptr is already inside code map: 0x%08x",
                    self.gap_pointer,
                )
                self.gap_pointer = self._skipCodeInGap(self.gap_pointer)
                continue
            # Three rules refuse a gap candidate on evidence the image itself declares, and
            # each resumes the scan at what its own structure says the address belongs to.
            # They rarely meet -- `_pdata_ranges` is only ever filled from a PE exception
            # directory, and both .eh_frame rules decode nothing unless the image carries that
            # section (ELF, and PE built with DWARF unwinding: 32-bit without an exception
            # directory, or 64-bit next to one, where the .pdata rule runs first) -- so the order
            # below is about cost and selectivity, not about arbitrating a contested address. Cheapest test first, and the landing-pad rule
            # ahead of the range rule because it is the more selective of the two: a pad is
            # interior by construction and needs no recovered entry to say so, while the range
            # rule waits for one.
            if self._pdata_ranges and self.config.USE_PE_X64_PDATA_INTERIOR_GAPS:
                # the emptiness test comes first: this runs once per scanned gap byte, and on
                # a 32-bit or non-PE image there is no table to consult at all
                containing = self.declaredExceptionRangeContaining(self.gap_pointer)
                if containing is not None and (containing[2] or containing[0] in self.disassembly.functions):
                    # A chained record is evidence on its own -- it says the whole extent is
                    # part of another function. A primary record only speaks once the function
                    # it names has actually been recovered; until then the record says nothing
                    # about what covers this address. Resuming at the extent's end skips the
                    # body rather than the one byte, which is what the record describes.
                    LOGGER.debug(
                        "nextGapCandidate() gap_ptr is inside a declared .pdata extent: 0x%08x",
                        self.gap_pointer,
                    )
                    self.gap_pointer = containing[1]
                    continue
            if self.config.USE_LSDA_LANDING_PADS and self.isDeclaredLandingPad(self.gap_pointer):
                # The image's own LSDA says the unwinder resumes here, which puts the address
                # inside a function by construction. Under -fcf-protection it opens with an
                # endbr64 and sits in a gap precisely because nothing in the function branches
                # to it, so a byte scan reads it as an entry and nothing earlier contradicts.
                LOGGER.debug(
                    "nextGapCandidate() gap_ptr is a declared landing pad: 0x%08x",
                    self.gap_pointer,
                )
                self.gap_pointer = self.declaredLandingPadSkipTarget(self.gap_pointer) or self.gap_pointer + 1
                continue
            if self.config.USE_ELF_FDE_INTERIOR_GAPS and not self.isInDeclaredPltSection(self.gap_pointer):
                # A PLT is exempt: the whole table sits under one FDE, so the range test reads
                # every stub after the first as interior to the first, and on a CET image the
                # gap scan is what recovers them.
                containing = self.declaredFdeRangeContaining(self.gap_pointer)
                # Only a range whose own start the analysis recovered is evidence that the
                # range is one function: an FDE can begin in the alignment padding ahead of
                # its function, and then the real entry a few bytes in is interior to nothing.
                if containing is not None and containing[0] in self.disassembly.functions:
                    LOGGER.debug(
                        "nextGapCandidate() gap_ptr is inside a declared FDE range: 0x%08x",
                        self.gap_pointer,
                    )
                    self.gap_pointer = containing[1]
                    continue
            go_next = self._insideGoFunction(self.gap_pointer)
            if go_next is not None:
                # pclntab lists every Go function: a gap behind a recovered entry and before the
                # next one is an unreached block of that function, not a function of its own
                LOGGER.debug("nextGapCandidate() gap_ptr is inside a pclntab function: 0x%08x", self.gap_pointer)
                self.gap_pointer = go_next
                continue
            if not self._passesCodeFilter(self.gap_pointer):
                # a padding run can carry the pointer past the end of the code area, into the
                # data section behind it: resume at the next gap rather than book data
                LOGGER.debug("nextGapCandidate() gap_ptr left the code areas: 0x%08x", self.gap_pointer)
                self.gap_pointer = self.getNextGap()
                continue
            # we may have a candidate here
            LOGGER.debug("nextGapCandidate() using 0x%08x as candidate", self.gap_pointer)
            start_byte = byte[0] if byte else 0
            has_common_prologue = True  # start_byte in FunctionCandidate(self.gap_pointer, start_byte, self.bitness).common_gap_starts[self.bitness]
            if self.previously_analyzed_gap == self.gap_pointer:
                LOGGER.debug(
                    "--- HRM, nextGapCandidate() gap_ptr at: 0x%08x was previously analyzed",
                    self.gap_pointer,
                )
                self.gap_pointer = self.getNextGap(dont_skip=True)
            elif not has_common_prologue:
                LOGGER.debug(
                    "--- HRM, nextGapCandidate() gap_ptr at: 0x%08x has no common prologue (0x%08x)",
                    self.gap_pointer,
                    ord(start_byte),
                )
                self.gap_pointer = self.getNextGap(dont_skip=True)
            else:
                self.previously_analyzed_gap = self.gap_pointer
                if unskipped_pad:
                    self._retained_pad = self.gap_pointer
                self.addGapCandidate(self.gap_pointer)
                return self.gap_pointer
        return None

    def checkFunctionOverlap(self):
        function_boundaries = []
        for function in self.disassembly.functions:
            min_addr = self.getBitMask()
            max_addr = 0
            for block in self.disassembly.functions[function]:
                min_addr = min(min_addr, min([instruction[0] for instruction in block]))
                max_addr = max(
                    max_addr,
                    max([instruction[0] + instruction[1] for instruction in block]),
                )
            function_boundaries.append((min_addr, max_addr))
        current_entry = (0, 0)
        for entry in sorted(function_boundaries):
            if current_entry[1] > entry[0]:
                return True
            current_entry = entry
        return False

    def ensureCandidate(self, addr):
        """create candidate if it does not exist yet, returns True if newly created, else False"""
        if addr not in self.candidates:
            cap = getattr(self.config, "MAX_FUNCTION_CANDIDATES", 0)
            if cap and len(self.candidates) >= cap:
                if not self._candidate_cap_logged:
                    LOGGER.warning(
                        "MAX_FUNCTION_CANDIDATES cap (%d) reached during candidate identification; "
                        "refusing further candidates to bound memory usage.",
                        cap,
                    )
                    self._candidate_cap_logged = True
                return False
            self.candidates[addr] = FunctionCandidate(self.disassembly.binary_info, addr)
            return True
        return False

    def resolvePointerReference(self, offset):
        if self.bitness == 32:
            addr_block = self.disassembly.getRawBytes(offset + 2, 4)
            if addr_block is None or len(addr_block) < 4:
                return None
            function_pointer = struct.unpack("<I", addr_block)[0]
            return self.disassembly.dereferenceDword(function_pointer)
        if self.bitness == 64:
            addr_block = self.disassembly.getRawBytes(offset + 2, 4)
            if addr_block is None or len(addr_block) < 4:
                return None
            function_pointer = struct.unpack("<i", addr_block)[0]
            # we need to calculate RIP + offset + 7 (48 ff 25 ** ** ** **)
            if self.disassembly.getRawBytes(offset, 2) == b"\xff\x25":
                function_pointer += offset + 7
            elif self.disassembly.getRawBytes(offset, 2) == b"\xff\x15":
                function_pointer += offset + 6
            else:
                raise Exception("resolvePointerReference: should only be used on call/jmp * ptr")
            return self.disassembly.binary_info.base_addr + function_pointer
        raise Exception("resolvePointerReference: undefined bitness")

    def locateDeferredCandidates(self):
        yield from self.locateEhFrameCandidates()
        yield from self.locateMachoFunctionStartCandidates()

    def locateLateCandidates(self):
        yield from self.locatePointerTableCandidates()
        yield from self.locateCodeAreaSlotCandidates()

    def locateCodeAreaSlotCandidates(self):
        """Targets of relocated slots inside code areas that no decoded instruction covers.

        Microsoft's i386 system DLLs merge their read-only data into .text, so the tables of
        pointers to the floating-point helpers sit there. Before analysis such a slot cannot be
        told from an instruction's immediate; after it, one that no instruction covers is data."""
        slots = getattr(self, "_code_area_slots", None)
        if not slots or self.bitness != 32 or self._delphi_detected:
            # Delphi keeps its VMTs and RTTI in .text too, and their method slots are relocated
            return
        is_code = self.disassembly.isCode
        base_addr = self.disassembly.binary_info.base_addr
        lief_base = None
        found = set()
        data_map = self.disassembly.data_map
        for slot in slots:
            if is_code(slot) or is_code(slot + 3) or slot in data_map:
                # a slot a resolved switch claimed holds case labels, not entries
                continue
            raw = self.disassembly.getBytes(slot, 4)
            if raw is None or len(raw) != 4:
                continue
            if lief_base is None:
                lief_base = self.disassembly.binary_info.getLiefBinary().optional_header.imagebase
            target = int.from_bytes(raw, "little") - lief_base + base_addr
            if target in found or is_code(target) or not self._passesCodeFilter(target):
                continue
            if not self.disassembly.binary_info.isInCodeAreas(target) or not self._opensLikeFunction(target):
                continue
            found.add(target)
            if self.ensureCandidate(target) or target in self.candidates:
                self.setInitialCandidate(target)
                yield target

    def locatePointerTableCandidates(self):
        """Entries of a function-pointer table that the primary pass did not recover.

        The entries a Delphi program only ever calls through its method table are reachable no
        other way - no call names them, so nothing seeds them. A run of aligned dwords is read
        as a table only when most of its entries are already recovered functions and code takes
        a data reference to the run itself; both facts are products of the passes before this
        one, which is why it runs after gap analysis rather than at the deferred hook.
        """
        if not self._delphi_detected or self.bitness != 32:
            return
        functions = self.disassembly.functions
        if not functions:
            return
        buffer = memoryview(self.disassembly.binary_info.binary)
        base_addr = self.disassembly.binary_info.base_addr
        lowest, highest = min(functions), max(functions)
        referenced = set()
        for targets in self.disassembly.data_refs_from.values():
            referenced.update(targets)
        is_code = self.disassembly.isCode
        # insertion-ordered set: a table can be laid out twice, and re-analyzing a start
        # the previous run already accepted would be wasted work
        accepted = {}
        run_start = None
        scan_end = len(buffer) - (len(buffer) % _POINTER_TABLE_ENTRY_SIZE)
        for entry_addr, value in self._pointerTableEntries(buffer, 0, scan_end):
            if lowest <= value <= highest and not is_code(entry_addr):
                if run_start is None:
                    run_start = entry_addr - base_addr
            elif run_start is not None:
                self._admitPointerTableRun(buffer, run_start, entry_addr - base_addr, referenced, accepted)
                run_start = None
        if self._candidateTimeoutTripped():
            return
        if run_start is not None:
            self._admitPointerTableRun(buffer, run_start, scan_end, referenced, accepted)
        # register every accepted start before analyzing any of them, so an earlier one cannot
        # absorb a later one it branches into
        self._candidate_offsets.update(accepted)
        for start in accepted:
            if self._candidateTimeoutTripped():
                return
            if is_code(start):
                continue
            yield start

    def _pointerTableEntries(self, buffer, start, end):
        """Walk aligned dwords of [start, end), polling the analysis budget between chunks.

        Every traversal of the image and of a single run goes through here, so no one of them
        can run for seconds without the budget being consulted: a crafted image can make one
        run as long as the image itself, and a run is walked twice more after it is found.
        """
        base_addr = self.disassembly.binary_info.base_addr
        offset = start
        while offset < end:
            if self._candidateTimeoutTripped():
                return
            chunk_end = min(offset + _POINTER_TABLE_POLL_BYTES, end)
            entry_addr = base_addr + offset
            for (value,) in struct.iter_unpack("<I", buffer[offset:chunk_end]):
                yield entry_addr, value
                entry_addr += _POINTER_TABLE_ENTRY_SIZE
            offset = chunk_end

    def _admitPointerTableRun(self, buffer, run_start, run_end, referenced, accepted):
        """Read one run of code-pointer-shaped dwords as a method table, or decline it.

        The run is re-read from the image rather than carried along as a list of entries, so
        what a single run costs is bounded time rather than memory proportional to the image.
        """
        entries = (run_end - run_start) // _POINTER_TABLE_ENTRY_SIZE
        if entries < _POINTER_TABLE_MIN_RUN:
            return
        functions = self.disassembly.functions
        known = 0
        is_referenced = False
        for entry_addr, value in self._pointerTableEntries(buffer, run_start, run_end):
            if value in functions:
                known += 1
            if not is_referenced and entry_addr in referenced:
                is_referenced = True
        if self._candidateTimeoutTripped() or not is_referenced:
            return
        if known < _POINTER_TABLE_MIN_KNOWN_RATIO * entries:
            return
        for _, value in self._pointerTableEntries(buffer, run_start, run_end):
            if value in functions or self.disassembly.isCode(value):
                continue
            if not self._passesCodeFilter(value):
                continue
            self.ensureCandidate(value)
            if value in self.candidates:
                accepted[value] = None

    def locateCandidates(self):
        # add guaranteed / high-value starts first so that, if the candidate cap is hit, the most reliable
        # candidates are retained before the high-volume prologue and stub-chain scans can consume the budget.
        self.locateSymbolCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locateReferenceCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locateExceptionHandlerCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locateEpilogueTailJumpCandidates()
        self.locateLangSpecCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locatePrologueCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locateStubChainCandidates()
        self.locateSanitizerPrefixCandidates()
        self.locateRelocatedPointerCandidates()
        self.identified_alignment = self._identifyAlignment()

    def locateReferenceCandidates(self):
        # check for potential call instructions and check if their destinations have a common function prologue
        for match_count, call_match in enumerate(re.finditer(b"\xe8", self.disassembly.binary_info.binary)):
            if match_count % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                return
            if not self._passesCodeFilter(self.disassembly.binary_info.base_addr + call_match.start(), True):
                continue
            if len(self.disassembly.binary_info.binary) - call_match.start() >= 5:
                packed_call = self.disassembly.getRawBytes(call_match.start() + 1, 4)
                rel_call_offset = struct.unpack("<i", packed_call)[0]
                # ignore zero offset calls, as they will likely not lead to functions but are rather used for positioning in shellcode etc
                if rel_call_offset == 0:
                    continue
                call_destination = (
                    self.disassembly.binary_info.base_addr + rel_call_offset + call_match.start() + 5
                ) & self.getBitMask()
                if self.disassembly.isAddrWithinMemoryImage(call_destination):
                    self.addReferenceCandidate(
                        call_destination,
                        self.disassembly.binary_info.base_addr + call_match.start(),
                    )
                    self.setInitialCandidate(call_destination)
        # also check for "jmp dword ptr <offset>", as they sometimes point to local functions (i.e. non-API)
        if self.bitness == 32:
            for match_count, match in enumerate(re.finditer(b"\xff\x25", self.disassembly.binary_info.binary)):
                if match_count % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                    return
                function_addr = self.resolvePointerReference(match.start())
                if not self._passesCodeFilter(function_addr):
                    continue
                if self.disassembly.isAddrWithinMemoryImage(function_addr):
                    self.addReferenceCandidate(
                        function_addr,
                        self.disassembly.binary_info.base_addr + match.start(),
                    )
                    self.setInitialCandidate(function_addr)
            # also check for "call dword ptr <offset>", as they sometimes point to local functions (i.e. non-API)
            for match_count, match in enumerate(re.finditer(b"\xff\x15", self.disassembly.binary_info.binary)):
                if match_count % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                    return
                function_addr = self.resolvePointerReference(match.start())
                if not self._passesCodeFilter(function_addr):
                    continue
                if self.disassembly.isAddrWithinMemoryImage(function_addr):
                    self.addReferenceCandidate(
                        function_addr,
                        self.disassembly.binary_info.base_addr + match.start(),
                    )
                    self.setInitialCandidate(function_addr)

    def _followsDeclaredStart(self, addr):
        """Whether a function the image itself declares begins in the bytes just before addr.

        Symbols, call references and exception records are all located before the prologue
        scan runs, so this asks a question the raw bytes cannot: if a declared entry sits a
        few bytes back, addr is inside that entry's opening instruction rather than being an
        entry of its own. The window is one instruction's worth of the shortest openings -
        widening it to a full 15 costs a real shift on the reference images, and eight covers
        every shape measured.
        """
        for candidate_addr in range(max(0, addr - _DECLARED_START_WINDOW), addr):
            candidate = self.candidates.get(candidate_addr & self.getBitMask())
            if candidate is not None and (
                candidate.call_ref_sources or candidate.is_symbol or candidate.is_exception_handler
            ):
                return True
        return False

    def _opensInsideAnEarlierPrologue(self, binary, offset, candidate_addr):
        """Whether a seeded prologue ends exactly where this match begins.

        A prologue is a function's opening instructions, so the address just past
        one is inside that function's body rather than the start of another.
        clang opens a frame with `push rbp; mov rbp, rsp` and follows it with the
        callee-saved run `push r15; push r14`, which is on the seeded list too:
        matched there it books the body of a function the scan already found.
        Requiring the earlier match to be a candidate keeps this from firing on a
        byte coincidence, and mirrors the hotpatch adjustment below.
        """
        for prologue in self._seeded_prologues:
            length = len(prologue)
            if offset < length or binary[offset - length : offset] != prologue:
                continue
            if ((candidate_addr - length) & self.getBitMask()) in self.candidates:
                return True
            # nor when that frame opener is itself the body behind a shrink-wrapped entry check
            if self._followsShortConditionalJump(binary, offset - length):
                return True
        return False

    def _followsPicBaseLoad(self, binary, offset):
        """Whether `offset` follows `call __x86.get_pc_thunk.<reg>; add <reg>, imm32`.

        32-bit position-independent code loads its GOT base first thing, so a frame opened
        right after that pair is the body of the function the pair begins."""
        if self.bitness != 32 or offset < 11:
            return False
        if binary[offset - 11] != 0xE8 or binary[offset - 6] != 0x81 or binary[offset - 5] & 0xF8 != 0xC0:
            return False
        thunk = offset - 6 + struct.unpack("<i", binary[offset - 10 : offset - 6])[0]
        head = binary[thunk : thunk + 4] if thunk >= 0 else b""
        return len(head) == 4 and head[0] == 0x8B and head[1] & 0xC7 == 0x04 and head[2:] == b"\x24\xc3"

    def _followsShortConditionalJump(self, binary, offset):
        """Whether the match is the fall-through of a `jcc` right in front of it.

        No function ends in a conditional jump, since its fall-through would run on into the
        next one, so a frame opened right behind one is opened on that path of the function
        (gcc's crtstuff deregister_tm_clones: "test eax, eax; je; push ebp"). A preceding byte
        that is itself a ret or padding reads the other way, as the end of the previous routine.
        The two bytes alone are as often the tail of data kept in front of a function (Delphi
        puts strings and GUIDs there, and ASCII `p` to `~` are the jcc opcodes), so the jcc has to
        follow an instruction that sets the flags it tests.
        """
        if offset < 2 or binary[offset - 1] in _FUNCTION_END_BYTES:
            return False
        if offset >= 6 and binary[offset - 6] == 0x0F and 0x80 <= binary[offset - 5] <= 0x8F:
            # `jcc rel32` (Zig/LLVM shrink-wrap: "test edx, edx; je far; push ebp")
            jcc = offset - 6
        elif 0x70 <= binary[offset - 2] <= 0x7F:
            jcc = offset - 2
        else:
            return False
        for length in range(2, 7):
            if jcc < length:
                break
            decoded = next(self.capstone.disasm_lite(binary[jcc - length : jcc], 0, 1), None)
            if decoded is not None and decoded[1] == length and decoded[2] in _FLAG_SETTERS:
                return True
        return False

    def _seedPrologueMatches(self, pattern):
        """returns True once the analysis timeout trips, so callers can stop scanning
        further patterns instead of each one re-discovering the timeout on its own first match.

        A match that begins inside a range the image's own `.eh_frame` declares is declined: an
        FDE covers one routine, so only its range's start opens a function. That holds for a
        frame opener as much as for a landing pad - a shrink-wrapped function sets up its frame
        after an early-out check, and the opener then sits a few bytes into the routine."""
        binary = self.disassembly.binary_info.binary
        # Resolved once rather than per match: an image with no readable `.eh_frame` declares no
        # ranges, so the test below has no work to do on any of them and should cost nothing.
        refuse_declared_interior = bool(self.ehFrameFdeRanges())
        for match_count, prologue_match in enumerate(re.finditer(pattern, binary)):
            if match_count % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                return True
            offset = prologue_match.start()
            # `push r15; push r14` is a run of callee-saved pushes rather than a distinguishing
            # first instruction, so it matches wherever such a run reaches r15. clang orders
            # `push rbp` first in a function that keeps no frame pointer, and the pair then
            # matches one byte into the prologue and names the body instead of the entry - the
            # same shape as the hotpatch adjustment below, where the match is real and its
            # address is one instruction late.
            # The scan reads raw bytes and establishes no instruction boundary, so a 0x55 here
            # is equally `push rbp` or the last byte of something else - `push 0x55` spells the
            # same byte, and shifting onto it books an address one byte inside the real entry.
            # The image itself settles it: symbols, call references and exception records are
            # all located before this scan runs, so a declared entry opening in the bytes just
            # before that 0x55 places it inside that entry's first instruction. That is the
            # same kind of evidence the hotpatch adjustment below defers to.
            if offset and prologue_match.group() == _PUSH_PAIR_PROLOGUE and binary[offset - 1] == _PUSH_RBP:
                if self._followsDeclaredStart(
                    (self.disassembly.binary_info.base_addr + offset - 1) & self.getBitMask()
                ):
                    # A declared entry opens in the bytes just before that 0x55, so the byte is
                    # inside its first instruction - `push 0x55` spells one - and neither this
                    # match nor the byte before it starts a function. Seeding either books an
                    # address inside a function the image already names.
                    continue
                offset -= 1
            if offset >= 4 and binary[offset - 4 : offset] in _ENDBR_INSTRUCTIONS:
                # a CET landing pad in front of the frame opener is the entry, the opener is not
                offset -= 4
            candidate_addr = (self.disassembly.binary_info.base_addr + offset) & self.getBitMask()
            if not self._passesCodeFilter(candidate_addr):
                continue
            if self._opensInsideAnEarlierPrologue(binary, offset, candidate_addr):
                continue
            # gcc's stack-realigning `main` copies the return address with `push [ecx-4]` and only
            # then opens its frame, so a prologue right after that push is the body of `main`.
            if offset >= 3 and binary[offset - 3 : offset] == _PUSH_RETURN_ADDRESS_COPY:
                # the entry is the realignment in front of it; a stripped static image names
                # `main` nowhere but in a push at its entry point
                entry = self._realignedEntry(binary, offset)
                if entry is None:
                    continue
                offset = entry
                candidate_addr = (self.disassembly.binary_info.base_addr + offset) & self.getBitMask()
                if not self._passesCodeFilter(candidate_addr):
                    continue
            if self._followsPicBaseLoad(binary, offset):
                continue
            if self._followsShortConditionalJump(binary, offset):
                continue
            if refuse_declared_interior and self.opensInsideDeclaredFdeRange(candidate_addr):
                continue
            # MSVC precedes `push ebp; mov ebp, esp` with a `mov edi, edi` hotpatch pad, and the
            # pad is the function's entry -- a bare prologue match two bytes into one names the
            # body, not a function start. The pad is itself a DEFAULT_PROLOGUES entry scanned
            # before the bare form, so it is already a candidate here; requiring that keeps the
            # body seed whenever the pad was rejected (outside a code area, candidate cap).
            if (
                offset >= 2
                and (
                    self.isHotpatchPrologue(binary[offset - 2 : offset + 3])
                    # clang's -fms-hotpatch pads with `xchg ax, ax` at the aligned entry instead
                    or (binary[offset - 2 : offset] == b"\x66\x90" and not (candidate_addr - 2) % _CODE_ALIGNMENT)
                )
                and (candidate_addr - 2) & self.getBitMask() in self.candidates
            ):
                continue
            self.addPrologueCandidate(candidate_addr)
            self.setInitialCandidate(candidate_addr)
        return False

    def _realignedEntry(self, binary, offset):
        """Offset of the stack realignment (and CET pad) that opens i386 `main` ahead of the
        frame opener at `offset`, if it sits where a function can start: behind a return or
        alignment fill."""
        entry = offset - 10
        if self.bitness != 32 or entry < 0 or binary[entry : offset - 3] != _REALIGN_STACK:
            return None
        # the CET pad opens the function, with any patchable-entry nops between the two
        pad = entry
        while pad and binary[pad - 1] == 0x90:
            pad -= 1
        if pad >= 4 and binary[pad - 4 : pad] in _ENDBR_INSTRUCTIONS:
            entry = pad - 4
        if (
            entry
            and binary[entry - 1] not in _FUNCTION_END_BYTES
            and not any(
                binary[max(entry - size, 0) : entry] in fill for size, fill in GAP_SEQUENCES.items() if size > 1
            )
        ):
            return None
        return entry

    def locatePrologueCandidates(self):
        # the patterns this scan seeds, so a later match can tell whether it begins
        # where an earlier one ends and is therefore inside that function's body
        self._seeded_prologues = tuple(DEFAULT_PROLOGUES)
        if self.bitness == 64:
            self._seeded_prologues += tuple(DEFAULT_PROLOGUES_64)
        # next check for the default function prologue regardless of references
        for re_prologue in DEFAULT_PROLOGUES:
            if self._seedPrologueMatches(re.escape(re_prologue)):
                return
        if self.bitness == 64:
            # extended GCC/Clang/MSVC AMD64 prologue family: a CET landing pad (endbr64) that may
            # prefix the real prologue, plus exact stack-frame openers.
            # A landing pad marks every indirect-branch target, not every function, so gcc emits
            # one at each jump-table destination and each exception landing pad inside a body;
            # the FDE interior test in `_seedPrologueMatches` tells them apart.
            if self._seedPrologueMatches(re.escape(ENDBR64_BYTES)):
                return
            for re_prologue in DEFAULT_PROLOGUES_64:
                if self._seedPrologueMatches(re.escape(re_prologue)):
                    return

    def _ehFrameFunctionStarts(self):
        """FDE starts, moved past the alignment nops an FDE can open with.

        Hand-written assembly (glibc's TLS descriptor stubs) emits the FDE at the label, which
        sits in front of the `.p2align` padding rather than behind it."""
        starts = set()
        binary = self.disassembly.binary_info.binary
        base_addr = self.disassembly.binary_info.base_addr
        for start in super()._ehFrameFunctionStarts():
            offset = start - base_addr
            while 0 <= offset < len(binary):
                length = next(
                    (
                        size
                        for size in sorted(GAP_SEQUENCES, reverse=True)
                        if binary[offset : offset + size] in _ALIGNMENT_NOPS.get(size, ())
                    ),
                    0,
                )
                if not length:
                    break
                offset += length
            starts.add(base_addr + offset)
        return starts

    def locateEpilogueTailJumpCandidates(self):
        """Seed the targets of `pop ...; jmp rel32` tail calls that leave a RUNTIME_FUNCTION.

        A primary record spans all of its function but split-off parts, which have records of
        their own; an epilogue jump past its end reaches another function. clang tail-calls
        leaves that carry no record that way, and the leaf is otherwise only found by whatever
        reaches it first, which may be another function's jump that then absorbs it."""
        if self.bitness != 64 or not self._pdata_ranges or not self.config.USE_PE_X64_PDATA_INTERIOR_GAPS:
            return
        base_addr = self.disassembly.binary_info.base_addr
        binary = self.disassembly.binary_info.binary
        for start, end, is_fragment in list(self._pdata_ranges):
            if is_fragment:
                continue
            body = binary[start - base_addr : end - base_addr]
            for match in re.finditer(b"\xe9", body):
                position = match.start()
                if position + 5 > len(body) or not _endsEpilogue(body, position):
                    continue
                source = start + position
                target = (source + 5 + struct.unpack_from("<i", body, position + 1)[0]) & self.getBitMask()
                if start <= target < end or not self._passesCodeFilter(target):
                    continue
                if self.declaredExceptionRangeContaining(target) is not None or self.isPdataFragmentStart(target):
                    continue
                if target % 16:
                    continue
                self.addTailcallCandidate(target)

    def locateRelocatedPointerCandidates(self):
        """Seed the code addresses a position-independent image's RELATIVE relocations store.

        Such an image keeps its vtables and function pointer tables zero on disk and has the
        loader fill each slot, so a function reached only through one has no reference in the
        bytes. A computed-goto table stores addresses inside a function the same way, so a
        target the image's own unwind records place inside a routine is left alone."""
        binary_info = self.disassembly.binary_info
        lief_binary = binary_info.getLiefBinary()
        if isinstance(lief_binary, lief.PE.Binary):
            self._locatePeRelocatedPointerCandidates(lief_binary)
            return
        targets = set(ElfFileLoader.getRelativeRelocationTargets(lief_binary, binary_info.base_addr).values())
        loader_entries = ElfFileLoader.getInitFiniEntries(lief_binary, binary_info.base_addr)
        for target in sorted(targets | loader_entries):
            if not self._passesCodeFilter(target) or self.declaredFdeRangeContaining(target):
                continue
            if self.ensureCandidate(target) or target in self.candidates:
                self.setInitialCandidate(target)
                if target in loader_entries:
                    self.candidates[target].is_loader_entry = True

    def _locatePeRelocatedPointerCandidates(self, lief_binary):
        """Seed code addresses that relocated slots in a PE's data sections hold.

        A callback table (`luaL_Reg`, a vtable) is the only reference to many functions, and
        the base relocations name its slots exactly. A slot can also hold a label inside a
        function (an SEH scope table's filter), so a target only counts where a function can
        open: right behind a return or fill, or on an entry-shaped first instruction."""
        binary_info = self.disassembly.binary_info
        pointer_size = 8 if binary_info.bitness == 64 else 4
        wanted = {"HIGHLOW"} if pointer_size == 4 else {"DIR64"}
        image_base = binary_info.base_addr
        slot_targets = {}
        try:
            relocations = list(lief_binary.relocations)
        except Exception:  # a damaged directory yields nothing to seed
            return
        slots = [
            image_base + entry.address
            for block in relocations
            for entry in block.entries
            if _relocationTypeName(entry) in wanted
        ]
        code_slots = self._code_area_slots = []
        for slot in slots:
            if binary_info.isInCodeAreas(slot) and not self._inMingwConstructorList(slot, pointer_size):
                code_slots.append(slot)
                continue
            raw = self.disassembly.getBytes(slot, pointer_size)
            if raw is None or len(raw) != pointer_size:
                continue
            target = int.from_bytes(raw, "little") - lief_binary.optional_header.imagebase + image_base
            if self._passesCodeFilter(target) and binary_info.isInCodeAreas(target):
                slot_targets[slot] = target & self.getBitMask()
        targets = set(slot_targets.values()) - self._switchTableTargets(slot_targets, pointer_size)
        for target in sorted(targets):
            if not self._opensLikeFunction(target):
                continue
            if self.ensureCandidate(target) or target in self.candidates:
                self.setInitialCandidate(target)

    def isRefutedCallCandidate(self, candidate):
        """Whether the calls that made the candidate are e8 bytes that are no calls, with
        nothing else saying a function starts there: it opens inside the fill between
        functions, or decoding shows each e8 byte sits inside an instruction - decoding the
        exception record that covers it, or, a little behind the candidate, decoding from the
        candidate itself (a real call back to the own entry is recursion and sits on an
        instruction start)."""
        sources = candidate.call_ref_sources
        if not sources and not candidate.lost_call_refs:
            return False
        if candidate.is_symbol or candidate.is_exception_handler or candidate.lang_spec is not None:
            return False
        if candidate.is_stub or candidate.is_tailcall or candidate.is_loader_entry or candidate.is_sanitizer_entry:
            return False
        if candidate.isLandingPadEntry():
            return False
        if not sources:
            # every call that named it was refuted already; unless the prologue scan found
            # it too, nothing is left
            return not candidate.found_by_prologue
        instructions = self.disassembly.instructions
        if any(source in instructions for source in sources):
            # a decoded call
            return False
        addr = candidate.addr
        if (
            self._pdata_ranges
            and self.primaryExceptionExtent(addr) is None
            and all(self._insideRecordInstruction(source) for source in sources)
        ):
            return True
        if candidate.alignment:
            return False
        if self._opensInsideFill(addr):
            # an e8 byte that names a spot inside the fill between two functions
            return True
        if not all(addr < source < addr + _SELF_CALL_WINDOW for source in sources):
            return False
        # through the whole call at the last source, or its own decode never reaches it
        window = self.disassembly.getBytes(addr, max(sources) - addr + 5)
        if not window:
            return False
        boundaries = set()
        for ins_addr, _size, _mnemonic, _op_str in self.capstone.disasm_lite(window, addr):
            boundaries.add(ins_addr)
        return max(boundaries, default=addr) >= max(sources) - 15 and not boundaries & sources

    def _insideRecordInstruction(self, address):
        """Whether decoding the primary exception record that covers `address` from its start
        steps over `address`: the byte there is inside an instruction."""
        declared = self.declaredExceptionRangeContaining(address)
        if declared is None or declared[2]:
            return False
        start, end = declared[0], declared[1]
        cache = getattr(self, "_record_boundaries", None)
        if cache is None:
            cache = self._record_boundaries = {}
        decoded = cache.get(start)
        if decoded is None:
            window = self.disassembly.getBytes(start, end - start) or b""
            boundaries = set()
            reached = start
            for ins_addr, ins_size, _mnemonic, _op_str in self.capstone.disasm_lite(window, start):
                boundaries.add(ins_addr)
                reached = ins_addr + ins_size
            decoded = cache[start] = (boundaries, reached)
        boundaries, reached = decoded
        return address < reached and address not in boundaries

    def _opensInsideFill(self, addr):
        """Whether `addr` lies inside a run of one filler byte that reaches the next 16-byte
        boundary, with the same filler right before it."""
        boundary = (addr | 0xF) + 1
        window = self.disassembly.getBytes(addr - 1, boundary - addr + 1)
        if not window or len(window) != boundary - addr + 1 or window[0] not in (0x90, 0xCC):
            return False
        return window.count(window[0]) == len(window)

    def _switchTableTargets(self, slot_targets, pointer_size):
        """Targets only a switch table holds: a run of adjacent relocated slots whose targets
        lie close together, most of them not where a function can open. Case labels are
        inside the function that dispatches through the table; callback tables and vtables
        name entries, and a few of their slots pointing elsewhere do not make them a table."""
        table_targets = set()
        others = set()
        run = []
        for slot in sorted(slot_targets) + [None]:
            if run and slot is not None and slot == run[-1] + pointer_size:
                run.append(slot)
                continue
            values = {slot_targets[entry] for entry in run}
            if (
                len(run) >= _SWITCH_TABLE_MIN_SLOTS
                and max(values) - min(values) <= _SWITCH_TABLE_SPAN
                and 2 * sum(1 for value in values if self._opensLikeFunction(value)) < len(values)
            ):
                table_targets.update(values)
            else:
                others.update(values)
            run = [slot] if slot is not None else []
        # a target another slot names outside any table keeps its seed
        return table_targets - others

    def _inMingwConstructorList(self, slot, pointer_size):
        """Whether a relocated slot in code is an entry of a mingw `__CTOR_LIST__`, which the
        linker places in .text as -1, the constructor pointers, 0."""
        sentinel = (1 << (8 * pointer_size)) - 1
        # Delphi keeps its tables in .text and 32-bit code relocates its absolute operands, so
        # this is asked for tens of thousands of slots: the 64 words ahead are read at once and
        # the nearest -1 and 0 among them found by the byte search
        span = 64 * pointer_size
        raw = self.disassembly.getBytes(slot - span, span)
        if raw is not None and len(raw) == span:
            ones = _lastAlignedWord(raw, b"\xff" * pointer_size, pointer_size)
            return ones >= 0 and ones > _lastAlignedWord(raw, b"\x00" * pointer_size, pointer_size)
        position = slot - pointer_size
        for _ in range(64):
            raw = self.disassembly.getBytes(position, pointer_size)
            if raw is None or len(raw) != pointer_size:
                return False
            value = int.from_bytes(raw, "little")
            if value == sentinel:
                return True
            if not value:
                return False
            position -= pointer_size
        return False

    def calledEntryBetween(self, low, high):
        """Whether a recovered function or a called candidate starts in (low, high)."""
        if high - low <= 4096:
            # a sorted index costs a pass over every candidate each time one is added, and it is
            # asked across the span of one function: looking at each address is cheaper there
            functions = self.disassembly.functions
            candidates = self.candidates
            for addr in range(low + 1, high):
                if addr in functions:
                    return True
                candidate = candidates.get(addr)
                if candidate is not None and candidate.call_ref_sources:
                    return True
            return False
        key = (len(self.candidates), len(self.disassembly.functions))
        cached = getattr(self, "_called_entries", None)
        if cached is None or cached[0] != key:
            entries = {addr for addr, candidate in self.candidates.items() if candidate.call_ref_sources}
            entries.update(self.disassembly.functions)
            cached = self._called_entries = (key, sorted(entries))
        entries = cached[1]
        index = bisect.bisect_right(entries, low)
        return index < len(entries) and entries[index] < high

    def _opensLikeFunction(self, target):
        window = self.disassembly.getBytes(target, 5)
        if not window:
            return False
        if self.isHotpatchPrologue(window) or window[:2] == b"\x66\x90" or self.hasCommonPrologue(target):
            return True
        if window[:1] == b"\xe9":
            # a thunk: mingw's `__register_frame_ctor` is a lone jmp the constructor list names
            return True
        before = self.disassembly.getBytes(target - 1, 1)
        if target % 16 == 0 and bool(before) and before[0] in (0xC3, 0xCC, 0x90):
            return True
        if target % 16 == 0:
            # MASM aligns with `lea esp, [esp]`-style fillers
            tail = self.disassembly.getBytes(target - 7, 7) or b""
            if any(tail.endswith(sequence) for size in (3, 4, 6, 7) for sequence in GAP_SEQUENCES.get(size, ())):
                return True
        # MSVC /guard:xfg puts the function's 8-byte type hash, low bit set, right in front of it
        if target % 16 or not self._usesXfg():
            return False
        xfg = self.disassembly.getBytes(target - 9, 2)
        return bool(xfg) and len(xfg) == 2 and xfg[0] in (0xC3, 0xCC, 0x90) and xfg[1] & 1 == 1

    def _usesXfg(self):
        """Whether the PE's load config says it was built with /guard:xfg (GuardFlags bit 23)."""
        uses_xfg = getattr(self, "_uses_xfg", None)
        if uses_xfg is None:
            uses_xfg = False
            if self._isPe():
                try:
                    load_config = getattr(self.disassembly.binary_info.getLiefBinary(), "load_configuration", None)
                    uses_xfg = bool(int(getattr(load_config, "guard_flags", 0) or 0) & _IMAGE_GUARD_XFG_ENABLED)
                except Exception as exc:
                    reraise_non_operational_exception(exc)
            self._uses_xfg = uses_xfg
        return uses_xfg

    def _isPe(self):
        is_pe = getattr(self, "_is_pe", None)
        if is_pe is None:
            try:
                is_pe = self.disassembly.binary_info._getLiefType() == "PE"
            except Exception as exc:
                reraise_non_operational_exception(exc)
                is_pe = False
            self._is_pe = is_pe
        return is_pe

    def entryBehindSanitizerPrefix(self, addr):
        """`addr`, or the entry behind it when a -fsanitize=function prefix opens there."""
        if self.disassembly.getBytes(addr, len(_UBSAN_FUNCTION_SIGNATURE)) == _UBSAN_FUNCTION_SIGNATURE:
            return (addr + _UBSAN_FUNCTION_PREFIX_SIZE) & self.getBitMask()
        return addr

    def locateSanitizerPrefixCandidates(self):
        """Seed the entry behind every clang -fsanitize=function prefix.

        The prefix is a signature word and a type hash the compiler places in front of each
        function it instruments, so the address right after one is a function's entry."""
        binary = self.disassembly.binary_info.binary
        base_addr = self.disassembly.binary_info.base_addr
        for match in re.finditer(re.escape(_UBSAN_FUNCTION_SIGNATURE), binary):
            entry = (base_addr + match.start() + _UBSAN_FUNCTION_PREFIX_SIZE) & self.getBitMask()
            if not self._passesCodeFilter(entry):
                continue
            self.addPrologueCandidate(entry)
            self.setInitialCandidate(entry)
            if entry in self.candidates:
                self.candidates[entry].is_sanitizer_entry = True

    def locateStubChainCandidates(self):
        # binaries often contain long sequences of stubs, consisting only of jmp dword ptr <offset>, add such chains as candidates
        for block in _RE_STUB_BLOCK.finditer(self.disassembly.binary_info.binary):
            for match in _RE_STUB_ENTRY.finditer(block.group(0)):
                stub_addr = self.disassembly.binary_info.base_addr + block.start() + match.start()
                if not self._passesCodeFilter(stub_addr):
                    continue
                stub_addr_masked = stub_addr & self.getBitMask()
                self.addPrologueCandidate(stub_addr_masked)
                self.setInitialCandidate(stub_addr_masked)
                if stub_addr_masked in self.candidates:
                    self.candidates[stub_addr_masked].setIsStub(True)
        # structure for plt entries is similar but interleaved with additional code not considered functions
        for block in _RE_PLT_BLOCK.finditer(self.disassembly.binary_info.binary):
            for match in _RE_STUB_ENTRY.finditer(block.group(0)):
                stub_addr = self.disassembly.binary_info.base_addr + block.start() + match.start()
                if not self._passesCodeFilter(stub_addr):
                    continue
                stub_addr_masked = stub_addr & self.getBitMask()
                self.addPrologueCandidate(stub_addr_masked)
                self.setInitialCandidate(stub_addr_masked)
                if stub_addr_masked in self.candidates:
                    self.candidates[stub_addr_masked].setIsStub(True)
                # define data bytes inbetween
                for offset in range(10):
                    self.disassembly.data_map.add(stub_addr + 6 + offset)
        # structure for plt.sec (Intel Control Flow Enforcement Technology) entries
        """
        those look e.g. like this (64bit):
        .plt.sec:000000000000CF70                                           ; =============== S U B R O U T I N E =======================================
        .plt.sec:000000000000CF70
        .plt.sec:000000000000CF70                                           ; Attributes: thunk
        .plt.sec:000000000000CF70
        .plt.sec:000000000000CF70                                           ; time_t time(time_t *timer)
        .plt.sec:000000000000CF70                                           _time           proc near               ; CODE XREF: main+BE↓p
        .plt.sec:000000000000CF70                                                                                   ; li_rand_init+37↓p ...
        .plt.sec:000000000000CF70 F3 0F 1E FA                                               endbr64
        .plt.sec:000000000000CF74 F2 FF 25 0D 2E 05 00                                      bnd jmp cs:time_ptr
        .plt.sec:000000000000CF74                                           _time           endp
        .plt.sec:000000000000CF74
        .plt.sec:000000000000CF74                                           ; ---------------------------------------------------------------------------
        .plt.sec:000000000000CF7B 0F 1F 44 00 00                                            align 20h
        """
        for block in _RE_PLTSEC_BLOCK.finditer(self.disassembly.binary_info.binary):
            for match in _RE_PLTSEC_ENTRY.finditer(block.group(0)):
                stub_addr = self.disassembly.binary_info.base_addr + block.start() + match.start()
                if not self._passesCodeFilter(stub_addr):
                    continue
                stub_addr_masked = stub_addr & self.getBitMask()
                self.addPrologueCandidate(stub_addr_masked)
                self.setInitialCandidate(stub_addr_masked)
                if stub_addr_masked in self.candidates:
                    self.candidates[stub_addr_masked].setIsStub(True)
                # define data bytes inbetween
                for offset in range(5):
                    self.disassembly.data_map.add(stub_addr + 7 + offset)

    def locateExceptionHandlerCandidates(self):
        # 64bit only - a PE x64 exception table enumerates guaranteed function starts.
        if self.disassembly.binary_info.bitness == 64:
            self.pdata_start_addresses = set()
            self.pdata_end_addresses = set()
            self._pdata_ranges = []
            self._pdata_range_starts = None
            # A RUNTIME_FUNCTION table is a PE construct. Nothing else in this walk says so -
            # it looks for a section named `.pdata`, and `getSections` yields for ELF and
            # Mach-O too, so a 64-bit ELF carrying a section of that name would otherwise
            # have its regions removed on the strength of bytes that mean something else.
            is_pe = self.disassembly.binary_info._getLiefType() == "PE"
            record_pdata_ends = self.config.USE_PE_X64_PDATA_ENDS
            base_addr = self.disassembly.binary_info.base_addr
            # the image's own directory is where the table's address is declared; the
            # section name is only the convention MSVC happens to follow, and a
            # ReadyToRun image puts the same table in .data
            table = self.disassembly.binary_info.getExceptionDirectory()
            has_sections = False
            for section_info in self.disassembly.binary_info.getSections():
                has_sections = True
                section_name, section_va_start, section_va_end = section_info
                if table is None and is_pe and section_name == ".pdata":
                    # only reached when the image's own directory names no table: the section
                    # name is the convention MSVC follows, and `is_pe` keeps a 64-bit ELF that
                    # happens to carry a section of that name out of a PE-only walk
                    table = (section_va_start, section_va_end)
            if table is not None:
                self._readExceptionTable(base_addr, table[0], table[1], record_pdata_ends)
            elif not has_sections:
                self._carveExceptionRecords(base_addr, record_pdata_ends)

    def _readExceptionTable(self, base_addr, va_start, va_end, record_pdata_ends):
        """Admit every RUNTIME_FUNCTION in a declared exception table.

        The declared size is a 32-bit field an image is free to overstate, and a
        section extent is rounded up past what a truncated dump holds; the walk
        stops at the first read that comes back short, so neither can send it
        past the bytes that exist. What is left is a table as long as the image,
        which is why the walk polls the timeout rather than only bounding itself.
        """
        rva_start = va_start - base_addr
        rva_end = va_end - base_addr
        first_range = len(self._pdata_ranges)
        # entries are 12 bytes (3 DWORDs): BeginAddress, EndAddress, UnwindInfoAddress
        admitted = False
        for index, offset in enumerate(range(rva_start, rva_end - 11, 12)):
            if index and index % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                break
            packed_entry = self.disassembly.getRawBytes(offset, 12)
            if len(packed_entry) < 12:
                break
            rva_function_candidate, rva_function_end, rva_unwind_info = struct.unpack("<III", packed_entry)
            if rva_function_candidate == 0:
                if rva_function_end == 0 and rva_unwind_info == 0:
                    if not admitted:
                        # zeroed records in front of the real ones (seen in a ransomware build
                        # whose first 512 records are blank): the table has not started yet
                        continue
                    break
                # a record with no begin address but unwind data (some mingw links open the
                # table with one): skip it, not the whole table behind it
                continue
            self._admitExceptionRecord(
                base_addr,
                rva_function_candidate,
                rva_function_end,
                rva_unwind_info,
                record_pdata_ends,
            )
            admitted = True
        # the table is sorted and its records do not overlap: a record running into the next
        # one is broken (a stretched EndAddress) and stops speaking for the bytes it covers;
        # a repeated record only differs in how it is chained and stays
        ranges = sorted(self._pdata_ranges[first_range:])
        self._pdata_ranges[first_range:] = [
            record
            for index, record in enumerate(ranges, 1)
            if index == len(ranges) or record[1] <= ranges[index][0] or record[:2] == ranges[index][:2]
        ]
        self._pdata_range_starts = None

    def _admitExceptionRecord(
        self, base_addr, rva_function_candidate, rva_function_end, rva_unwind_info, ends, declared=True
    ):
        chained = self._isChainedUnwindInfo(rva_unwind_info)
        if declared and self._isTrustworthyExceptionExtent(rva_function_candidate, rva_function_end, rva_unwind_info):
            # Every record's extent is kept, chained or not: the unwinder is naming the bytes
            # that belong to a routine, which is as true of a fragment as of a whole function.
            # Only the first byte differs, and the flag is what says which case this is.
            self._pdata_ranges.append((base_addr + rva_function_candidate, base_addr + rva_function_end, chained))
            self._pdata_range_starts = None
        if chained:
            # UNW_FLAG_CHAININFO: this entry is a secondary fragment (e.g. a
            # split-off cold/epilogue chunk) chained to another function's
            # primary RUNTIME_FUNCTION entry, not an independent function start.
            return
        self.addExceptionCandidate(base_addr + rva_function_candidate)
        if ends and rva_function_end > rva_function_candidate:
            # record .pdata EndAddresses as candidate split points; skip degenerate
            # (EndAddress <= BeginAddress) entries and keep them as VAs.
            self.pdata_start_addresses.add(base_addr + rva_function_candidate)
            self.pdata_end_addresses.add(base_addr + rva_function_end)

    def _isTrustworthyExceptionExtent(self, rva_function_candidate, rva_function_end, rva_unwind_info):
        """Whether a record's extent may be used to skip a region of the image.

        Seeding a candidate from a record costs one bad address when the record is wrong.
        Skipping a region on one costs every gap-only function it covers, because a gap
        pointer sent past the end of the image ends gap analysis rather than resuming it.
        That asymmetry decides both of the things this function is.

        Only records from a table the image declares reach it at all. A dump keeps its
        mapped bytes but usually not a section header, so the table has to be found in the
        bytes instead, and a table located by searching for one is a reconstruction: good
        enough to add candidates, not good enough to remove regions. That is why `declared`
        gates this rather than the checks below being made stricter.

        A declared table still has to earn it. The section-table path reads twelve bytes
        wherever the section header points with nothing checking that they describe a
        function, and a truncated or deliberately malformed table is ordinary input for
        this disassembler. These are the bounds `_readExceptionRecord` already applies when
        the table has to be found in a headerless dump instead of being pointed at. The
        unwind record is among them because `_isChainedUnwindInfo` reads its first byte,
        and a chained record is the one case whose extent suppresses without the analysis
        having recovered the function it names.

        A record that fails this is still seeded as a candidate exactly as before. It only
        stops speaking for the bytes around it.
        """
        if rva_function_end <= rva_function_candidate:
            return False
        if rva_function_end > len(self.disassembly.binary_info.binary):
            return False
        if rva_function_end - rva_function_candidate > _PDATA_MAX_FUNCTION_SIZE:
            return False
        if rva_unwind_info & 3:
            return False
        header_byte = self.disassembly.getRawBytes(rva_unwind_info, 1)
        return bool(header_byte) and header_byte[0] in _UNWIND_INFO_FIRST_BYTES

    def _readExceptionRecord(self, binary, size, offset, previous_end):
        """returns a validated RUNTIME_FUNCTION triple at offset, or None."""
        if offset + _PDATA_ENTRY_SIZE > size:
            return None
        rva_start, rva_end, rva_unwind_info = struct.unpack_from("<III", binary, offset)
        # .pdata is sorted and its entries do not overlap, which is what makes a run of them
        # separable from data that merely happens to hold three plausible RVAs.
        if rva_start == 0 or rva_start >= rva_end or rva_end > size or rva_start < previous_end:
            return None
        if rva_end - rva_start > _PDATA_MAX_FUNCTION_SIZE:
            return None
        if rva_unwind_info == 0 or rva_unwind_info >= size or rva_unwind_info & 3:
            return None
        if binary[rva_unwind_info] not in _UNWIND_INFO_FIRST_BYTES:
            return None
        return rva_start, rva_end, rva_unwind_info

    def _countExceptionRecords(self, binary, size, offset, limit):
        count = 0
        previous_end = 0
        while count < limit:
            if count and count % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                break
            record = self._readExceptionRecord(binary, size, offset, previous_end)
            if record is None:
                break
            previous_end = record[1]
            offset += _PDATA_ENTRY_SIZE
            count += 1
        return count

    def _locateExceptionRecordTable(self, binary):
        """returns (offset, count) of the longest RUNTIME_FUNCTION run, or (0, 0) if none qualifies."""
        size = len(binary)
        best_offset = best_count = 0
        offset = 0
        samples = 0
        while offset + _PDATA_SEED_ENTRIES * _PDATA_ENTRY_SIZE <= size:
            if samples % 4096 == 0 and self._candidateTimeoutTripped():
                break
            samples += 1
            for phase in (0, 4, 8):
                seed = offset + phase
                if self._countExceptionRecords(binary, size, seed, _PDATA_SEED_ENTRIES) < _PDATA_SEED_ENTRIES:
                    continue
                # a sample lands anywhere inside the table, so walk back to its real first entry
                start = seed
                while start >= _PDATA_ENTRY_SIZE:
                    previous = self._readExceptionRecord(binary, size, start - _PDATA_ENTRY_SIZE, 0)
                    if previous is None or previous[1] > struct.unpack_from("<I", binary, start)[0]:
                        break
                    start -= _PDATA_ENTRY_SIZE
                count = self._countExceptionRecords(binary, size, start, size)
                if count > best_count:
                    best_offset, best_count = start, count
                offset = max(offset, start + count * _PDATA_ENTRY_SIZE)
                break
            offset += _PDATA_SAMPLE_STRIDE
        if best_count < _PDATA_MIN_ENTRIES:
            return 0, 0
        return best_offset, best_count

    def _carveExceptionRecords(self, base_addr, record_pdata_ends):
        # A memory dump carries the mapped image but usually not a parseable header, so the
        # section table -- and with it .pdata -- is gone, costing every guaranteed x64 function
        # start. The table is self-describing enough to find without one.
        binary = self.disassembly.binary_info.binary
        table_offset, table_count = self._locateExceptionRecordTable(binary)
        if not table_count:
            return
        LOGGER.debug("carved %d RUNTIME_FUNCTION entries at 0x%08x", table_count, table_offset)
        for index in range(table_count):
            if index and index % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                return
            rva_start, rva_end, rva_unwind_info = struct.unpack_from(
                "<III", binary, table_offset + index * _PDATA_ENTRY_SIZE
            )
            self._admitExceptionRecord(
                base_addr, rva_start, rva_end, rva_unwind_info, record_pdata_ends, declared=False
            )

    def _isChainedUnwindInfo(self, rva_unwind_info):
        # x64 UNWIND_INFO header byte 0 packs Version (bits 0-2) and Flags (bits 3-7);
        # UNW_FLAG_CHAININFO (0x4) means this RUNTIME_FUNCTION entry chains to another
        # function's primary entry instead of describing an independent function.
        header_byte = self.disassembly.getRawBytes(rva_unwind_info, 1)
        if not header_byte:
            return False
        return bool((header_byte[0] >> 3) & 0x4)
