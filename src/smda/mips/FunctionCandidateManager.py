import bisect
import contextlib
import logging
import sys
from array import array
from collections import Counter
from typing import Literal

import lief

from smda.common.FunctionCandidateManager import FunctionCandidateManager as _CommonFunctionCandidateManager
from smda.common.noreturn import is_noreturn_api
from smda.utility.ElfFileLoader import ElfFileLoader

from .definitions import (
    ADDU_GP_GP_T9,
    DADDU_GP_GP_T9,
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
    REG_T9,
    UNCONDITIONAL,
    closesStackFrame,
    directTarget,
    flowOf,
    isGpSetupHead,
    isLikely,
    movesStackForCall,
    opensStackFrame,
    readRegisters,
    rs_field,
    rt_field,
    signed16,
    writtenRegister,
)
from .FunctionCandidate import FunctionCandidate

LOGGER = logging.getLogger(__name__)

_TIMEOUT_POLL_INTERVAL = 4096
# gp points 0x7ff0 past the start of the GOT, so that 16-bit offsets reach 64 KiB of it
_GP_OFFSET = 0x7FF0
# how far back a forward branch is looked for that jumps over a function-like opening
_BRANCH_OVER_WINDOW = 16
_SCHEDULED_REACH = 3
# how far the no-return walk goes: callees deep, instructions per function
_NORETURN_DEPTH = 8
_NORETURN_BUDGET = 8192
# what t9 may hold at one address before it counts as unknown there
_T9_STATES = 3
# `move $gp, $s0` as or / addu / daddu
_MOVE_GP_S0 = (0x0200E025, 0x0200E021, 0x0200E02D)
_ADD_T9_TO_GP = (ADDU_GP_GP_T9, DADDU_GP_GP_T9)
_GP_SUM_REACH = 12
_MAX_PADDING = 8
_EPILOGUE_WINDOW = 24
_TEARDOWN_WINDOW = 12
_SAVED_VALUES = frozenset((16, 17, 18, 19, 20, 21, 22, 23, 30))


def _topByteFilter(opcodes):
    """A translate() table mapping the bytes that hold one of the 6-bit `opcodes` to 1."""
    return bytes(1 if byte >> 2 in opcodes else 0 for byte in range(256))


_CALL_FILTER = _topByteFilter((0x01, 0x03))
_FRAME_FILTER = _topByteFilter((0x09, 0x19))


class FunctionCandidateManager(_CommonFunctionCandidateManager):
    CANDIDATE_CLASS = FunctionCandidate
    CANDIDATE_ALIGNMENT = INSTRUCTION_SIZE

    #: the disassembler's resolveApi, set by the backend
    _resolve_api = None

    def __init__(self, config):
        super().__init__(config)
        self._resetImageFacts()

    def _resetImageFacts(self):
        self._words = None
        self._words_source = None
        self._exec_ranges = []
        self._exec_starts = []
        # (first address, end, answer) of the last _failedGapResumeTarget() scan
        self._resume_scan = (0, 0, None)
        self._got_ranges = []
        self._stub_ranges = []
        self._mips_plt_ranges = []
        self._writable_ranges = None
        self._relro_ranges = []
        self._headers_end = 0
        self._call_targets = set()
        self._sorted_entries = None
        self._never_returns = {}
        self._noreturn_open = set()
        self._noreturn_cut = False
        self._noreturn_assumed = False
        self._noreturn_budget = 0
        self.module_gp = None
        self._fde_starts = None

    def init(self, disassembly, cbAnalysisTimeout=None):
        self._resetImageFacts()
        self.byteorder: Literal["little", "big"] = (
            "little" if disassembly.binary_info.architecture == "mipsel" else "big"
        )
        super().init(disassembly, cbAnalysisTimeout)

    # --- the image, word by word ----------------------------------------------
    def _wordsView(self):
        binary = self.disassembly.binary_info.binary
        if self._words is None or self._words_source is not binary:
            words = array("I")
            words.frombytes(bytes(binary[: len(binary) - len(binary) % INSTRUCTION_SIZE]))
            if sys.byteorder != self.byteorder:
                words.byteswap()
            self._words = words
            self._words_source = binary
        return self._words

    def _wordAt(self, addr):
        offset = addr - self.disassembly.binary_info.base_addr
        words = self._wordsView()
        if offset < 0 or offset % INSTRUCTION_SIZE or offset // INSTRUCTION_SIZE >= len(words):
            return None
        return words[offset // INSTRUCTION_SIZE]

    def _topBytes(self, first_word, last_word):
        """The opcode-carrying byte of each word in [first_word, last_word)."""
        top = 0 if self.byteorder == "big" else 3
        binary = self.disassembly.binary_info.binary
        return binary[INSTRUCTION_SIZE * first_word + top : INSTRUCTION_SIZE * last_word : INSTRUCTION_SIZE]

    # --- what the container says ------------------------------------------------
    def _readElfLayout(self):
        """Executable sections, the GOT, the lazy-binding stubs and the image's gp."""
        binary_info = self.disassembly.binary_info
        elf = binary_info.getLiefBinary()
        exec_ranges = []
        if isinstance(elf, lief.ELF.Binary):
            delta = binary_info.base_addr - elf.imagebase
            exec_flag = lief.ELF.Section.FLAGS.EXECINSTR.value
            for section in elf.sections:
                flags = 0
                with contextlib.suppress(ValueError):
                    flags = section.flags
                start = section.virtual_address + delta
                extent = (start, start + section.size)
                if not section.virtual_address or not section.size:
                    continue
                if section.name == ".MIPS.stubs":
                    self._stub_ranges.append(extent)
                elif section.name == ".plt":
                    self._mips_plt_ranges.append(extent)
                elif section.name in (".got", ".got.plt"):
                    self._got_ranges.append(extent)
                if flags & exec_flag:
                    exec_ranges.append(extent)
            self._writable_ranges = [
                (segment.virtual_address + delta, segment.virtual_address + delta + segment.virtual_size)
                for segment in elf.segments
                if segment.type == lief.ELF.Segment.TYPE.LOAD and segment.flags.value & lief.ELF.Segment.FLAGS.W.value
            ]
            header = elf.header
            self._headers_end = binary_info.base_addr + max(
                header.header_size, header.program_header_offset + header.numberof_segments * header.program_header_size
            )
            self._relro_ranges = [
                (segment.virtual_address + delta, segment.virtual_address + delta + segment.virtual_size)
                for segment in elf.segments
                if segment.type == lief.ELF.Segment.TYPE.GNU_RELRO
            ]
            dynamic = {}
            with contextlib.suppress(Exception):
                dynamic = {entry.tag: entry.value for entry in elf.dynamic_entries}
            tags = lief.ELF.DynamicEntry.TAG
            pltgot = dynamic.get(tags.PLTGOT)
            if pltgot:
                self.module_gp = pltgot + delta + _GP_OFFSET
                entries = (
                    dynamic.get(tags.MIPS_LOCAL_GOTNO, 0)
                    + dynamic.get(tags.MIPS_SYMTABNO, 0)
                    - dynamic.get(tags.MIPS_GOTSYM, 0)
                )
                if 0 < entries < 0x100000:
                    pointer_size = 8 if binary_info.bitness == 64 else 4
                    self._got_ranges.append((pltgot + delta, pltgot + delta + entries * pointer_size))
            if self.module_gp is None:
                for symbol in elf.symtab_symbols:
                    if symbol.name == "_gp" and symbol.value:
                        self.module_gp = symbol.value + delta
                        break
        if not exec_ranges:
            exec_ranges = [tuple(area) for area in self._code_areas] or [
                (binary_info.base_addr, binary_info.base_addr + binary_info.binary_size)
            ]
        merged = []
        for start, end in sorted(exec_ranges):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        self._exec_ranges = merged
        self._exec_starts = [start for start, _end in merged]
        if self.module_gp is None:
            self.module_gp = self._gpFromCode()

    def _gpFromCode(self):
        """The gp most functions set up, for an image whose headers do not name one."""
        votes = Counter()
        words = self._wordsView()
        base = self.disassembly.binary_info.base_addr
        mask = self.getBitMask()
        for start, end in self._exec_ranges:
            first = max(0, (start - base) // INSTRUCTION_SIZE)
            last = min(len(words) - 2, (end - base) // INSTRUCTION_SIZE)
            for index in range(first, last):
                if not isGpSetupHead(words[index]):
                    continue
                low, other = words[index + 1], words[index + 2]
                if low in _ADD_T9_TO_GP:
                    # the n32 / n64 order: `lui $gp; [d]addu $gp, $gp, $t9; [d]addiu $gp, $gp, lo`
                    low, other = other, low
                if low >> 16 not in (0x279C, 0x679C):
                    continue
                value = ((words[index] & 0xFFFF) << 16) + signed16(low)
                if other in _ADD_T9_TO_GP:
                    # t9 is the function's entry: the setup itself, or the frame opening that
                    # `.cpsetup` leaves in front of it
                    entry = index
                    for back in (1, 2, 3):
                        if index >= back and opensStackFrame(words[index - back]):
                            entry = index - back
                    value += base + entry * INSTRUCTION_SIZE
                votes[value & mask] += 1
        return votes.most_common(1)[0][0] if votes else None

    @staticmethod
    def _within(ranges, addr):
        return any(start <= addr < end for start, end in ranges)

    def isCodeAddress(self, addr):
        index = bisect.bisect_right(self._exec_starts, addr) - 1
        return index >= 0 and addr < self._exec_ranges[index][1]

    def isInStubs(self, addr):
        return bool(self._stub_ranges) and self._within(self._stub_ranges, addr)

    def isLoadTimeConstant(self, addr, gp):
        """Whether the word at `addr` is the same at run time as in the file: a GOT entry or
        read-only memory, as opposed to a variable."""
        if self._got_ranges:
            if self._within(self._got_ranges, addr):
                return True
        elif gp is not None and -0x8000 <= addr - gp < 0x8000:
            # no section table: what gp reaches is the GOT (and the small data behind it)
            return True
        # the file's own headers are mapped read-only too, where a null pointer plus a field
        # offset lands in an image based at 0
        return self._writable_ranges is not None and addr >= self._headers_end and not self.isWritable(addr)

    def isWritable(self, addr):
        """Whether the program can change the memory at `addr`; what the loader relocates and
        then locks (.data.rel.ro) it cannot."""
        return (
            bool(self._writable_ranges)
            and self._within(self._writable_ranges, addr)
            and not self._within(self._relro_ranges, addr)
        )

    def declaredRoutineInterior(self, addr):
        # glibc's wrappers are declared from the error exit set in front of them, and a second
        # entry (`__read_nocancel`) may follow under the same record
        owner = super().declaredRoutineInterior(addr)
        return None if owner is not None and self.isGpSetupAt(addr, True) else owner

    def nextEntryAfter(self, addr):
        """The first address past `addr` that a symbol, a direct call or a recognised opening
        names as a function entry, or None."""
        if self._sorted_entries is None:
            self._sorted_entries = sorted(self._call_targets | self._candidate_offsets)
        index = bisect.bisect_right(self._sorted_entries, addr)
        return self._sorted_entries[index] if index < len(self._sorted_entries) else None

    def isOpeningOnly(self, addr):
        """Whether nothing but the look of its first instructions names `addr` an entry."""
        candidate = self.candidates.get(addr)
        return addr not in self._call_targets and not (
            candidate is not None and (candidate.is_symbol or candidate.call_ref_sources)
        )

    def opensFrameAt(self, addr):
        """Whether a function's frame opens at `addr`, not just the room for one call's arguments."""
        return opensStackFrame(self._wordAt(addr) or 0) and not movesStackForCall(self._wordAt, addr)

    def leavesFunction(self, start, jump, target):
        """Whether the jump at `jump` to the later `target` is a tail call: the frame is taken
        down in the straight-line code before it or in its delay slot, a known entry lies
        between the two, or the target sets gp up from t9 as only an entry does."""
        entry = self.nextEntryAfter(jump)
        if (entry is not None and entry <= target) or self.isGpSetupAt(target):
            return True
        first = max(start, jump - _TEARDOWN_WINDOW * INSTRUCTION_SIZE) - INSTRUCTION_SIZE
        for cursor in range(jump + INSTRUCTION_SIZE, first, -INSTRUCTION_SIZE):
            word = self._wordAt(cursor)
            if word is None:
                return False
            if cursor < jump and (flowOf(word) or flowOf(self._wordAt(cursor - INSTRUCTION_SIZE) or 0)):
                # a branch, or the delay slot of one: what lies before is another path
                return False
            if closesStackFrame(word):
                return not self._givesCallAreaBack(start, min(cursor, jump))
        return False

    def _givesCallAreaBack(self, start, pop):
        """Whether the `addiu $sp, $sp, n` at `pop` gives back the argument area of a call in
        the straight-line code before it (clang, in a frame of variable size) and takes no
        frame down: a function that has called reloads ra before it leaves."""
        first = max(start, pop - _TEARDOWN_WINDOW * INSTRUCTION_SIZE)
        for cursor in range(pop - INSTRUCTION_SIZE, first, -INSTRUCTION_SIZE):
            word = self._wordAt(cursor)
            if word is None or word >> 16 in (0x8FBF, 0xDFBF):
                return False
            flow = flowOf(self._wordAt(cursor - INSTRUCTION_SIZE) or 0)
            if flow:
                return flow in (FLOW_CALL, FLOW_CALL_REG)
        return False

    def isGpSetupAt(self, addr, absolute=False):
        """Whether `addr` opens with `lui $gp; addiu $gp; addu $gp, $gp, $t9` (or the n64 order);
        with `absolute`, the `lui $gp; ...; addiu $gp, $gp` of non-PIC abicalls code counts too."""
        first = self._wordAt(addr)
        if first is None:
            return False
        if not isGpSetupHead(first):
            # clang's form: `lui $r, hi; addiu $r, $r, lo; ...; addu $any, $r, $t9`
            second = self._wordAt(addr + INSTRUCTION_SIZE)
            if second is None or first >> 26 != 0x0F:
                return False
            sums = ((rt_field(first), REG_T9), (REG_T9, rt_field(first)))
            if second >> 26 == 0 and second & 0x7FF in (0x21, 0x2D) and (rs_field(second), rt_field(second)) in sums:
                # gcc's form where the function keeps no gp: `lui $r, hi; addu $r, $r, $t9`
                return True
            if not self._loadsOffsetPair(first, second):
                return False
            for step in range(2, _GP_SUM_REACH):
                word = self._wordAt(addr + step * INSTRUCTION_SIZE)
                if word is None or flowOf(word):
                    return False
                if step == 2 and opensStackFrame(word):
                    # the frame opens inside the setup only where a function starts
                    return True
                if word >> 26 == 0 and word & 0x7FF in (0x21, 0x2D) and (rs_field(word), rt_field(word)) in sums:
                    return True
            return False
        following = [self._wordAt(addr + step * INSTRUCTION_SIZE) for step in (1, 2, 3)]
        if ADDU_GP_GP_T9 in following[:2] or DADDU_GP_GP_T9 in following[:2]:
            return True
        if not any(word is not None and word >> 16 == 0x279C for word in following):
            return False
        # non-PIC abicalls code may load gp anywhere, but opens a frame in the middle of the
        # load only at an entry
        return absolute or opensStackFrame(following[0])

    def continuesFunction(self, addr, start):
        """Whether the straight-line code from `addr` belongs to the function at `start` rather
        than opening the next one: it reloads ra or gp from the stack or sets sp from the frame
        pointer, uses a callee-saved register it did not set, branches back into the function
        or calls, before it saves ra or opens a frame."""
        written = set()
        for step in range(_EPILOGUE_WINDOW):
            cursor = addr + step * INSTRUCTION_SIZE
            word = self._wordAt(cursor)
            if word is None:
                return False
            top = word >> 16
            if top in (0x8FBF, 0xDFBF, 0x8FBC, 0xDFBC) or word in (0x03C0E821, 0x03C0E825, 0x03C0E82D):
                return True
            if top in (0xAFBF, 0xFFBF) or opensStackFrame(word):
                return False
            for register in readRegisters(word):
                if register in _SAVED_VALUES and register not in written:
                    return True
            kind = flowOf(word)
            if kind == FLOW_END and not step:
                # the trap a compiler puts behind a call it knows not to return
                return True
            if kind in (FLOW_JUMP, FLOW_COND) and start < directTarget(word, cursor) < addr:
                return True
            if kind in (FLOW_CALL, FLOW_CALL_REG):
                # a call with ra not saved: the frame is the one already there
                return True
            if kind in UNCONDITIONAL:
                return False
            written.add(writtenRegister(word))
        return False

    def neverReturns(self, target, depth=0):
        """Whether the function at `target` has no way back to its caller: no return, no jump
        through a register, and every path ending in a trap, a loop or a call to such a
        function. Decided on the instruction words alone, before the function is analysed,
        and only ever True when the walk saw all of it."""
        known = self._never_returns.get(target)
        if known is not None:
            return known
        if self.go_objects:
            # Go's runtime.morestack switches stacks and comes back with no return of its own,
            # and pclntab states where every function ends anyway
            return False
        if depth == 0:
            self._noreturn_budget = _NORETURN_BUDGET
            self._noreturn_cut = self._noreturn_assumed = False
        if target in self._noreturn_open:
            # recursion: a function whose only way back is through itself has none
            self._noreturn_assumed = True
            return True
        if depth >= _NORETURN_DEPTH:
            self._noreturn_cut = True
            return False
        cut, assumed = self._noreturn_cut, self._noreturn_assumed
        self._noreturn_cut = self._noreturn_assumed = False
        self._noreturn_open.add(target)
        verdict = self._walksWithoutReturn(target, depth)
        self._noreturn_open.discard(target)
        # a verdict that leans on a guess is kept only for the question asked first, where
        # every function the guess was about has been walked to its end
        if depth == 0 or not (self._noreturn_assumed if verdict else self._noreturn_cut):
            self._never_returns[target] = verdict
        self._noreturn_cut |= cut
        self._noreturn_assumed |= assumed
        return verdict

    def _walksWithoutReturn(self, target, depth):
        # what `_t9Behind` knows of t9 is carried along every path: a look back from the `jalr`
        # would not see the branches that join in between
        queue = [(target, None)]
        seen = {}
        while queue:
            addr, t9 = queue.pop()
            while True:
                states = seen.setdefault(addr, set())
                if t9 in states or None in states:
                    break
                if not states:
                    # an address counts once, as it did when t9 was not part of the state
                    self._noreturn_budget -= 1
                elif type(t9) is tuple and t9[1] >= 0:
                    # one more callee where ways in meet: all that never return (-1) walk on as one
                    t9 = (t9[0], -1) if self._calleeNeverReturns(t9[1], depth) else None
                    if t9 in states:
                        break
                if len(states) >= _T9_STATES:
                    t9 = None
                states.add(t9)
                word = self._wordAt(addr)
                if self._noreturn_budget < 0:
                    self._noreturn_cut = True
                    return False
                if word is None or not self.isCodeAddress(addr):
                    return False
                kind = flowOf(word)
                if not kind:
                    t9 = self._t9Behind(word, t9)
                    addr += INSTRUCTION_SIZE
                    continue
                if kind in (FLOW_RETURN, FLOW_JUMP_REG):
                    return False
                if kind == FLOW_END:
                    break
                slot = self._wordAt(addr + INSTRUCTION_SIZE)
                after = addr + 2 * INSTRUCTION_SIZE
                if kind == FLOW_JUMP:
                    addr, t9 = directTarget(word, addr), self._t9Behind(slot, t9)
                elif kind == FLOW_COND:
                    queue.append((directTarget(word, addr), self._t9Behind(slot, t9)))
                    # the delay slot of a likely branch runs only where the branch is taken
                    addr, t9 = after, t9 if isLikely(word) else queue[-1][1]
                elif kind == FLOW_CALL:
                    callee = directTarget(word, addr)
                    if callee != after and self._calleeNeverReturns(callee, depth):
                        break
                    addr, t9 = after, None
                else:
                    # clang keeps gp in s0 and hands it to the callee in the delay slot (`move $gp, $s0`)
                    known = type(t9) is tuple and (t9[0] == "is" or slot in _MOVE_GP_S0)
                    if known and word | 0x400 == 0x0320FC09 and (t9[1] < 0 or self._calleeNeverReturns(t9[1], depth)):
                        break
                    addr, t9 = after, None
        return True

    def _calleeNeverReturns(self, callee, depth):
        resolve = self._resolve_api
        if resolve is not None:
            api = resolve(callee, callee)[1]
            plt_slot = self.pltSlot(callee)
            if not api and plt_slot is not None:
                api = resolve(plt_slot, plt_slot)[1]
            if api:
                return is_noreturn_api(api)
        return self.neverReturns(callee, depth + 1)

    def _t9Behind(self, word, t9):
        """What is known of t9 behind an instruction, given what was known in front of it: None,
        the upper half from `lui $t9, hi`, or (how, callee). "is" where `addiu $t9, $t9, lo`
        completes a local address or `l[wd] $t9, <off>($gp)` loads an import's GOT slot or an
        entry's value, "s0" where clang loads it off s0."""
        if word is None:
            return None
        top = word >> 16
        gp = self.module_gp
        if top == 0x3C19:
            return (word & 0xFFFF) << 16
        if top == 0x2739 and type(t9) is int:
            return "is", (t9 + signed16(word)) & self.getBitMask()
        if top in (0x8F99, 0xDF99, 0x8E19, 0xDE19) and gp is not None:
            how = "s0" if top in (0x8E19, 0xDE19) else "is"
            slot = (gp + signed16(word)) & self.getBitMask()
            if self._resolve_api is not None and self._resolve_api(slot, slot)[1]:
                return how, slot
            size = 8 if word >> 26 == 0x37 else 4
            offset = slot - self.disassembly.binary_info.base_addr
            raw = self.disassembly.binary_info.binary[offset : offset + size] if offset >= 0 else b""
            return (how, int.from_bytes(raw, self.byteorder)) if len(raw) == size else None
        written = writtenRegister(word)
        return None if written in (REG_T9, -1) or written == 16 and type(t9) is tuple and t9[0] == "s0" else t9

    def pltSlot(self, addr):
        """The .got.plt slot a PLT entry at `addr` jumps through
        (`lui $t7, hi; l[wd] $t9, lo($t7); jr $t9`), or None."""
        if not self._mips_plt_ranges or not self._within(self._mips_plt_ranges, addr):
            return None
        first, second = self._wordAt(addr), self._wordAt(addr + 4)
        if first is None or second is None or first >> 16 != 0x3C0F or second >> 16 not in (0x8DF9, 0xDDF9):
            return None
        return (((first & 0xFFFF) << 16) + signed16(second)) & self.getBitMask()

    # --- candidates ----------------------------------------------------------
    def locateDeferredCandidates(self):
        yield from self.locateEhFrameCandidates()

    def isUnwindStart(self, addr):
        """Whether `.eh_frame` has a function start at `addr`."""
        if self._fde_starts is None:
            self._fde_starts = self._ehFrameFunctionStarts() if self.config.USE_ELF_EH_FRAME_CANDIDATES else set()
        return addr in self._fde_starts

    def locateCandidates(self):
        self._readElfLayout()
        self.locateSymbolCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locateReferenceCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locateDataPointerCandidates()
        self.locatePrologueCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locateLangSpecCandidates()

    def _wordRanges(self):
        base = self.disassembly.binary_info.base_addr
        limit = len(self._wordsView())
        for start, end in self._exec_ranges:
            if self._stub_ranges and self._within(self._stub_ranges, start):
                continue
            first = max(0, (start - base + INSTRUCTION_SIZE - 1) // INSTRUCTION_SIZE)
            last = min(limit, (end - base) // INSTRUCTION_SIZE)
            for chunk in range(first, last, _TIMEOUT_POLL_INTERVAL):
                yield chunk, min(chunk + _TIMEOUT_POLL_INTERVAL, last)

    def locateReferenceCandidates(self):
        """Targets of the direct calls: `jal`, `bal` and the other linking branches."""
        base = self.disassembly.binary_info.base_addr
        words = self._wordsView()
        for first, last in self._wordRanges():
            if self._candidateTimeoutTripped():
                return
            tops = self._topBytes(first, last).translate(_CALL_FILTER)
            found = -1
            while True:
                found = tops.find(1, found + 1)
                if found < 0:
                    break
                word = words[first + found]
                if flowOf(word) != FLOW_CALL:
                    continue
                source = base + (first + found) * INSTRUCTION_SIZE
                target = directTarget(word, source)
                if (word >> 26 == 0x01 and target == source + 2 * INSTRUCTION_SIZE) or not self.isCodeAddress(target):
                    continue
                if self._wordAt(target) in (None, NOP) and self._wordAt(target + INSTRUCTION_SIZE) in (None, NOP):
                    continue
                self._call_targets.add(target)
                self.addReferenceCandidate(target, source)
                self.setInitialCandidate(target)

    def locateDataPointerCandidates(self):
        """DT_INIT / DT_FINI, which the loader runs and nothing calls."""
        binary_info = self.disassembly.binary_info
        for entry in ElfFileLoader.getInitFiniEntries(binary_info.getLiefBinary(), binary_info.base_addr):
            if entry % INSTRUCTION_SIZE == 0 and self.isCodeAddress(entry):
                self.addSymbolCandidate(entry)

    def locatePrologueCandidates(self):
        """Function openings: a frame allocation, or the gp setup an abicalls function leads with."""
        base = self.disassembly.binary_info.base_addr
        words = self._wordsView()
        for first, last in self._wordRanges():
            if self._candidateTimeoutTripped():
                return
            tops = self._topBytes(first, last).translate(_FRAME_FILTER)
            found = -1
            while True:
                found = tops.find(1, found + 1)
                if found < 0:
                    break
                index = first + found
                addr = base + index * INSTRUCTION_SIZE
                if not self.opensFrameAt(addr):
                    continue
                for back in (3, 2):
                    if index >= back and self.isGpSetupAt(addr - back * INSTRUCTION_SIZE):
                        addr -= back * INSTRUCTION_SIZE
                        break
                else:
                    if index >= 2 and self._loadsOffsetPair(words[index - 2], words[index - 1]):
                        # clang's gp setup starts in front of the frame: `lui $r, hi; addiu $r, $r,
                        # lo`, with `addu $gp, $r, $t9` to follow
                        addr -= 2 * INSTRUCTION_SIZE
                    else:
                        addr = self._scheduledStart(addr)
                if self._followsFunctionEnd(addr) and self._passesCodeFilter(addr):
                    self.addPrologueCandidate(addr)
                    self.setInitialCandidate(addr)

    def _scheduledStart(self, opening):
        """Where the function that opens its frame at `opening` starts: the compiler may have
        moved up to three plain instructions in front of the frame (gcc -O2 and up), right
        behind the end of the function before."""
        for back in range(1, _SCHEDULED_REACH + 1):
            addr = opening - back * INSTRUCTION_SIZE
            word = self._wordAt(addr)
            if word is None or word in NOPS or flowOf(word) or opensStackFrame(word):
                break
            owner = self._wordAt(addr - 2 * INSTRUCTION_SIZE)
            if owner is not None and flowOf(owner) in UNCONDITIONAL:
                return addr if self._followsFunctionEnd(addr) else opening
        return opening

    @staticmethod
    def _loadsOffsetPair(first, second):
        """`lui $r, hi; addiu $r, $r, lo` on one register."""
        register = rt_field(first)
        return first >> 21 == 0x1E0 and second >> 26 == 0x09 and rs_field(second) == rt_field(second) == register

    def _followsFunctionEnd(self, addr):
        """Whether the code in front of `addr` ended a function: a return or jump with its delay
        slot (padding allowed), and no branch from just before it to `addr` or beyond, which
        would make `addr` the far side of an early exit inside one function."""
        if addr in self._call_targets or addr in self._exec_starts:
            return True
        cursor = addr - INSTRUCTION_SIZE
        if self._wordAt(cursor) == LLD_PADDING:
            return True
        # the delay slot of the return may be a nop itself, and nops may pad behind it
        for _ in range(_MAX_PADDING):
            owner = self._wordAt(cursor - INSTRUCTION_SIZE)
            if owner is not None and flowOf(owner) in UNCONDITIONAL:
                break
            if self._wordAt(cursor) not in NOPS:
                return False
            cursor -= INSTRUCTION_SIZE
        else:
            return False
        for back in range(2, _BRANCH_OVER_WINDOW):
            source = addr - back * INSTRUCTION_SIZE
            word = self._wordAt(source)
            if word is None:
                break
            if flowOf(word) in (FLOW_COND, FLOW_JUMP) and directTarget(word, source) >= addr:
                return False
        return True

    # --- gaps ----------------------------------------------------------------
    def _failedGapResumeTarget(self):
        """Where the next function can start: behind the next return or jump and its delay slot."""
        start = self.gap_pointer
        if start is None:
            return None
        low, high, target = self._resume_scan
        if low <= start < high:
            # the same stretch again: a failed candidate inside it does not change the answer
            return target
        addr, target = start, None
        while self.isCodeAddress(addr):
            word = self._wordAt(addr)
            if word is None:
                break
            if not word:
                addr = self._endOfZeros(addr)
            else:
                addr += INSTRUCTION_SIZE
                if flowOf(word) in UNCONDITIONAL:
                    target = addr + INSTRUCTION_SIZE
                    break
            if self.isGpSetupAt(addr) or opensStackFrame(self._wordAt(addr) or 0):
                # or at an opening, where the failed piece ended in a call that does not return
                target = addr
                break
        self._resume_scan = (start, addr, target)
        return target

    def _endOfZeros(self, addr):
        """The first word behind the zero word at `addr` that is not zero, or the end of the
        code around it: an image can map megabytes of zero fill as code."""
        binary = self.disassembly.binary_info.binary
        base = self.disassembly.binary_info.base_addr
        code_end = self._exec_ranges[bisect.bisect_right(self._exec_starts, addr) - 1][1]
        offset, limit = addr - base, min(code_end - base, len(binary))
        while offset < limit:
            chunk = bytes(binary[offset : min(offset + 0x10000, limit)])
            rest = chunk.lstrip(b"\x00")
            offset += len(chunk) - len(rest)
            if rest:
                break
        return max(addr + INSTRUCTION_SIZE, base + offset - offset % INSTRUCTION_SIZE)

    def nextGapCandidate(self, start_gap_pointer=None):
        """Linear sweep of the executable bytes no function claimed. MIPS code sections hold
        code and padding only, so the first word behind a function that is not padding starts
        the next one."""
        if self.gap_pointer is None:
            self.initGapSearch()
        if start_gap_pointer is not None:
            self.gap_pointer = start_gap_pointer
        if self.gap_pointer is None:
            return None
        binary_info = self.disassembly.binary_info
        image_end = binary_info.base_addr + (binary_info.binary_size or 0)
        scanned = 0
        while True:
            scanned += 1
            if scanned % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                return None
            self.gap_pointer = (self.gap_pointer + INSTRUCTION_SIZE - 1) & ~(INSTRUCTION_SIZE - 1)
            pointer = self.gap_pointer
            if pointer + INSTRUCTION_SIZE > image_end:
                return None
            if pointer in self.disassembly.code_map:
                self.gap_pointer = self.getNextGap()
                continue
            following = self._insideGoFunction(pointer)
            if following is not None:
                # pclntab names every Go function: unreached code inside one is no function
                self.gap_pointer = following
                continue
            if not self.isCodeAddress(pointer):
                following = bisect.bisect_right(self._exec_starts, pointer)
                if following >= len(self._exec_starts):
                    return None
                self.gap_pointer = self._exec_starts[following]
                continue
            word = self._wordAt(pointer)
            if word == 0:
                self.gap_pointer = self._endOfZeros(pointer)
                continue
            if pointer in self.disassembly.data_map or word in (None, *PADDING) or not self._passesCodeFilter(pointer):
                self.gap_pointer += INSTRUCTION_SIZE
                continue
            if self.previously_analyzed_gap == pointer:
                self.gap_pointer = self.getNextGap(dont_skip=True)
                if self.gap_pointer <= pointer:
                    self.gap_pointer = pointer + INSTRUCTION_SIZE
                continue
            self.previously_analyzed_gap = pointer
            self.addGapCandidate(pointer)
            return pointer
