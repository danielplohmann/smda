import bisect
import contextlib
import sys
from array import array
from collections import Counter
from typing import Literal

import lief

from smda.common.FunctionCandidateManager import FunctionCandidateManager as _CommonFunctionCandidateManager
from smda.common.noreturn import is_noreturn_api
from smda.utility.ElfFileLoader import ElfFileLoader

from .definitions import (
    FLOW_CALL,
    FLOW_CALL_REG,
    FLOW_COND,
    FLOW_COND_CALL,
    FLOW_END,
    FLOW_JUMP,
    INSTRUCTION_SIZE,
    MFLR_R0,
    MTLR_R0,
    PADDING,
    REG_GOT,
    SC,
    TRAP,
    UNCONDITIONAL,
    closesStackFrame,
    directTarget,
    flowOf,
    getPcSkip,
    isExitSyscall,
    isGlobalEntry,
    opensStackFrame,
    ra_field,
    rb_field,
    rt_field,
    signed16,
    tracebackTableEnd,
    writtenRegisters,
    xo_field,
)
from .FunctionCandidate import FunctionCandidate

_TIMEOUT_POLL_INTERVAL = 4096
# words behind a dispatch in which the next function is looked for by its frame
_FRAME_SCAN = 4096
# r2 points 0x8000 past the start of the TOC, so that 16-bit offsets reach 64 KiB of it
_TOC_OFFSET = 0x8000
# how many plain instructions a prologue may hold in front of its frame opening: the global
# entry, `mflr r0`, the saves of r0, the condition register and eighteen registers, and what
# the compiler scheduled in between
_PROLOGUE_REACH = 28
# how far back a forward branch is looked for that jumps over a function-like opening
_BRANCH_OVER_WINDOW = 32
# how far the rest of a function behind a call that does not return is followed
_DEAD_TAIL_WINDOW = 32
# the words a traceback table with a routine name can take
_TABLE_REACH = 24
# how deep and how far neverReturns() follows calls and code
_NORETURN_DEPTH = 8
_NORETURN_BUDGET = 8192
_NORETURN_PER_WORD = 8
_NORETURN_SHORT = 16
_MFLR_R30 = 0x7FC802A6
# sections that are executable by their flags and hold no code to look for functions in
_NOT_CODE_SECTIONS = frozenset((".got", ".plt", ".got2", ".sdata", ".sbss"))
# sections the loader fills and the program then only reads
_LOADER_FILLED_SECTIONS = frozenset((".got", ".got2", ".plt", ".opd", ".toc", ".toc1", ".tocbss", ".got.plt"))
# opcode 18 (`b`, `bl`), 37 (`stwu`) and 62 (`std`, `stdu`) by the byte that carries the opcode
_BRANCH_FILTER = bytes(1 if byte >> 2 == 18 else 0 for byte in range(256))
_FRAME_FILTER = bytes(1 if byte >> 2 in (31, 37, 62) else 0 for byte in range(256))


class FunctionCandidateManager(_CommonFunctionCandidateManager):
    CANDIDATE_CLASS = FunctionCandidate
    CANDIDATE_ALIGNMENT = INSTRUCTION_SIZE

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
        self._loader_filled = []
        self._writable_ranges = None
        self._relro_ranges = []
        self._opd = None
        self._descriptor_entries = {}
        # entry -> the descriptor a symbol names it by
        self.descriptor_of = {}
        self._relative_targets = None
        self._call_targets = set()
        # dispatch -> (how far behind it was looked, the first function found there that opens a frame)
        self._frames_behind = {}
        self._fde_starts = None
        self._entries = None
        self._never_returns = {}
        # instructions the walks of neverReturns() have looked at, and how many they may
        self._noreturn_spent = 0
        self._noreturn_allowance = None
        # padding word -> where its run starts
        self._padding_run_starts = {}
        # addresses a return or a jump through a register is reached from without a call on the way
        self._returning = set()
        self._noreturn_open = set()
        #: callee address -> the name of the import it is the slot or stub of (set by the backend)
        self.import_at = None
        #: whether a 64-bit image follows the ELFv2 ABI: functions with a global and a local entry
        self.elfv2 = False
        #: what r2 holds in the code of a 64-bit image
        self.module_toc = None
        # _GLOBAL_OFFSET_TABLE_ of a 32-bit image (DT_PPC_GOT)
        self.module_got = None

    def init(self, disassembly, cbAnalysisTimeout=None):
        self._resetImageFacts()
        self.byteorder: Literal["little", "big"] = (
            "little" if disassembly.binary_info.architecture == "ppcle" else "big"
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

    def _bytesAt(self, addr, size):
        binary = self.disassembly.binary_info.binary
        offset = addr - self.disassembly.binary_info.base_addr
        raw = binary[offset : offset + size] if offset >= 0 else b""
        return raw if len(raw) == size else None

    def _pointerAt(self, addr):
        raw = self._bytesAt(addr, self.disassembly.binary_info.bitness // 8)
        return int.from_bytes(raw, self.byteorder) if raw is not None else None

    def _topBytes(self, first_word, last_word):
        """The opcode-carrying byte of each word in [first_word, last_word)."""
        top = 0 if self.byteorder == "big" else 3
        binary = self.disassembly.binary_info.binary
        return binary[INSTRUCTION_SIZE * first_word + top : INSTRUCTION_SIZE * last_word : INSTRUCTION_SIZE]

    # --- what the container says ------------------------------------------------
    def _readElfLayout(self):
        """Executable sections, what the loader fills, the function descriptors and the TOC."""
        binary_info = self.disassembly.binary_info
        elf = binary_info.getLiefBinary()
        exec_ranges = []
        got = descriptor = None
        if isinstance(elf, lief.ELF.Binary):
            delta = binary_info.base_addr - elf.imagebase
            exec_flag = lief.ELF.Section.FLAGS.EXECINSTR.value
            for section in elf.sections:
                flags = 0
                with contextlib.suppress(ValueError):
                    flags = section.flags
                if not section.virtual_address or not section.size:
                    continue
                start = section.virtual_address + delta
                extent = (start, start + section.size)
                if section.name in _LOADER_FILLED_SECTIONS:
                    self._loader_filled.append(extent)
                if section.name == ".opd":
                    self._opd = extent
                elif section.name == ".got" and got is None:
                    got = start
                if (
                    flags & exec_flag
                    and section.type != lief.ELF.Section.TYPE.NOBITS
                    and section.name not in _NOT_CODE_SECTIONS
                ):
                    exec_ranges.append(extent)
            self._writable_ranges = [
                (segment.virtual_address + delta, segment.virtual_address + delta + segment.virtual_size)
                for segment in elf.segments
                if segment.type == lief.ELF.Segment.TYPE.LOAD and segment.flags.value & lief.ELF.Segment.FLAGS.W.value
            ]
            self._relro_ranges = [
                (segment.virtual_address + delta, segment.virtual_address + delta + segment.virtual_size)
                for segment in elf.segments
                if segment.type == lief.ELF.Segment.TYPE.GNU_RELRO
            ]
            if binary_info.bitness == 32:
                self.module_got = next(
                    (
                        entry.value + delta
                        for entry in elf.dynamic_entries
                        if entry.tag == lief.ELF.DynamicEntry.TAG.PPC_GOT
                    ),
                    None,
                )
            if binary_info.bitness == 64:
                self.elfv2 = elf.header.processor_flag & 3 == 2 or (
                    not elf.header.processor_flag & 3 and self._opd is None and self.byteorder == "little"
                )
                if got is not None:
                    self.module_toc = got + _TOC_OFFSET
                elif not self.elfv2:
                    descriptor = elf.entrypoint + delta
        elif binary_info.bitness == 64:
            self.elfv2 = self.byteorder == "little"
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
        if self.module_toc is None and descriptor is not None:
            self.module_toc = self._tocFromDescriptor(descriptor)
        if self.module_toc is None and self.elfv2:
            self.module_toc = self._tocFromCode()

    def _tocFromDescriptor(self, descriptor):
        """The TOC an ELFv1 function descriptor names behind its entry address."""
        size = self.disassembly.binary_info.bitness // 8
        entry, toc = self._pointerAt(descriptor), self._pointerAt(descriptor + size)
        return toc if entry and toc and self.isCodeAddress(entry) else None

    def _tocFromCode(self):
        """The TOC most ELFv2 global entries set up, for an image whose headers do not name one."""
        votes = Counter()
        words = self._wordsView()
        base = self.disassembly.binary_info.base_addr
        for start, end in self._exec_ranges:
            first = max(0, (start - base) // INSTRUCTION_SIZE)
            last = min(len(words) - 1, (end - base) // INSTRUCTION_SIZE)
            for index in range(first, last):
                if words[index] >> 16 == 0x3C4C and words[index + 1] >> 16 == 0x3842:
                    entry = base + index * INSTRUCTION_SIZE
                    votes[entry + (signed16(words[index]) << 16) + signed16(words[index + 1])] += 1
        return votes.most_common(1)[0][0] if votes else None

    @staticmethod
    def _within(ranges, addr):
        return any(start <= addr < end for start, end in ranges)

    def isCodeAddress(self, addr):
        index = bisect.bisect_right(self._exec_starts, addr) - 1
        return index >= 0 and addr < self._exec_ranges[index][1]

    def isVariable(self, addr):
        """Whether the program can change the memory at `addr`: writable, and neither filled by
        the loader (GOT, TOC, PLT slots, function descriptors) nor locked after relocation."""
        return (
            bool(self._writable_ranges)
            and self._within(self._writable_ranges, addr)
            and not self._within(self._relro_ranges, addr)
            and not self._within(self._loader_filled, addr)
        )

    def relativeTarget(self, addr):
        """The address a RELATIVE relocation fills the pointer slot at `addr` with, or None."""
        if self._relative_targets is None:
            binary_info = self.disassembly.binary_info
            self._relative_targets = ElfFileLoader.getRelativeRelocationTargets(
                binary_info.getLiefBinary(), binary_info.base_addr
            )
        return self._relative_targets.get(addr)

    def descriptorEntry(self, addr):
        """The code address the ELFv1 function descriptor at `addr` stands for, or None."""
        if self._opd is None or not self._opd[0] <= addr < self._opd[1]:
            return None
        entry = self._descriptor_entries.get(addr)
        if entry is None:
            entry = self._pointerAt(addr) or self.relativeTarget(addr)
            self._descriptor_entries[addr] = entry
        return entry if entry is not None and entry % INSTRUCTION_SIZE == 0 and self.isCodeAddress(entry) else None

    def entryOf(self, target):
        """The function entry a call to `target` enters: an ELFv2 function called from its own
        module is entered at its local entry, two instructions behind the global one that sets
        r2 up for callers from elsewhere."""
        if self.elfv2 and isGlobalEntry(
            self._wordAt(target - 2 * INSTRUCTION_SIZE), self._wordAt(target - INSTRUCTION_SIZE)
        ):
            return target - 2 * INSTRUCTION_SIZE
        return target

    def crossesEntry(self, source, target):
        """Whether a function a call or a symbol names starts behind `source`, up to `target`:
        a jump that far leaves the function it is in."""
        if self._entries is None:
            entries = set(self._call_targets)
            entries.update(addr for addr, candidate in self.candidates.items() if candidate.is_symbol)
            self._entries = sorted(entries)
        index = bisect.bisect_right(self._entries, source)
        return index < len(self._entries) and self._entries[index] <= target

    def opensFrameBetween(self, low, high):
        """Whether a function starts behind `low`, up to `high`, that opens a frame: one nothing
        names can still be told by that. Looked for over `_FRAME_SCAN` words."""
        scanned, start = self._frames_behind.get(low, (low, None))
        last = min(high, low + _FRAME_SCAN * INSTRUCTION_SIZE)
        while start is None and scanned < last:
            scanned += INSTRUCTION_SIZE
            if opensStackFrame(self._wordAt(scanned) or 0):
                start = self.openingStart(scanned)
        self._frames_behind[low] = (scanned, start)
        return start is not None and low < start <= high

    def isCallTarget(self, addr):
        return addr in self._call_targets

    def neverReturns(self, target, depth=0):
        """Whether the function at `target` has no way back to its caller: no return, no jump
        through a register, and every path ending in a trap, a loop, an exit, a call to such
        a function or a call with the next function right behind it. Decided on the instruction
        words alone, before the function is analysed, and only ever True when the walk saw all
        of it."""
        known = self._never_returns.get(target)
        if known is not None:
            return known
        if self.go_objects:
            return False
        if depth == 0:
            if self._noreturn_allowance is None:
                # real code takes less than one look per instruction it has; a buffer of calls
                # into one long run takes `_NORETURN_BUDGET` per call
                words = sum(end - start for start, end in self._exec_ranges) // INSTRUCTION_SIZE
                self._noreturn_allowance = _NORETURN_BUDGET + _NORETURN_PER_WORD * words
            # once that is spent a callee still gets a short look; one longer than that is taken
            # to return from there on
            spent = self._noreturn_spent > self._noreturn_allowance
            self._noreturn_budget = _NORETURN_SHORT if spent else _NORETURN_BUDGET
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
        # r30 is carried along: 32-bit position-independent code finds its call stubs' slots by it
        queue = [(target, None)]
        seen = set()
        returning = self._returning
        mask = self.getBitMask()
        while queue:
            addr, got = queue.pop()
            link = offset = None
            # where the call in front of this word went, -1 for one through a register
            called = None
            # the words since the last call: where they lead, any walk through one of them goes
            line = []
            while addr not in seen:
                if addr in returning:
                    returning.update(line)
                    return False
                seen.add(addr)
                line.append(addr)
                self._noreturn_budget -= 1
                self._noreturn_spent += 1
                if self._noreturn_budget < 0:
                    self._noreturn_cut = True
                    return False
                word = self._wordAt(addr)
                if word is not None and not word >> 26 and self.isCodeAddress(addr):
                    behind = addr + INSTRUCTION_SIZE
                    if not word or (called is not None and called != behind and self.opensFunctionAt(behind)):
                        # the illegal instruction abort() is built around, the end of the code, or
                        # the word clang keeps in front of the next function: the call was the end
                        break
                called = None
                if word is None or not word >> 26 or not self.isCodeAddress(addr):
                    return False
                kind = flowOf(word)
                following = addr + INSTRUCTION_SIZE
                if not kind:
                    if word == SC and isExitSyscall(self._wordAt, addr):
                        break
                    if word == _MFLR_R30:
                        got = link
                    elif word >> 16 in (0x3FDE, 0x3BDE) and got is not None:
                        # addis / addi r30, r30, n
                        got = (got + (signed16(word) << (16 if word >> 26 == 15 else 0))) & mask
                    elif word >> 26 == 32 and ra_field(word) == REG_GOT and got is not None:
                        # clang keeps the distance to the table in a word in front of the function:
                        # lwz rN, d(r30); add r30, rN, r30
                        stored = self._wordAt((got + signed16(word)) & mask)
                        offset = None if stored is None else (rt_field(word), stored)
                    elif (
                        offset is not None
                        and word >> 26 == 31
                        and xo_field(word) == 266
                        and rt_field(word) == REG_GOT
                        and {ra_field(word), rb_field(word)} == {REG_GOT, offset[0]}
                    ):
                        got = (got + offset[1]) & mask
                    elif REG_GOT in writtenRegisters(word):
                        got = None
                    addr = following
                elif kind == FLOW_END:
                    break
                elif kind == FLOW_JUMP:
                    addr = directTarget(word, addr, mask)
                elif kind == FLOW_COND:
                    queue.append((directTarget(word, addr, mask), got))
                    addr = following
                elif kind in (FLOW_CALL, FLOW_COND_CALL):
                    skip = getPcSkip(word, self._wordAt, addr)
                    callee = directTarget(word, addr, mask)
                    if not skip and kind == FLOW_CALL and self._calleeNeverReturns(callee, depth, got):
                        break
                    link = following if skip else None
                    addr += skip or INSTRUCTION_SIZE
                    line = []
                    called = None if skip else callee
                elif kind == FLOW_CALL_REG:
                    addr = following
                    line = []
                    called = -1
                else:
                    returning.update(line)
                    return False
        return True

    def _calleeNeverReturns(self, callee, depth, got):
        api = self.import_at(callee, got) if self.import_at is not None else None
        if api:
            return is_noreturn_api(api)
        return self.neverReturns(self.entryOf(callee), depth + 1)

    def isUnwindStart(self, addr):
        """Whether `.eh_frame` has a function start at `addr`."""
        if self._fde_starts is None:
            self._fde_starts = self._ehFrameFunctionStarts() if self.config.USE_ELF_EH_FRAME_CANDIDATES else set()
        return addr in self._fde_starts

    def paddingEnd(self, addr):
        """The first address from `addr` on that is neither a nop, a trap, a zero word nor a
        traceback table, or None where the image ends first."""
        wide = self.disassembly.binary_info.bitness == 64
        while True:
            word = self._wordAt(addr)
            if word is None:
                return None
            if word in PADDING or word == TRAP:
                addr += INSTRUCTION_SIZE
            elif word == 0:
                table_end = tracebackTableEnd(self._bytesAt, addr, self.byteorder) if wide else None
                addr = table_end if table_end is not None else self._endOfZeros(addr)
            else:
                return addr

    # --- candidates ----------------------------------------------------------
    def locateDeferredCandidates(self):
        yield from self.locateEhFrameCandidates()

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

    def locateSymbolCandidates(self):
        # an ELFv1 symbol, the entry point included, names a function's descriptor
        for symbol_addr in self.symbol_addresses:
            entry = self.descriptorEntry(symbol_addr)
            if entry is not None:
                self.descriptor_of.setdefault(entry, symbol_addr)
            self.addSymbolCandidate(symbol_addr if entry is None else entry)

    def _wordRanges(self):
        base = self.disassembly.binary_info.base_addr
        limit = len(self._wordsView())
        for start, end in self._exec_ranges:
            first = max(0, (start - base + INSTRUCTION_SIZE - 1) // INSTRUCTION_SIZE)
            last = min(limit, (end - base) // INSTRUCTION_SIZE)
            for chunk in range(first, last, _TIMEOUT_POLL_INTERVAL):
                yield chunk, min(chunk + _TIMEOUT_POLL_INTERVAL, last)

    def locateReferenceCandidates(self):
        """Targets of the direct calls (`bl`)."""
        base = self.disassembly.binary_info.base_addr
        mask = self.getBitMask()
        words = self._wordsView()
        for first, last in self._wordRanges():
            if self._candidateTimeoutTripped():
                return
            tops = self._topBytes(first, last).translate(_BRANCH_FILTER)
            found = -1
            while True:
                found = tops.find(1, found + 1)
                if found < 0:
                    break
                word = words[first + found]
                if not word & 1:
                    continue
                source = base + (first + found) * INSTRUCTION_SIZE
                target = directTarget(word, source, mask)
                if (
                    target % INSTRUCTION_SIZE
                    or not self.isCodeAddress(target)
                    or not self._wordAt(target)
                    or getPcSkip(word, self._wordAt, source)
                ):
                    continue
                target = self.entryOf(target)
                self._call_targets.add(target)
                self.addReferenceCandidate(target, source)
                self.setInitialCandidate(target)

    def locateDataPointerCandidates(self):
        """What the loader runs and nothing calls (DT_INIT / DT_FINI), and every function an
        ELFv1 image keeps a descriptor for."""
        binary_info = self.disassembly.binary_info
        for entry in ElfFileLoader.getInitFiniEntries(binary_info.getLiefBinary(), binary_info.base_addr):
            entry = self.descriptorEntry(entry) or entry
            if entry % INSTRUCTION_SIZE == 0 and self.isCodeAddress(entry):
                self.addSymbolCandidate(entry)
        if self._opd is not None:
            size = 3 * binary_info.bitness // 8
            for descriptor in range(self._opd[0], self._opd[1] - size + 1, size):
                entry = self.descriptorEntry(descriptor)
                if entry is not None and self._wordAt(entry):
                    self.addSymbolCandidate(entry)

    def locatePrologueCandidates(self):
        """Function openings: a frame allocation, traced back over the saves in front of it to
        the end of the function before."""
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
                if not opensStackFrame(words[first + found]):
                    continue
                addr = self.openingStart(base + (first + found) * INSTRUCTION_SIZE)
                if addr is not None and self._passesCodeFilter(addr):
                    self.addPrologueCandidate(addr)
                    self.setInitialCandidate(addr)

    def _endsTable(self, addr):
        """Whether a traceback table ends right in front of `addr`."""
        if self.disassembly.binary_info.bitness != 64:
            return False
        # from the far end: a zero word inside a table is not the start of another one
        start = addr - _TABLE_REACH * INSTRUCTION_SIZE
        while start <= addr - 3 * INSTRUCTION_SIZE:
            end = tracebackTableEnd(self._bytesAt, start, self.byteorder) if self._wordAt(start) == 0 else None
            if end == addr:
                return True
            start = end if end is not None and end > start else start + INSTRUCTION_SIZE
        return False

    def openingStart(self, opening):
        """Where the function starts that opens its frame at `opening`: behind the end of the
        code in front of it, with nothing but plain instructions in between. None where a
        branch or a call comes first (a frame opened late, behind an early exit), or where a
        branch from further up goes past the start found."""
        for back in range(_PROLOGUE_REACH + 1):
            addr = opening - back * INSTRUCTION_SIZE
            if back and opensStackFrame(self._wordAt(addr) or 0):
                return None
            if addr in self._call_targets or addr in self._exec_starts:
                break
            previous = self._wordAt(addr - INSTRUCTION_SIZE)
            # primary opcode 0 is no instruction: a zero word, or data set in front of the entry
            if previous is None or not previous >> 26 or self._endsTable(addr):
                break
            kind = flowOf(previous)
            if kind in UNCONDITIONAL or (previous in PADDING and self.paddingStart(addr) is not None):
                break
            if kind:
                return None
        else:
            return None
        for back in range(1, _BRANCH_OVER_WINDOW):
            source = addr - back * INSTRUCTION_SIZE
            word = self._wordAt(source)
            if word is None or not word:
                break
            if flowOf(word) in (FLOW_COND, FLOW_JUMP):
                target = directTarget(word, source, self.getBitMask())
                # past the start, and not into another function further on
                if target >= addr and not self.crossesEntry(addr, target):
                    return None
        return addr

    def paddingStart(self, addr):
        """Where the run of nops in front of `addr` starts if it stands behind the end of a
        function (inter-function alignment), else None."""
        cursor = addr
        run_starts = self._padding_run_starts
        walked = []
        while self._wordAt(cursor - INSTRUCTION_SIZE) in PADDING:
            cursor -= INSTRUCTION_SIZE
            if cursor in run_starts:
                cursor = run_starts[cursor]
                break
            walked.append(cursor)
        # each word of a run is walked once, however many addresses behind it are asked about
        run_starts.update(dict.fromkeys(walked, cursor))
        previous = self._wordAt(cursor - INSTRUCTION_SIZE)
        if cursor == addr or previous is None:
            return None
        return cursor if not previous >> 26 or flowOf(previous) in UNCONDITIONAL or self._endsTable(cursor) else None

    def deadTailEnd(self, addr, start):
        """Where the straight-line code from `addr` ends if it is the rest of the function at
        `start`, left behind a call that does not return: it takes that function's frame down,
        puts the return address back or branches back into it before it opens a frame of its
        own. None for anything else."""
        leans = False
        mask = self.getBitMask()
        for cursor in range(addr, addr + _DEAD_TAIL_WINDOW * INSTRUCTION_SIZE, INSTRUCTION_SIZE):
            word = self._wordAt(cursor)
            if word is None or not word >> 26 or word == MFLR_R0 or opensStackFrame(word):
                return None
            if word == MTLR_R0 or closesStackFrame(word):
                leans = True
            kind = flowOf(word)
            if kind in (FLOW_JUMP, FLOW_COND) and start <= directTarget(word, cursor, mask) < addr:
                leans = True
            if kind in UNCONDITIONAL:
                return cursor + INSTRUCTION_SIZE if leans else None
        return None

    def startsBehindFunctionEnd(self, addr):
        """Whether the code in front of `addr` ends there: an unconditional branch or return,
        a traceback table, or padding behind one of those."""
        previous = self._wordAt(addr - INSTRUCTION_SIZE)
        if previous is None or not previous >> 26 or flowOf(previous) in UNCONDITIONAL or self._endsTable(addr):
            return True
        return previous in PADDING and self.paddingStart(addr) is not None

    def opensFunctionAt(self, addr):
        """Whether the words at `addr` open a function: a global entry, `mflr r0`, or a frame
        allocation right there or behind plain instructions that lead up to it."""
        word = self._wordAt(addr)
        if word is None:
            return False
        if word == MFLR_R0 or opensStackFrame(word):
            return True
        return self.elfv2 and isGlobalEntry(word, self._wordAt(addr + INSTRUCTION_SIZE))

    # --- gaps ----------------------------------------------------------------
    def _failedGapResumeTarget(self):
        """Where the next function can start: behind the next instruction nothing runs on from."""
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
            if not word >> 26:
                # no instruction: a table or fill, with code behind it
                addr = (self.paddingEnd(addr) if not word else None) or addr + INSTRUCTION_SIZE
                target = addr
                break
            addr += INSTRUCTION_SIZE
            if flowOf(word) in UNCONDITIONAL:
                target = addr
                break
        self._resume_scan = (start, addr, target)
        return target

    def _endOfZeros(self, addr):
        """The first word behind the zero word at `addr` that is not zero, or the end of the
        code around it: an image can map megabytes of zero fill as code."""
        binary = self.disassembly.binary_info.binary
        base = self.disassembly.binary_info.base_addr
        index = bisect.bisect_right(self._exec_starts, addr) - 1
        code_end = self._exec_ranges[index][1] if index >= 0 and addr < self._exec_ranges[index][1] else addr
        offset, limit = addr - base, min(code_end - base, len(binary))
        while offset < limit:
            chunk = bytes(binary[offset : min(offset + 0x10000, limit)])
            rest = chunk.lstrip(b"\x00")
            offset += len(chunk) - len(rest)
            if rest:
                break
        return max(addr + INSTRUCTION_SIZE, base + offset - offset % INSTRUCTION_SIZE)

    def nextGapCandidate(self, start_gap_pointer=None):
        """Linear sweep of the executable bytes no function claimed. PowerPC code sections hold
        code, padding and traceback tables, so the first word behind a function that is none
        of the latter starts the next one."""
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
            if word == 0 or word == TRAP or word in PADDING:
                following = self.paddingEnd(pointer)
                if following is None:
                    return None
                self.gap_pointer = following
                continue
            if pointer in self.disassembly.data_map or word is None or not self._passesCodeFilter(pointer):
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
