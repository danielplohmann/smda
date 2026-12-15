"""AArch64 function-candidate discovery.

Reuses the candidate queue, scoring and gap book-keeping from the
architecture-neutral candidate manager under :mod:`smda.common` and supplies
AArch64-aware byte-level scans:

* call-reference discovery scans for ``BL`` (direct call) and resolves its
  PC-relative target, in place of the x86 ``0xE8`` scan;
* prologue discovery scans for the recognized function-entry prologues (see
  :func:`smda.aarch64.definitions.is_function_prologue`), in place of the x86
  push/mov prologues;
* data-pointer discovery seeds candidates from ELF ``.init_array``/``.fini_array``
  entries and from data-section words that point into executable code, recovering
  functions reached only indirectly;
* the gap scan (:meth:`nextGapCandidate`) is an AArch64-aware linear sweep of
  unanalyzed executable bytes, recovering unreferenced / indirect-only functions
  that none of the above reaches.

* PE ARM64 exception-directory discovery (opt-in via
  ``USE_PE_ARM64_PDATA_CANDIDATES``) seeds guaranteed function starts from the
  image's ``.pdata`` RUNTIME_FUNCTION records, in place of the x86-shaped
  12-byte-record pass.

The x86-only PLT/stub-chain pass does not apply and remains a future
iterate-step; for a statically linked ELF there is no PLT to recover.
"""

import bisect
import contextlib
import logging
import struct
import sys

import lief
from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

from smda.common.FunctionCandidateManager import FunctionCandidateManager as _CommonFunctionCandidateManager
from smda.common.FunctionCandidateManager import relocationTypeName
from smda.utility.MachoBinary import get_macho_stub_ranges

from .definitions import (
    ADD_IMM64_MASK,
    ADD_IMM64_VALUE,
    ADR_VALUE,
    ADRP_MASK,
    ADRP_VALUE,
    B_MASK,
    B_VALUE,
    BL_IMM_MASK,
    BL_IMM_SIGN_BIT,
    BL_MASK,
    BL_VALUE,
    BLR_MASK,
    BLR_VALUE,
    BR_MASK,
    BR_VALUE,
    BTI_J,
    BTI_PROLOGUES,
    HOISTED_ENTRY_WINDOW,
    INSTRUCTION_SIZE,
    LDR_UNSIGNED_64_MASK,
    LDR_UNSIGNED_64_VALUE,
    NOP,
    PAC_PROLOGUES,
    RET_MASK,
    RET_VALUE,
    adrp_page_value,
    ends_flow,
    flows_into,
    is_bti_landing_pad,
    is_conditional_branch,
    is_exception_record_entry,
    is_frame_setup,
    is_function_prologue,
    is_trap,
    is_unconditional_branch,
    rd_field,
    rn_field,
)
from .FunctionCandidate import FunctionCandidate

LOGGER = logging.getLogger(__name__)

#: How far either straight-line walk over a gap run will read before giving up. A run that
#: has not reached a terminator in this many bytes is not a block either walk can reason
#: about, so both stop rather than guess.
_GAP_RUN_LIMIT = 0x400

#: Share of an image's own call targets that metadata has to have named already before the
#: address-materialization scan is judged to have nothing left to reach. The measured
#: distribution is bimodal with a wide empty interval between the modes; this sits in its
#: upper half because the two errors are not symmetric -- running the scan when it is
#: useless costs precision, skipping it when it is not costs recall.
_METADATA_CALL_TARGET_COVERAGE = 0.95

#: Fewest call targets the coverage above may be read from. Below this the ratio is a
#: small-sample artifact and not evidence: one corpus image resolves four `bl` targets in
#: the whole binary, and metadata naming all four says nothing about whether it also names
#: the functions only a materialized address reaches.
_METADATA_MIN_CALL_TARGETS = 512

_ARM64_PDATA_ENTRY_SIZE = 8
# items (words, matches or exception records) a scan steps over between budget polls, mirroring
# _TIMEOUT_POLL_BLOCKS in the engine. A whole exception table is walked inside one call, so
# the poll in the pass around it never comes round again while that walk is running
#: instructions after an adr searched for the add and br of a relative dispatch
_ANCHOR_WINDOW = 12
_TIMEOUT_POLL_INTERVAL = 4096
_ARM64_PDATA_MIN_ENTRIES = 16
_ARM64_PDATA_SEED_ENTRIES = 4
# a sample must land inside the shortest table worth carving, whatever the table's offset:
# _ARM64_PDATA_SAMPLE_STRIDE <= (MIN_ENTRIES - SEED_ENTRIES) * ENTRY_SIZE, pinned by a test
_ARM64_PDATA_SAMPLE_STRIDE = 64

# every BL encoding (0xFC000000 mask) has a top byte in 0x94..0x97 and every recognized
# prologue pattern (PAC/BTI literals, STP/STR pre-index masks) has one in {0xA9, 0xD5,
# 0xF8} — verified exhaustively over each pattern's free bits — so scanning the top-byte
# lane with these tables skips non-matching words at C speed before any Python runs
_BL_TOPBYTE_FILTER = bytes(1 if 0x94 <= b <= 0x97 else 0 for b in range(256))
_PROLOGUE_TOPBYTE_FILTER = bytes(1 if b in (0xA9, 0xD5, 0xF8) else 0 for b in range(256))


def _arm64UnwindCodeSize(code):
    """Bytes one ARM64 unwind code takes, from its first byte."""
    if code < 0xC0:
        return 1
    if code < 0xE0:
        return 2
    if code == 0xE0:
        return 4
    if code == 0xE2:
        return 2
    if code == 0xE7:
        return 3
    return 1


def _strictlyBetween(starts, addr):
    """Whether `addr` lies strictly between two entries of the sorted `starts`."""
    index = bisect.bisect_right(starts, addr)
    return 0 < index < len(starts) and starts[index - 1] != addr


class FunctionCandidateManager(_CommonFunctionCandidateManager):
    CANDIDATE_CLASS = FunctionCandidate
    CANDIDATE_ALIGNMENT = INSTRUCTION_SIZE

    def __init__(self, config):
        super().__init__(config)
        # init() resets these per binary, but a manager driven one pass at a time never
        # reaches init(), and the reference scan writes to them from its first call
        self._call_targets = set()
        self._metadata_candidates = set()
        self._exception_record_begins = set()
        self._hoisted_exception_records = []
        self._capstone = None

    def init(self, disassembly, cbAnalysisTimeout=None):
        # Reset the memoized executable-section ranges, the Mach-O fixup state and the
        # two sets the metadata-coverage test reads BEFORE base initialization:
        # super().init() runs candidate discovery, so a reused manager instance would
        # otherwise consume the previous binary's cached data during the scans.
        self._exec_ranges = None
        self._is_go_image = None
        self._macho_fixup_state = None
        self._call_targets = set()
        self._metadata_candidates = set()
        self._exception_record_begins = set()
        self._hoisted_exception_records = []
        super().init(disassembly, cbAnalysisTimeout)

    def hasCommonPrologue(self, addr):
        if self.disassembly.binary_info is None:
            return False
        return FunctionCandidate(self.disassembly.binary_info, addr).hasCommonFunctionStart()

    def locateCandidates(self):
        # AArch64 candidate discovery: symbols, PE ARM64 exception-directory entries
        # (opt-in), BL call references, stored function pointers (.init_array/
        # .fini_array + data tables), then entry prologues. The x86-only PLT/
        # stub-chain pass does not apply and is omitted; the NOP-based gap scan is
        # disabled (see nextGapCandidate).
        self.locateSymbolCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locatePeExceptionCandidates()
        if self._candidateTimeoutTripped():
            self._admitHoistedExceptionRecords()
            return
        # what the coverage test below compares its call targets against: everything the image
        # says about itself, which is not the same set as what has been booked by now
        self._metadata_candidates = (
            set(self.candidates)
            | {record_start for record_start, _ in self._hoisted_exception_records}
            | self._languageMetadataStarts()
        )
        self.locateReferenceCandidates()
        self._admitHoistedExceptionRecords()
        if self._candidateTimeoutTripped():
            return
        if not self._metadataNamedTheCallTargets():
            self.locateAddressRefCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locateDataPointerCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locatePrologueCandidates()
        if self._candidateTimeoutTripped():
            return
        self.locateLangSpecCandidates()
        self.identified_alignment = self._identifyAlignment()

    @staticmethod
    def _executableSectionRanges(lief_binary):
        # Absolute [start, end) VAs of executable ELF sections (.text/.init/.fini/...).
        # Used to constrain pointer targets to genuine code: the loader's code_areas
        # can include read-only data sharing the same RX segment.
        ranges = []
        exec_flag = lief.ELF.Section.FLAGS.EXECINSTR.value
        for section in lief_binary.sections:
            flags = 0
            with contextlib.suppress(ValueError):
                flags = section.flags
            if section.virtual_address and (flags & exec_flag):
                ranges.append((section.virtual_address, section.virtual_address + section.size))
        return ranges

    @staticmethod
    def _peExecutableSectionRanges(lief_binary, base_addr):
        # Absolute [start, end) VAs of executable PE sections (IMAGE_SCN_MEM_EXECUTE).
        ranges = []
        for section in lief_binary.sections:
            if section.characteristics & 0x20000000:
                section_size = section.virtual_size or section.sizeof_raw_data
                if not section_size:
                    continue
                section_start = base_addr + section.virtual_address
                ranges.append((section_start, section_start + section_size))
        return ranges

    def _arm64UnwindHeaderWord(self, xdata_rva):
        """First word of the .xdata record at `xdata_rva`, or None when it cannot be read.

        It carries both the validity of the record and the length of the function it
        describes, so the callers that need either read it through here rather than twice.
        """
        # ARM64 .xdata header word: FunctionLength[17:0] (in words, must be nonzero),
        # Vers[19:18] (only version 0 is defined), X[20], E[21], EpilogCount[26:22],
        # CodeWords[31:27]. The pointer needs no alignment test: it is only read when the
        # flag in its own low two bits is zero, which is what makes it word-aligned.
        if not xdata_rva:
            return None
        header = self.disassembly.getRawBytes(xdata_rva, INSTRUCTION_SIZE)
        if header is None or len(header) < INSTRUCTION_SIZE:
            return None
        return int.from_bytes(header, "little")

    def _xdataContinuesParent(self, xdata_rva, header_word):
        """Whether a full .xdata record describes a fragment that continues its parent's
        prologue: its unwind codes open with end_c, or end_c into further codes after the
        fragment's own saves (a shrink-wrapped second region)."""
        epilogs, words = (header_word >> 22) & 0x1F, (header_word >> 27) & 0x1F
        code_offset = xdata_rva + 4
        if not epilogs and not words:
            extension = self.disassembly.getRawBytes(code_offset, 4)
            if extension is None or len(extension) != 4:
                return False
            extended = int.from_bytes(extension, "little")
            epilogs, words = extended & 0xFFFF, (extended >> 16) & 0xFF
            code_offset += 4
        if not (header_word >> 21) & 1:
            code_offset += 4 * epilogs
        if not words:
            return False
        codes = self.disassembly.getRawBytes(code_offset, 4 * words)
        if codes is None:
            return False
        index = 0
        while index < len(codes):
            code = codes[index]
            if code == 0xE4:
                return False
            if code == 0xE5:
                return index == 0 or (index + 1 < len(codes) and codes[index + 1] != 0xE4)
            index += _arm64UnwindCodeSize(code)
        return False

    def _seedExceptionHandler(self, xdata_rva, header_word, base_addr, exec_ranges):
        """The language handler a full .xdata record names (MSVC's thunk to
        __C_specific_handler), which nothing calls: the unwinder enters it."""
        if not (header_word >> 20) & 1:
            return
        epilogs, words = (header_word >> 22) & 0x1F, (header_word >> 27) & 0x1F
        offset = xdata_rva + 4
        if not epilogs and not words:
            extension = self.disassembly.getRawBytes(offset, 4)
            if extension is None or len(extension) != 4:
                return
            extended = int.from_bytes(extension, "little")
            epilogs, words = extended & 0xFFFF, (extended >> 16) & 0xFF
            offset += 4
        if not (header_word >> 21) & 1:
            offset += 4 * epilogs
        offset += 4 * words
        raw = self.disassembly.getRawBytes(offset, 4)
        if raw is None or len(raw) != 4:
            return
        handler = base_addr + int.from_bytes(raw, "little")
        if handler % INSTRUCTION_SIZE or not any(start <= handler < end for start, end in exec_ranges):
            return
        if self._isImportThunk(handler) and self.addReferenceCandidate(handler, xdata_rva + base_addr) is not False:
            self.setInitialCandidate(handler)

    def _isImportThunk(self, addr):
        """`adrp x16, page; ldr x16, [x16, #off]; br x16`."""
        raw = self.disassembly.getBytes(addr, 12)
        if not raw or len(raw) != 12:
            return False
        words = [int.from_bytes(raw[index : index + 4], "little") for index in (0, 4, 8)]
        return (
            (words[0] & 0x9F00001F) == 0x90000010 and (words[1] & 0xFFC003FF) == 0xF9400210 and words[2] == 0xD61F0200
        )

    def _locatePeRelocatedThunkCandidates(self, lief_binary):
        """Import thunks a relocated data slot points at (a function-pointer table in .rdata
        names `memcpy` through its thunk): nothing calls them directly."""
        base_addr = self.disassembly.binary_info.base_addr
        exec_ranges = self._peExecutableSectionRanges(lief_binary, base_addr)
        try:
            relocations = list(lief_binary.relocations)
        except Exception:  # a damaged directory yields nothing to seed
            return
        image_base = lief_binary.optional_header.imagebase
        for block in relocations:
            for entry in block.entries:
                if relocationTypeName(entry) != "DIR64":
                    continue
                slot = base_addr + entry.address
                if any(start <= slot < end for start, end in exec_ranges):
                    continue
                raw = self.disassembly.getBytes(slot, 8)
                if raw is None or len(raw) != 8:
                    continue
                target = int.from_bytes(raw, "little") - image_base + base_addr
                if target % INSTRUCTION_SIZE or not any(start <= target < end for start, end in exec_ranges):
                    continue
                if self._isImportThunk(target) and self._passesCodeFilter(target):
                    self.ensureCandidate(target)
                    self.setInitialCandidate(target)

    @staticmethod
    def _isValidArm64UnwindHeader(header_word):
        function_length = header_word & 0x3FFFF
        version = (header_word >> 18) & 0x3
        return version == 0 and function_length > 0

    def locatePeExceptionCandidates(self):
        # PE ARM64 exception directory: every RUNTIME_FUNCTION record names a
        # guaranteed function (or fragment) start, so accepted entries go through
        # the high-confidence exception-candidate path. Classic ARM64 (0xAA64)
        # images only; ARM64X/ARM64EC hybrids interleave x64 code and metadata
        # and are skipped. Bounds come from the Exception Directory data
        # directory's exact RVA/size, not page-rounded .pdata section bounds.
        if not self.config.USE_PE_ARM64_PDATA_CANDIDATES:
            return
        binary_info = self.disassembly.binary_info
        lief_binary = binary_info.getLiefBinary()
        if not isinstance(lief_binary, lief.PE.Binary):
            # A memory image keeps the mapped code but usually not a parseable header, so
            # the exception directory has to be found in the bytes instead of read from a
            # data directory. The table is self-describing enough to locate without one.
            if next(binary_info.getSections(), None) is None:
                self._carveArm64ExceptionRecords(binary_info.base_addr)
            return
        if lief_binary.header.machine != lief.PE.Header.MACHINE_TYPES.ARM64:
            return
        # is_arm64x/is_arm64ec and chpe_metadata need lief >= 0.17; on older lief an
        # ARM64X hybrid cannot be told apart, so absence of the accessors means skip.
        if getattr(lief_binary, "is_arm64x", True) or getattr(lief_binary, "is_arm64ec", True):
            return
        load_config = getattr(lief_binary, "load_configuration", None)
        if load_config is not None and getattr(load_config, "chpe_metadata", None) is not None:
            return
        exception_dir = lief_binary.data_directory(lief.PE.DataDirectory.TYPES.EXCEPTION_TABLE)
        if exception_dir is None or not exception_dir.rva or not exception_dir.size:
            return
        base_addr = binary_info.base_addr
        exec_ranges = self._peExecutableSectionRanges(lief_binary, base_addr)
        if not exec_ranges:
            return
        # 8-byte records: <BeginRVA, UnwindData>; UnwindData bits 0-1 select the format
        for record_index, record_rva in enumerate(
            range(exception_dir.rva, exception_dir.rva + exception_dir.size - 7, 8)
        ):
            if record_index % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                return
            packed_entry = self.disassembly.getRawBytes(record_rva, 8)
            if packed_entry is None or len(packed_entry) < 8:
                break
            begin_rva, unwind_data = struct.unpack("<II", packed_entry)
            if begin_rva == 0:
                if unwind_data == 0:
                    break
                # a record with no begin address but unwind data: skip it, keep the table
                continue
            flag = unwind_data & 0x3
            if flag == 3:  # reserved
                continue
            if begin_rva % INSTRUCTION_SIZE != 0:
                continue
            addr = base_addr + begin_rva
            if not any(start <= addr < end for start, end in exec_ranges):
                continue
            # An ARM64 RUNTIME_FUNCTION carries no EndAddress, unlike its x64 counterpart. A
            # packed record spells the length in bits 2-12 of UnwindData; a full record puts
            # it in bits 0-17 of the .xdata header, the same word that says whether the record
            # is valid at all. Both count instructions, so both scale by the word size.
            continues_parent = flag == 2
            if flag == 0:
                header_word = self._arm64UnwindHeaderWord(unwind_data)
                if header_word is None or not self._isValidArm64UnwindHeader(header_word):
                    continue
                length = (header_word & 0x3FFFF) * INSTRUCTION_SIZE
                continues_parent = self._xdataContinuesParent(unwind_data, header_word)
                self._seedExceptionHandler(unwind_data, header_word, base_addr, exec_ranges)
            else:
                length = ((unwind_data >> 2) & 0x7FF) * INSTRUCTION_SIZE
            # the extent is recorded for every accepted record, fragments included: what the
            # unwinder names is the bytes belonging to a routine, and that is as true of a
            # fragment as of a whole function
            if length:
                self._pdata_ranges.append((addr, addr + length, continues_parent))
                self._pdata_range_starts = None
            self._exception_record_begins.add(addr)
            if continues_parent:
                # a fragment of another function's body: its begin word continues that
                # function rather than starting one, so it names no candidate
                continue
            # Exception records also name funclets and function fragments, whose
            # begin address is a mid-body word continuing the enclosing function;
            # seeding those as authoritative starts splits real functions. Only a
            # record whose first word looks like a function entry (prologue, BTI
            # pad, or a thunk shape) names an independent function start.
            begin_word_bytes = self.disassembly.getRawBytes(begin_rva, 4)
            if begin_word_bytes is None or len(begin_word_bytes) < 4:
                continue
            begin_word = int.from_bytes(begin_word_bytes, "little")
            if not is_exception_record_entry(begin_word):
                if flag == 0 and (begin_word & 0xFFFFFC1F) != 0xD65F0000:
                    # a full record whose unwind codes stand on their own describes a routine
                    # of its own however it opens: hand-written leaves (memcpy) open with work.
                    # One that opens on a `ret` is the tail of something else.
                    self.addExceptionCandidate(addr)
                continue
            self._admitExceptionRecordEntry(addr, begin_word)

    def _admitCarvedExceptionRecord(self, base_addr, begin_rva):
        self._exception_record_begins.add(base_addr + begin_rva)
        begin_word_bytes = self.disassembly.getRawBytes(begin_rva, INSTRUCTION_SIZE)
        if begin_word_bytes is None or len(begin_word_bytes) < INSTRUCTION_SIZE:
            return
        begin_word = int.from_bytes(begin_word_bytes, "little")
        if not is_exception_record_entry(begin_word):
            return
        self._admitExceptionRecordEntry(base_addr + begin_rva, begin_word)

    def _admitExceptionRecordEntry(self, addr, begin_word):
        """Seed the function whose exception record begins at `addr`.

        MSVC starts an ARM64 record at the frame setup, and when it shrink-wraps a function,
        the check that returns early without a frame sits ahead of that setup with no record
        of its own. The record then names the body and the entry is the hoisted check, unless
        the record's start is called directly, which the call scan settles later
        (`_admitHoistedExceptionRecords`).
        """
        if (is_function_prologue(begin_word) or is_frame_setup(begin_word)) and not self._isSymbolCandidate(addr):
            entry = self.hoistedEntryBefore(addr)
            if entry is not None:
                self._hoisted_exception_records.append((addr, entry))
                return
        self.addExceptionCandidate(addr)

    def _admitHoistedExceptionRecords(self):
        for record_start, entry in self._hoisted_exception_records:
            self.addExceptionCandidate(record_start if record_start in self._call_targets else entry)
        self._hoisted_exception_records = []

    def _isSymbolCandidate(self, addr):
        candidate = self.candidates.get(addr)
        return candidate is not None and candidate.is_symbol

    def _readArm64ExceptionRecord(self, binary, size, offset, previous_begin):
        """Return a validated ARM64 RUNTIME_FUNCTION pair at offset, or None.

        The exception directory is sorted and its BeginAddresses do not repeat, which is
        what separates a run of real records from data that merely holds plausible RVAs.
        """
        if offset + _ARM64_PDATA_ENTRY_SIZE > size:
            return None
        begin_rva, unwind_data = struct.unpack_from("<II", binary, offset)
        if begin_rva == 0 or begin_rva % INSTRUCTION_SIZE or begin_rva >= size:
            return None
        if begin_rva <= previous_begin:
            return None
        flag = unwind_data & 0x3
        if flag == 0:
            if not unwind_data or unwind_data + INSTRUCTION_SIZE > size:
                return None
            if not self._isValidArm64UnwindHeader(struct.unpack_from("<I", binary, unwind_data)[0]):
                return None
        elif flag == 3:
            return None
        else:
            function_words = (unwind_data >> 2) & 0x7FF
            if not function_words or begin_rva + function_words * INSTRUCTION_SIZE > size:
                return None
        return begin_rva, unwind_data

    def _countArm64ExceptionRecords(self, binary, size, offset, limit):
        count = 0
        previous_begin = 0
        while count < limit:
            if count and count % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                break
            record = self._readArm64ExceptionRecord(binary, size, offset, previous_begin)
            if record is None:
                break
            previous_begin = record[0]
            offset += _ARM64_PDATA_ENTRY_SIZE
            count += 1
        return count

    def _locateArm64ExceptionRecordTable(self, binary):
        """Return (offset, count) of the longest RUNTIME_FUNCTION run, or (0, 0) if none qualifies."""
        size = len(binary)
        best_offset = best_count = 0
        offset = 0
        samples = 0
        while offset + _ARM64_PDATA_SEED_ENTRIES * _ARM64_PDATA_ENTRY_SIZE <= size:
            if samples % 4096 == 0 and self._candidateTimeoutTripped():
                break
            samples += 1
            for phase in (0, 4):
                seed = offset + phase
                if self._countArm64ExceptionRecords(binary, size, seed, _ARM64_PDATA_SEED_ENTRIES) < (
                    _ARM64_PDATA_SEED_ENTRIES
                ):
                    continue
                start = seed
                while start >= _ARM64_PDATA_ENTRY_SIZE:
                    previous = self._readArm64ExceptionRecord(binary, size, start - _ARM64_PDATA_ENTRY_SIZE, 0)
                    if previous is None or previous[0] >= struct.unpack_from("<I", binary, start)[0]:
                        break
                    start -= _ARM64_PDATA_ENTRY_SIZE
                count = self._countArm64ExceptionRecords(binary, size, start, size)
                if count > best_count:
                    best_offset, best_count = start, count
                offset = max(offset, start + count * _ARM64_PDATA_ENTRY_SIZE)
                break
            offset += _ARM64_PDATA_SAMPLE_STRIDE
        if best_count < _ARM64_PDATA_MIN_ENTRIES:
            return 0, 0
        return best_offset, best_count

    def _carveArm64ExceptionRecords(self, base_addr):
        binary = self.disassembly.binary_info.binary
        table_offset, table_count = self._locateArm64ExceptionRecordTable(binary)
        if not table_count:
            return
        LOGGER.debug("carved %d ARM64 RUNTIME_FUNCTION entries at 0x%08x", table_count, table_offset)
        for index in range(table_count):
            if index and index % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                return
            begin_rva, unwind_data = struct.unpack_from("<II", binary, table_offset + index * _ARM64_PDATA_ENTRY_SIZE)
            if unwind_data & 0x3 == 2:
                self._exception_record_begins.add(base_addr + begin_rva)
                # a packed fragment continues another function's body, so its begin address is
                # not a function start - the parsed directory path skips these for the same
                # reason. The record still has to read as valid, or the run that found the
                # table would end at the first fragment in it.
                continue
            self._admitCarvedExceptionRecord(base_addr, begin_rva)

    def _executableRanges(self):
        return self._cachedExecutableSectionRanges()

    def locateDeferredCandidates(self):
        yield from self.locateEhFrameCandidates()
        yield from self.locateMachoFunctionStartCandidates()

    @staticmethod
    def _machoInstructionSectionRanges(macho, adjustment, pure_only=False):
        # SMDA-VA [start, end) ranges of Mach-O sections holding instructions.
        # pure_only restricts to S_ATTR_PURE_INSTRUCTIONS sections (no mixed
        # code/data), for scans that decode every word as an instruction.
        ins_flags = [lief.MachO.Section.FLAGS.PURE_INSTRUCTIONS]
        if not pure_only:
            ins_flags.append(lief.MachO.Section.FLAGS.SOME_INSTRUCTIONS)
        ranges = []
        for section in macho.sections:
            if section.virtual_address and any(section.has(flag) for flag in ins_flags):
                start = section.virtual_address + adjustment
                ranges.append((start, start + section.size))
        return ranges

    def _machoFixupState(self, macho):
        """(rebase map {LIEF slot VA -> LIEF target VA}, binding slot VAs, has_chained).

        With dyld chained fixups the mapped image holds packed fixup words, so a
        stored pointer is only meaningful through its RelocationFixup target; a
        binding slot holds an import and never a local function pointer.
        """
        # getattr: locateCandidates() runs inside the base init() before this
        # backend's init() epilogue can reset the cache attribute
        if getattr(self, "_macho_fixup_state", None) is None:
            rebases = {}
            for relocation in macho.relocations:
                target = getattr(relocation, "target", None)
                if target is not None:
                    rebases[relocation.address] = target
            bindings = set()
            for binding in getattr(macho, "bindings", []):
                address = getattr(binding, "address", 0)
                if address:
                    bindings.add(address)
            has_chained = getattr(macho, "dyld_chained_fixups", None) is not None
            self._macho_fixup_state = (rebases, bindings, has_chained)
        return self._macho_fixup_state

    def _resolveMachoStoredPointer(self, slot_lief_va, adjustment, fixup_state):
        """Resolve the pointer stored at a Mach-O slot to an SMDA VA, or None."""
        rebases, bindings, has_chained = fixup_state
        if slot_lief_va in bindings:
            return None  # import slot, never a local function
        if slot_lief_va in rebases:
            return rebases[slot_lief_va] + adjustment
        if has_chained:
            return None  # unresolved chained slot: the raw word is packed metadata
        raw = self.disassembly.getBytes(slot_lief_va + adjustment, 8)
        if raw is None or len(raw) != 8:
            return None
        value = int.from_bytes(raw, "little") & self.getBitMask()
        if not value:
            return None
        return value + adjustment

    def _locateMachoFunctionPointerMetadataCandidates(self):
        # Explicit Mach-O function-pointer metadata only - the platform-native
        # equivalent of ELF .init_array/.fini_array: mod-init/term and TLV-init
        # pointer sections, __init_offsets tables, and interposing pairs. Broad
        # regular-data sweeps are deliberately NOT performed; GOT/lazy pointers,
        # imports and stub islands are excluded.
        macho, adjustment = self._machoActiveBinaryAndAdjustment()
        if macho is None:
            return
        section_types = lief.MachO.Section.TYPE
        pointer_types = {
            section_types.MOD_INIT_FUNC_POINTERS,
            section_types.MOD_TERM_FUNC_POINTERS,
            section_types.THREAD_LOCAL_INIT_FUNCTION_POINTERS,
        }
        init_offsets_type = getattr(section_types, "INIT_FUNC_OFFSETS", None)
        interposing_type = section_types.INTERPOSING
        exec_ranges = self._machoInstructionSectionRanges(macho, adjustment)
        if not exec_ranges:
            return
        binary_info = self.disassembly.binary_info
        stub_ranges = get_macho_stub_ranges(
            macho,
            base_addr=binary_info.base_addr,
            bitness=binary_info.bitness,
            architecture=binary_info.architecture,
        )
        fixup_state = self._machoFixupState(macho)

        def seed(target, source_va):
            if target is None or target % INSTRUCTION_SIZE != 0:
                return
            if not any(start <= target < end for start, end in exec_ranges):
                return
            if any(start <= target < end for start, end in stub_ranges):
                return
            if not self._passesCodeFilter(target) or not self.disassembly.isAddrWithinMemoryImage(target):
                return
            self.addReferenceCandidate(target, source_va)
            self.setInitialCandidate(target)

        rebases = fixup_state[0]
        for section in macho.sections:
            if not section.virtual_address or not section.size:
                continue
            section_type = section.type
            if section_type in pointer_types:
                for slot_va in self._machoMetadataSlots(section, 8, adjustment, rebases):
                    if self._candidateTimeoutTripped():
                        return
                    seed(self._resolveMachoStoredPointer(slot_va, adjustment, fixup_state), slot_va + adjustment)
            elif init_offsets_type is not None and section_type == init_offsets_type:
                # __init_offsets: 32-bit offsets from the image base, no fixups involved
                for slot_va in self._machoMetadataSlots(section, 4, adjustment, ()):
                    if self._candidateTimeoutTripped():
                        return
                    raw = self.disassembly.getBytes(slot_va + adjustment, 4)
                    if raw is None or len(raw) != 4:
                        continue
                    seed(macho.imagebase + int.from_bytes(raw, "little") + adjustment, slot_va + adjustment)
            elif section_type == interposing_type:
                # interposing entries are <replacement, replacee> pointer pairs; only
                # the replacement of a complete pair is a local function
                for pair_va in self._machoMetadataSlots(section, 16, adjustment, rebases):
                    if self._candidateTimeoutTripped():
                        return
                    seed(self._resolveMachoStoredPointer(pair_va, adjustment, fixup_state), pair_va + adjustment)

    def _machoMetadataSlots(self, section, stride, adjustment, rebases):
        """Slot VAs in `section`, `stride` apart, that could resolve to anything at all.

        A section header declares an extent; the mapped image decides what can be read. A slot
        outside the image reads back None, so striding over a damaged `section.size` only spends
        the analysis budget - the same shape as the ELF scan next door. The one thing that can
        still resolve out there is a slot a rebase names, so those are yielded too rather than
        assumed away: the range is clamped for cost, the union keeps it output-equivalent.

        Addresses here are LIEF VAs, which `adjustment` maps to SMDA's, so the image bounds have
        to be brought back the other way before they can be compared.
        """
        binary_info = self.disassembly.binary_info
        image_start = binary_info.base_addr - adjustment
        image_end = image_start + binary_info.binary_size
        start = section.virtual_address
        end = start + section.size
        first = max(start, image_start)
        if first > start:
            # keep the stride phase the declared extent set, so the same slots are visited
            first = start + -(-(first - start) // stride) * stride
        last = min(end, image_end)
        if last > first:
            yield from range(first, last - (stride - 1), stride)
        for slot in sorted(rebases):
            if start <= slot < end and not (first <= slot < last) and (slot - start) % stride == 0:
                yield slot

    def locateDataPointerCandidates(self):
        # Seed candidates from stored function pointers. ELF .init_array/.fini_array
        # entries are authoritative constructor/destructor pointers; other data
        # sections are scanned for aligned words pointing into executable code.
        # Mach-O images use their explicit function-pointer metadata instead.
        # This recovers functions reached only indirectly (CRT init stubs, pointer
        # / dispatch tables) that no direct BL or recognized prologue would find,
        # and anchors true entries so the prologue scan no longer mislabels an
        # inner block as the function start.
        binary_info = self.disassembly.binary_info
        lief_binary = binary_info.getLiefBinary()
        if isinstance(lief_binary, (lief.MachO.Binary, lief.MachO.FatBinary)):
            self._locateMachoFunctionPointerMetadataCandidates()
            return
        if isinstance(lief_binary, lief.PE.Binary):
            self._locatePeRelocatedThunkCandidates(lief_binary)
            return
        if not isinstance(lief_binary, lief.ELF.Binary) or not lief_binary.sections:
            return
        exec_ranges = self._executableSectionRanges(lief_binary)
        if not exec_ranges:
            return

        def in_exec(addr):
            return any(start <= addr < end for start, end in exec_ranges)

        go_starts = sorted(self._languageMetadataStarts())
        pointer_size = 8 if binary_info.bitness == 64 else 4
        bit_mask = self.getBitMask()
        image_start = binary_info.base_addr
        image_end = image_start + binary_info.binary_size
        exec_flag = lief.ELF.Section.FLAGS.EXECINSTR.value
        for section in lief_binary.sections:
            flags = 0
            with contextlib.suppress(ValueError):
                flags = section.flags
            # scan only non-executable, addressable sections for pointers into code
            if not section.virtual_address or (flags & exec_flag):
                continue
            section_start = section.virtual_address
            section_end = section_start + section.size
            # Align the scan to a pointer_size boundary: stored pointers are
            # naturally aligned, so an unaligned section start would otherwise
            # stride past every aligned pointer in the section.
            scan_start = (section_start + (pointer_size - 1)) & ~(pointer_size - 1)
            # A section header can describe an extent the mapped image does not hold, and a
            # damaged one routinely does. Every read outside the image comes back None, so
            # those addresses cannot yield a candidate and only spend the analysis budget;
            # the surviving range visits exactly the addresses that could have matched.
            if scan_start < image_start:
                scan_start += -(-(image_start - scan_start) // pointer_size) * pointer_size
            scan_end = min(section_end, image_end)
            for match_count, pointer_va in enumerate(range(scan_start, scan_end - (pointer_size - 1), pointer_size)):
                if match_count % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                    return
                raw = self.disassembly.getBytes(pointer_va, pointer_size)
                if raw is None or len(raw) != pointer_size:
                    continue
                target = int.from_bytes(raw, "little") & bit_mask
                # a function pointer is instruction-aligned and lands inside code
                if target % INSTRUCTION_SIZE != 0 or not in_exec(target):
                    continue
                if not self._passesCodeFilter(target):
                    continue
                if go_starts and _strictlyBetween(go_starts, target):
                    # pclntab lists every Go function: a word landing between two listed
                    # starts is pcdata or a plain constant, never a pointer to an entry
                    continue
                if self.disassembly.getBytes(target, INSTRUCTION_SIZE) == b"\x00" * INSTRUCTION_SIZE:
                    # a zero word is padding (udf #0), which no function opens with: Go stores
                    # end-of-function addresses that land on its inter-function zero fill
                    continue
                self.addReferenceCandidate(target, pointer_va)
                self.setInitialCandidate(target)

    def _isDispatchAnchor(self, words, base, addr, register):
        """Whether the `adr` at `addr` only anchors a relative jump table.

        clang's switch: `adr xA, L; ldrb wI, [table, idx]; add xT, xA, xI, lsl #2; br xT`.
        L is the first case block, inside the function, and no function starts there."""
        anchored = {register}
        offset = set()
        index = (addr - base) // INSTRUCTION_SIZE
        for following in range(index + 1, min(index + 1 + _ANCHOR_WINDOW, len(words))):
            word = words[following]
            if (word & 0xFF200000) == 0x8B000000 or (word & 0xFFE00000) == 0x8B200000:
                if rn_field(word) in anchored:
                    anchored.add(rd_field(word))
                    offset.add(rd_field(word))
            elif (word & 0xFFFFFC1F) == 0xD61F0000:
                return rn_field(word) in offset
        return False

    def isGoImage(self):
        """Whether the image carries a Go pclntab, whose function list is complete."""
        cached = getattr(self, "_is_go_image", None)
        if cached is None:
            cached = self._is_go_image = bool(self._languageMetadataStarts())
        return cached

    def _languageMetadataStarts(self):
        """Function starts the image's own language metadata names, booked as candidates or not.

        Two passes that read such metadata are not in self.candidates at this point:
        locateLangSpecCandidates runs after the coverage test, and locateSymbolCandidates is
        optional (USE_SYMBOLS_AS_CANDIDATES). Neither is a proxy for what the image declares,
        and the test asks about the image rather than about the configuration -- reading it
        here is what keeps a Go binary analysed without symbol candidates from being treated
        as one that names nothing.
        """
        if not self.lang_analyzer.checkGo():
            return set()
        return set(self.lang_analyzer.getGoObjects())

    def _metadataNamedTheCallTargets(self):
        """Whether this image's metadata has already supplied the functions, leaving the
        address-materialization scan nothing to find.

        That scan exists to reach entries no call names -- a pointer handed to a callback,
        a table walked at run time. An image that ships a full function map has none of
        those left over: the symbol pass consumes the map, every entry is already a
        candidate, and what the scan then produces is the addresses that are materialized
        but are not entries. On a Go binary that is thousands of them for no recovered
        function at all.

        The question is asked of the image rather than of its container or its language,
        both of which have been the wrong variable before: of the addresses this image's
        own `bl` instructions call, how many did metadata name before this pass ran? A
        stripped C or C++ object answers near zero however it was linked; one carrying a
        complete map answers near one whoever compiled it.

        `bl` targets are the denominator because they are the one population both kinds of
        image have, in proportion to how many functions they contain, and because they are
        known at exactly this point -- the scan that resolves them has just finished. A rate
        needs a sample, though, so an image with few of them is left to the scan whatever
        share of those few metadata named.
        """
        if len(self._call_targets) < _METADATA_MIN_CALL_TARGETS:
            # too few calls to read a rate from, or none at all: no evidence either way, and
            # the scan is the only pass left that could reach an entry, so let it run
            return False
        named = sum(1 for target in self._call_targets if target in self._metadata_candidates)
        return named / len(self._call_targets) >= _METADATA_CALL_TARGET_COVERAGE

    def locateAddressRefCandidates(self):
        # Reference discovery for addresses materialized in code: adr Xd, #imm and the
        # adrp Xd, #page / add Xd, Xn, #lo12 pair. When the resulting address lands in
        # an executable section it is a function reference (e.g. a function pointer
        # passed to a callback), so seed it as a (weak) reference candidate. Tracks the
        # adrp page held per register along straight-line runs, invalidating on writes
        # and clearing at any control-flow edge. Targets reached only this way are
        # common in position-independent code.
        binary_info = self.disassembly.binary_info
        lief_binary = binary_info.getLiefBinary()
        adjustment = 0
        macho_fixup_state = None
        if isinstance(lief_binary, lief.ELF.Binary) and lief_binary.sections:
            exec_ranges = self._executableSectionRanges(lief_binary)
        elif self.config.USE_MACHO_ADDRESS_REF_CANDIDATES and isinstance(
            lief_binary, (lief.MachO.Binary, lief.MachO.FatBinary)
        ):
            # opt-in Mach-O extension: scan only S_ATTR_PURE_INSTRUCTIONS sections
            # (every word is decoded as an instruction) and resolve loaded slots
            # through local fixups before trusting stored words
            macho, adjustment = self._machoActiveBinaryAndAdjustment()
            if macho is None:
                return
            exec_ranges = self._machoInstructionSectionRanges(macho, adjustment, pure_only=True)
            macho_fixup_state = self._machoFixupState(macho)
        else:
            return
        if not exec_ranges:
            return
        base = binary_info.base_addr
        binary = binary_info.binary
        bit_mask = self.getBitMask()
        words = self._wordsView()

        def in_exec(addr):
            return any(start <= addr < end for start, end in exec_ranges)

        def seed(target, source):
            if target is None:
                return
            target &= bit_mask
            if target % INSTRUCTION_SIZE != 0 or not in_exec(target):
                return
            if not (self._passesCodeFilter(target) and self.disassembly.isAddrWithinMemoryImage(target)):
                return
            if macho_fixup_state is not None:
                # Mach-O targets are weak address evidence, not inbound call refs:
                # register the bare candidate without a reference source so it gains
                # no call-reference score (addCandidate would touch the queue, which
                # does not exist yet during candidate identification)
                self.ensureCandidate(target)
            else:
                self.addReferenceCandidate(target, source)

        for low, high in exec_ranges:
            pages: dict[int, int] = {}  # Xd -> adrp page base currently held in that register
            # a section header can claim far more than the image holds
            addr = max(low, base)
            high = min(high, base + len(binary))
            match_count = 0
            while addr + INSTRUCTION_SIZE <= high:
                if match_count % _TIMEOUT_POLL_INTERVAL == 0 and self._candidateTimeoutTripped():
                    return
                match_count += 1
                offset = addr - base
                if offset < 0 or offset + INSTRUCTION_SIZE > len(binary):
                    addr += INSTRUCTION_SIZE
                    continue
                if offset % INSTRUCTION_SIZE == 0:
                    word = words[offset // INSTRUCTION_SIZE]
                else:
                    word = int.from_bytes(binary[offset : offset + INSTRUCTION_SIZE], "little")
                if (word & ADRP_MASK) == ADRP_VALUE:
                    pages[rd_field(word)] = adrp_page_value(word, addr)
                elif (word & ADRP_MASK) == ADR_VALUE:
                    immlo = (word >> 29) & 0x3
                    immhi = (word >> 5) & 0x7FFFF
                    imm = (immhi << 2) | immlo
                    if imm & (1 << 20):
                        imm -= 1 << 21
                    if not self._isDispatchAnchor(words, base, addr, rd_field(word)):
                        seed(addr + imm, addr)
                    pages.pop(rd_field(word), None)
                elif (word & ADD_IMM64_MASK) == ADD_IMM64_VALUE:
                    rn = rn_field(word)
                    if rn in pages:
                        seed(pages[rn] + ((word >> 10) & 0xFFF), addr)
                    pages.pop(rd_field(word), None)
                elif (word & LDR_UNSIGNED_64_MASK) == LDR_UNSIGNED_64_VALUE:  # ldr Xt, [Xn, #imm]
                    rn = rn_field(word)
                    rd = rd_field(word)
                    if rn in pages:
                        imm = ((word >> 10) & 0xFFF) * 8
                        slot_addr = pages[rn] + imm
                        if macho_fixup_state is not None:
                            val = self._resolveMachoStoredPointer(slot_addr - adjustment, adjustment, macho_fixup_state)
                            if val is not None:
                                seed(val, addr)
                        elif self.disassembly.isAddrWithinMemoryImage(slot_addr):
                            raw_val = self.disassembly.getBytes(slot_addr, 8)
                            if raw_val and len(raw_val) == 8:
                                val = struct.unpack("<Q", raw_val)[0]
                                seed(val, addr)
                    pages.pop(rd, None)
                elif (
                    (word & B_MASK) == B_VALUE
                    or (word & BL_MASK) == BL_VALUE
                    or (word & RET_MASK) == RET_VALUE
                    or (word & BR_MASK) == BR_VALUE
                    or is_conditional_branch(word)
                ):
                    pages.clear()  # control-flow edge: register provenance no longer holds
                else:
                    pages.pop(rd_field(word), None)  # any other write invalidates the dest register
                addr += INSTRUCTION_SIZE

    def locateReferenceCandidates(self):
        # AArch64 direct calls are BL (100101 + imm26). Scan the mapped image
        # word-by-word, resolve each BL's PC-relative target and register it as a
        # call-reference candidate — the AArch64 analogue of the base 0xE8 scan.
        base = self.disassembly.binary_info.base_addr
        words = self._wordsView()
        binary = self.disassembly.binary_info.binary
        num_words = len(words)
        for chunk_start in range(0, num_words, _TIMEOUT_POLL_INTERVAL):
            if self._candidateTimeoutTripped():
                return
            # build the filter per polling chunk, so a configured timeout stops
            # discovery at the same 4096-word boundaries as before the prefilter
            chunk_end = min(chunk_start + _TIMEOUT_POLL_INTERVAL, num_words)
            tops = binary[4 * chunk_start + 3 : 4 * chunk_end : INSTRUCTION_SIZE].translate(_BL_TOPBYTE_FILTER)
            local_count = -1
            while True:
                local_count = tops.find(1, local_count + 1)
                if local_count < 0:
                    break
                match_count = chunk_start + local_count
                word = words[match_count]
                source = base + match_count * INSTRUCTION_SIZE
                if not self._passesCodeFilter(source):
                    continue
                imm = word & BL_IMM_MASK
                if imm & BL_IMM_SIGN_BIT:
                    imm -= BL_IMM_SIGN_BIT << 1  # sign-extend the 26-bit immediate
                target = (source + imm * INSTRUCTION_SIZE) & self.getBitMask()
                if self.disassembly.isAddrWithinMemoryImage(target):
                    self._call_targets.add(target)
                    self.addReferenceCandidate(target, source)
                    self.setInitialCandidate(target)

    def locatePrologueCandidates(self):
        # AArch64 lacks a single dominant byte prologue (no push ebp). Scan the
        # image word-by-word for the recognized function-entry prologues
        # (frame-record store, callee-saved pair save, link-register save, PAC/BTI);
        # see definitions.is_function_prologue for the exact encodings.
        base = self.disassembly.binary_info.base_addr
        words = self._wordsView()
        binary = self.disassembly.binary_info.binary
        num_words = len(words)
        for chunk_start in range(0, num_words, _TIMEOUT_POLL_INTERVAL):
            if self._candidateTimeoutTripped():
                return
            # build the filter per polling chunk, so a configured timeout stops
            # discovery at the same 4096-word boundaries as before the prefilter
            chunk_end = min(chunk_start + _TIMEOUT_POLL_INTERVAL, num_words)
            tops = binary[4 * chunk_start + 3 : 4 * chunk_end : INSTRUCTION_SIZE].translate(_PROLOGUE_TOPBYTE_FILTER)
            local_count = -1
            while True:
                local_count = tops.find(1, local_count + 1)
                if local_count < 0:
                    break
                match_count = chunk_start + local_count
                word = words[match_count]
                if not is_function_prologue(word):
                    continue
                addr = (base + match_count * INSTRUCTION_SIZE) & self.getBitMask()
                # #310's check runs first: it refuses `bti j` on the word alone, which is every
                # pad in the ARM64 fixtures, and it costs an integer compare where the LSDA test
                # below decodes .eh_frame. Both `continue`, so this is cost rather than arbitration.
                if is_bti_landing_pad(word) and self._isLikelyInteriorBtiCandidate(addr, word):
                    continue
                if self.config.USE_LSDA_LANDING_PADS and self.isDeclaredLandingPad(addr):
                    # A declared landing pad is interior by construction, so it is never a
                    # prologue however much it looks like one. The x86 scan needs no equivalent:
                    # an endbr64 is not one of its prologue shapes, so pads reach it only through
                    # the gap scan. Here `bti` is a recognized entry prologue, which puts every
                    # pad in front of this loop.
                    continue
                if not self._passesCodeFilter(addr):
                    continue
                if addr not in self._call_targets and not self._isSymbolCandidate(addr):
                    entry = self.hoistedEntryBefore(addr)
                    if entry is not None:
                        # the frame setup of a function entered a few words earlier
                        self._admitPrologueRunEntry(entry)
                        continue
                self.addPrologueCandidate(addr)
                self.setInitialCandidate(addr)

    def _admitPrologueRunEntry(self, entry):
        """Seed `entry` when the words from it to the recognized store are all frame setup.

        Such a run is the prologue itself, opening with a save this scan does not recognize
        (an FP register pair, a stack allocation). An exception record starting there names
        the function, and is admitted although its first word is not one
        `is_exception_record_entry` accepts. A run opening with an early-exit check is left
        to the call scan and the gap scan, as it does not read as an entry on its own.
        """
        word = self._wordAtOffset(entry - self.disassembly.binary_info.base_addr)
        # a recognized prologue at `entry` is this scan's or the record pass's to judge, and a
        # frame setup the code before it enters is not where the function starts either
        if (
            word is None
            or not is_frame_setup(word)
            or is_function_prologue(word)
            or self.hoistedEntryBefore(entry) is not None
        ):
            return
        if entry in self._exception_record_begins:
            self.addExceptionCandidate(entry)
        else:
            self.addPrologueCandidate(entry)
        self.setInitialCandidate(entry)

    def _recordReaches(self, record_start, addr):
        """Whether the exception record that begins at `record_start` extends to `addr`."""
        ranges = self._pdata_ranges
        reach = getattr(self, "_pdata_reach", None)
        if reach is None or reach[0] > len(ranges):
            reach = (0, {})
        if reach[0] < len(ranges):
            # records are only appended while seeding; sorting in place later keeps the set
            ends = reach[1]
            for start, end, _fragment in ranges[reach[0] :]:
                if end > ends.get(start, -1):
                    ends[start] = end
            reach = (len(ranges), ends)
        self._pdata_reach = reach
        end = reach[1].get(record_start)
        return end is not None and end >= addr

    def hoistedEntryBefore(self, addr):
        """Where a function starts whose frame setup at `addr` the code before it enters, or None.

        A prologue word is a function start only when nothing runs into it. MSVC shrink-wraps:
        a check that can return without a frame comes first and the register saves follow, so
        the saves are reached from that check by a branch or by falling through. A prologue
        that saves FP registers or allocates the stack before the recognized store is entered
        the same way. Walks back to the nearest boundary - padding, a call (code ahead of the
        frame setup cannot call, the link register is not saved yet), the start of another
        exception record, or at most `HOISTED_ENTRY_WINDOW` words - and returns the first
        address from which the code reaches every word up to `addr` and `addr` itself. Where
        no padding separates two functions, the walk runs into the previous one, whose return
        then stops the code from reaching `addr` from there.

        PAC and BTI words mark an entry or an indirect-branch target by design and are never
        moved.
        """
        base = self.disassembly.binary_info.base_addr
        offset = addr - base
        if offset < 0 or offset % INSTRUCTION_SIZE:
            return None
        words = self._wordsView()
        index = offset // INSTRUCTION_SIZE
        if index >= len(words) or words[index] in PAC_PROLOGUES or words[index] in BTI_PROLOGUES:
            return None
        first = index
        bounded = False
        while first > 0 and index - first < HOISTED_ENTRY_WINDOW:
            word = words[first - 1]
            if word in (0, NOP) or (word & BL_MASK) == BL_VALUE or (word & BLR_MASK) == BLR_VALUE:
                bounded = True
                break
            first -= 1
            if base + first * INSTRUCTION_SIZE in self._exception_record_begins:
                bounded = True
                if self._recordReaches(base + first * INSTRUCTION_SIZE, addr):
                    # the record in front runs up to `addr`: the code before the frame setup
                    # is that routine's, not a check hoisted out of this one
                    return None
                break
        bounded = bounded or first == 0
        for start in range(first, index):
            # an entry follows a boundary, or the end of the function before it
            if (
                not (start == first and bounded)
                and not ends_flow(words[start - 1])
                # a word that decodes to nothing is a constant between the functions
                and self._decodesAsCode(base + (start - 1) * INSTRUCTION_SIZE, [words[start - 1]])
            ):
                continue
            run = words[start:index]
            # an early-exit check has a conditional branch; a prologue that does more before
            # the recognized store has nothing but frame setup
            if not any(is_conditional_branch(word) and not is_unconditional_branch(word) for word in run) and not all(
                is_frame_setup(word) for word in run
            ):
                continue
            entry = base + start * INSTRUCTION_SIZE
            if self._passesCodeFilter(entry) and flows_into(run, entry, addr) and self._decodesAsCode(entry, run):
                return entry
        return None

    def _decodesAsCode(self, addr, words):
        """Whether `words`, found at `addr`, all decode, so that they are not a data island.

        Constants placed between functions read as branches often enough to pass the walk
        above, and an undecodable word among them is what gives them away.
        """
        if self._capstone is None:
            self._capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        data = b"".join(word.to_bytes(INSTRUCTION_SIZE, "little") for word in words)
        return sum(1 for _ in self._capstone.disasm_lite(data, addr)) == len(words)

    def addTailcallCandidate(self, addr):
        """Book a tailcall target, and queue it - which the shared base leaves to its caller.

        No inbound call reference is recorded for it. A branch is not a call, and scoring one
        as if it were is the difference between admitting an address as a candidate and
        pushing it past the functions that would otherwise absorb it.
        """
        if not self._passesCodeFilter(addr):
            return False
        self.ensureCandidate(addr)
        if addr not in self.candidates:
            return False
        self.candidates[addr].setIsTailcallCandidate(True)
        self._candidate_offsets.add(addr)
        self.candidate_queue.add(self.candidates[addr])
        return True

    def _cachedExecutableSectionRanges(self):
        ranges = getattr(self, "_exec_ranges", None)
        if ranges is None:
            lief_binary = self.disassembly.binary_info.getLiefBinary()
            ranges = self._executableSectionRanges(lief_binary) if isinstance(lief_binary, lief.ELF.Binary) else []
            self._exec_ranges = ranges
        return ranges

    @staticmethod
    def _mergedRanges(ranges):
        """`ranges` sorted by start with overlaps merged, so a bisect on the starts answers
        containment and names the next range. Section headers need not be in address order."""
        merged = []
        for start, end in sorted(ranges):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        return merged

    def _wordsView(self):
        """Zero-copy little-endian 4-byte word view of the mapped image, shared by
        the word-at-a-time scan passes (reference/prologue discovery, gap sweep).

        memoryview.cast uses native byte order, so on big-endian hosts fall back to
        materialized little-endian words; the view is rebuilt if the binary buffer
        is replaced (e.g. by a relocation-applying language pass)."""
        binary = self.disassembly.binary_info.binary
        words = getattr(self, "_word_view", None)
        if words is None or getattr(self, "_word_view_source", None) is not binary:
            if sys.byteorder == "little":
                usable = len(binary) - (len(binary) % INSTRUCTION_SIZE)
                words = memoryview(binary[:usable]).cast("I")
            else:
                words = [
                    int.from_bytes(binary[o : o + INSTRUCTION_SIZE], "little")
                    for o in range(0, len(binary) - (len(binary) % INSTRUCTION_SIZE), INSTRUCTION_SIZE)
                ]
            self._word_view = words
            self._word_view_source = binary
        return words

    def _wordAtOffset(self, offset):
        """Word at byte offset, matching int.from_bytes(binary[o:o+4], "little")."""
        if offset >= 0 and offset % INSTRUCTION_SIZE == 0:
            words = self._wordsView()
            if offset // INSTRUCTION_SIZE < len(words):
                return words[offset // INSTRUCTION_SIZE]
            return None
        binary = self.disassembly.binary_info.binary
        if offset < 0 or offset + INSTRUCTION_SIZE > len(binary):
            return None
        return int.from_bytes(binary[offset : offset + INSTRUCTION_SIZE], "little")

    def _gapRunFlowsIntoInterior(self, start):
        # G3: decode the straight-line run from `start` to its first terminator. If it
        # ends in an unconditional `b` into the interior of already-mapped code (a
        # known instruction that is not itself a function-start candidate), the run is
        # a mid-function tail rather than a new function — so suppress it.
        # The terminator set omits the trap words _endOfRefusedLandingPadRun stops at, and
        # that is deliberate: skipping and suppressing cannot stop in the same places. A
        # skip that reads one instruction too far steps over a real entry and loses it; a
        # suppression that reads further only learns more about the same candidate. Nor is
        # a trap a boundary the image declares - mid-body it is a bounds check, and it ends
        # a function only by the backend's own END_INS convention - so the words behind it
        # still belong to the enclosing routine. Pinned by
        # tests/testAArch64GapRunTerminators.py.
        base = self.disassembly.binary_info.base_addr
        size = self.disassembly.binary_info.binary_size
        words = self._wordsView()
        addr = start
        limit = start + _GAP_RUN_LIMIT
        while addr + INSTRUCTION_SIZE <= base + size and addr < limit:
            word = words[(addr - base) // INSTRUCTION_SIZE]
            if (word & B_MASK) == B_VALUE:
                imm = word & 0x03FFFFFF
                if imm & 0x02000000:
                    imm -= 0x04000000
                target = addr + imm * INSTRUCTION_SIZE
                # getFunctionStartCandidates() is a snapshot taken before analysis begins, and
                # gap analysis never adds to it, so a function it discovered is code_map'd but
                # absent from the set -- indistinguishable here from somebody's interior. Ask
                # the live function set too, or a branch to a real entry reads as a tail.
                if target in self.disassembly.functions:
                    return False
                return target in self.disassembly.code_map and target not in self.getFunctionStartCandidates()
            if (word & RET_MASK) == RET_VALUE or (word & BR_MASK) == BR_VALUE:
                return False
            addr += INSTRUCTION_SIZE
        return False

    def _endOfRefusedLandingPadRun(self, start):
        """Where the scan may resume after refusing a landing pad, without meeting its body.

        Advancing one instruction from a refused pad lands on the pad's own first body
        instruction. That word is ordinary code, so it passes every remaining guard and is
        promoted in the pad's place four bytes along - the false positive moves rather than
        going. The block a pad labels ends at its first terminator, and past that is the
        first address the scan has not already decided against.

        Falls back to the single-instruction step when no terminator is in reach, so a run
        of undecodable bytes cannot make this skip an arbitrary distance.

        A trap ends the block here, unlike in _gapRunFlowsIntoInterior next door, which
        shares this walk's bound but not that terminator.
        """
        base = self.disassembly.binary_info.base_addr
        size = self.disassembly.binary_info.binary_size
        words = self._wordsView()
        addr = start + INSTRUCTION_SIZE
        limit = start + _GAP_RUN_LIMIT
        while addr + INSTRUCTION_SIZE <= base + size and addr < limit:
            word = words[(addr - base) // INSTRUCTION_SIZE]
            if (
                (word & RET_MASK) == RET_VALUE
                or (word & BR_MASK) == BR_VALUE
                or (word & B_MASK) == B_VALUE
                or is_trap(word)
            ):
                return addr + INSTRUCTION_SIZE
            addr += INSTRUCTION_SIZE
        return start + INSTRUCTION_SIZE

    def _isLikelyInteriorBtiCandidate(self, addr, word):
        # BTI marks both real entries and indirect-branch landing pads. If the word
        # sits inside already claimed code, or immediately follows ordinary code
        # rather than padding / a terminator-like boundary, suppress it as an entry
        # candidate so switch targets and guarded blocks do not fragment functions.
        if self.config.USE_AARCH64_BTI_TARGET_TYPE and word == BTI_J:
            # `bti j` permits a target reached by `br` - an indirect jump - and never one
            # reached by `blr`: a call landing on a J-only pad faults. The compiler that wrote
            # J was naming an interior label, a switch case or a computed-goto target, and the
            # pad says so about itself before anything around it is read. The checks below
            # cannot say it: a case block is preceded by the previous case's terminating
            # branch, which is exactly the boundary shape they read as an entry.
            return True
        if (
            addr in self.disassembly.code_map
            and addr not in self.getFunctionStartCandidates()
            and addr not in self.disassembly.functions
        ):
            return True

        base = self.disassembly.binary_info.base_addr
        binary = self.disassembly.binary_info.binary
        offset = addr - base
        if offset < INSTRUCTION_SIZE or offset > len(binary):
            return False

        prev_word = self._wordAtOffset(offset - INSTRUCTION_SIZE)
        if prev_word in (0, NOP):
            return False
        auth_or_exception_return = prev_word in {
            0xD65F0BFF,  # retaa
            0xD65F0FFF,  # retab
            0xD69F03E0,  # eret
            0xD69F0BFF,  # eretaa
            0xD69F0FFF,  # eretab
            0xD6BF03E0,  # drps (Debug Restore PState: transfers control to ELR_ELx, same class)
        }
        return not (
            (prev_word & RET_MASK) == RET_VALUE
            or (prev_word & BR_MASK) == BR_VALUE
            or (prev_word & B_MASK) == B_VALUE
            or (prev_word & BL_MASK) == BL_VALUE
            or is_trap(prev_word)
            or auth_or_exception_return
        )

    def _pdataInteriorRefusalEnabled(self):
        """The flag this backend's gap scan already answers to, for the analysis-time rule."""
        return self.config.USE_PE_ARM64_PDATA_INTERIOR_GAPS

    def _lastCodeAreaEnd(self):
        """The address the gap sweep may stop at, or None to run to the end of the image.

        Nothing at or past the last code area passes the code filter and the pointer only
        ever moves forward, so the scan is over once it gets there. A PE or Mach-O has no
        executable section list to bound it above, and without this the sweep walks every
        word of the data sections behind the code to find that out.
        """
        return max(end for _start, end in self._code_areas) if self._code_areas else None

    def _stubIslandEnd(self, addr, word):
        """Where the padding ends that a forward `b` at `addr` jumps into, or None."""
        if word is None or word >> 26 != 0x05 or self.isGoImage():
            return None
        offset = word & 0x3FFFFFF
        offset -= (offset & 0x2000000) << 1
        target = addr + offset * INSTRUCTION_SIZE
        base = self.disassembly.binary_info.base_addr
        if target <= addr + INSTRUCTION_SIZE or self._wordAtOffset(target - base) != NOP:
            return None
        while self._wordAtOffset(target - base) == NOP:
            target += INSTRUCTION_SIZE
        return target if target % 16 == 0 else None

    def nextGapCandidate(self, start_gap_pointer=None):
        # AArch64 gap scan: a fixed-stride linear sweep of unanalyzed executable bytes
        # for functions that no prologue, call reference or stored pointer reached
        # (typically unreferenced / indirect-only routines). Guards keep each gap
        # candidate at a plausible function entry: skip padding (nop / zero) and traps,
        # constrain to genuine executable sections (the loader's code_areas can be a
        # coarse segment covering data), and drop runs that flow into the interior of an
        # already-mapped function.
        if self.gap_pointer is None:
            self.initGapSearch()
        # Explicit None test: a gap start at VA 0x0 (valid for a base-0 buffer) is a
        # real argument, not "unset", so a truthiness check would wrongly drop it.
        if start_gap_pointer is not None:
            self.gap_pointer = start_gap_pointer
        if self.gap_pointer is None:
            return None
        base = self.disassembly.binary_info.base_addr
        size = self.disassembly.binary_info.binary_size or 0
        exec_ranges = self._mergedRanges(self._cachedExecutableSectionRanges())
        exec_starts = [start for start, _ in exec_ranges]
        words = self._wordsView()
        code_end = self._lastCodeAreaEnd()

        def in_exec(addr):
            index = bisect.bisect_right(exec_starts, addr) - 1
            return index >= 0 and addr < exec_ranges[index][1]

        scanned = 0
        while True:
            scanned += 1
            if scanned % 4096 == 0 and self._candidateTimeoutTripped():
                return None
            if base + size < self.gap_pointer:
                LOGGER.debug("nextGapCandidate() gap_ptr: 0x%08x - finishing", self.gap_pointer)
                return None
            # align to the instruction stride
            self.gap_pointer = (self.gap_pointer + (INSTRUCTION_SIZE - 1)) & ~(INSTRUCTION_SIZE - 1)
            offset = self.gap_pointer - base
            if offset < 0 or offset + INSTRUCTION_SIZE > size:
                return None
            if code_end is not None and self.gap_pointer >= code_end:
                return None
            if self.gap_pointer in self.disassembly.code_map:
                LOGGER.debug(
                    "nextGapCandidate() gap_ptr is already inside code map: 0x%08x",
                    self.gap_pointer,
                )
                self.gap_pointer = self.getNextGap()
                continue
            if self.gap_pointer in self.disassembly.data_map:
                LOGGER.debug(
                    "nextGapCandidate() gap_ptr is already inside data map: 0x%08x",
                    self.gap_pointer,
                )
                self.gap_pointer += INSTRUCTION_SIZE
                continue
            if exec_ranges and not in_exec(self.gap_pointer):
                # nothing up to the next executable section can be a candidate
                following = bisect.bisect_right(exec_starts, self.gap_pointer)
                self.gap_pointer = exec_starts[following] if following < len(exec_starts) else base + size
                continue
            word = words[offset // INSTRUCTION_SIZE]
            if word in (0, NOP):  # inter-function padding
                LOGGER.debug(
                    "nextGapCandidate() found padding word - gap_ptr += %d: 0x%08x",
                    INSTRUCTION_SIZE,
                    self.gap_pointer,
                )
                self.gap_pointer += INSTRUCTION_SIZE
                continue
            # Same three declared-evidence rules as the intel gap scan, in the same order and
            # for the same reason: `_pdata_ranges` is only ever filled from an ARM64 PE
            # exception directory and both .eh_frame rules decode nothing unless lief reports
            # an ELF, so they are format-disjoint and the order is cost and selectivity.
            if self._pdata_ranges and self.config.USE_PE_ARM64_PDATA_INTERIOR_GAPS:
                # the emptiness test comes first: this runs once per scanned word, and on an
                # ELF or Mach-O image there is no exception directory to consult at all
                containing = self.declaredExceptionRangeContaining(self.gap_pointer)
                if containing is not None and (containing[2] or containing[0] in self.disassembly.functions):
                    # A fragment record is evidence on its own -- it says the whole extent is
                    # part of another function. A primary record only speaks once the function
                    # it names has actually been recovered; until then the record says nothing
                    # about what covers this address. Resuming at the extent's end skips the
                    # body rather than the one word, which is what the record describes.
                    LOGGER.debug(
                        "nextGapCandidate() gap_ptr is inside a declared .pdata extent: 0x%08x",
                        self.gap_pointer,
                    )
                    self.gap_pointer = containing[1]
                    continue
            if self.config.USE_LSDA_LANDING_PADS and self.isDeclaredLandingPad(self.gap_pointer):
                # The image's own LSDA says the unwinder resumes here, so the address is
                # interior by construction. This has to precede the shape test below rather
                # than back it up: under -mbranch-protection every pad opens with a bti, and
                # the shape test then reads the bti as evidence of a legitimate indirect-call
                # target instead of as a pad. It also knows where the pad's function ends,
                # where the shape test only knows where the run of pads ends.
                LOGGER.debug(
                    "nextGapCandidate() gap_ptr is a declared landing pad: 0x%08x",
                    self.gap_pointer,
                )
                skip = self.declaredLandingPadSkipTarget(self.gap_pointer)
                self.gap_pointer = skip or self.gap_pointer + INSTRUCTION_SIZE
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
            if is_bti_landing_pad(word) and self._isLikelyInteriorBtiCandidate(self.gap_pointer, word):
                # #310's resume target, not one instruction on: stepping a single word lands
                # inside the pad the scan just refused and books that instead.
                LOGGER.debug(
                    "nextGapCandidate() gap_ptr is an interior indirect-branch landing pad: 0x%08x",
                    self.gap_pointer,
                )
                self.gap_pointer = self._endOfRefusedLandingPadRun(self.gap_pointer)
                continue
            over = self._stubIslandEnd(self.gap_pointer, word)
            if over is not None:
                # GNU ld's erratum 843419 stub section: a `b` over its veneers into the next
                # function's alignment padding, then `<insn>; b back` pairs. No function.
                self.gap_pointer = over
                continue
            if is_trap(word):  # udf-space data words / trap filler, never an entry
                LOGGER.debug(
                    "nextGapCandidate() found trap word - gap_ptr += %d: 0x%08x",
                    INSTRUCTION_SIZE,
                    self.gap_pointer,
                )
                self.gap_pointer += INSTRUCTION_SIZE
                continue
            if self.previously_analyzed_gap == self.gap_pointer:
                LOGGER.debug(
                    "--- HRM, nextGapCandidate() gap_ptr at: 0x%08x was previously analyzed",
                    self.gap_pointer,
                )
                self.gap_pointer = self.getNextGap(dont_skip=True)
                continue
            if not self._passesCodeFilter(self.gap_pointer):
                LOGGER.debug(
                    "nextGapCandidate() gap_ptr did not pass the code filter: 0x%08x",
                    self.gap_pointer,
                )
                self.gap_pointer += INSTRUCTION_SIZE
                continue
            if self._gapRunFlowsIntoInterior(self.gap_pointer):
                LOGGER.debug(
                    "nextGapCandidate() gap run flows into the interior of a mapped function: 0x%08x",
                    self.gap_pointer,
                )
                self.gap_pointer += INSTRUCTION_SIZE
                continue
            LOGGER.debug("nextGapCandidate() using 0x%08x as candidate", self.gap_pointer)
            self.previously_analyzed_gap = self.gap_pointer
            self.addGapCandidate(self.gap_pointer)
            return self.gap_pointer
