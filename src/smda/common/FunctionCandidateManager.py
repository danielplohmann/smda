"""Architecture-neutral function-candidate management.

Owns the machinery every native backend's candidate discovery shares: the
candidate registry and priority queue, evidence bookkeeping (call references,
symbols, exception records, language specifics, tailcalls), alignment
identification, gap bookkeeping between recovered functions, and the analysis
timeout guard. A backend subclass supplies its architecture through the
:attr:`CANDIDATE_CLASS` factory attribute and implements the byte-level scans
(:meth:`locateCandidates`, :meth:`nextGapCandidate`) against its own
instruction encodings.
"""

import bisect
import logging
import struct

import lief

from smda.DisassemblyResult import codeRuns
from smda.utility.BracketQueue import BracketQueue
from smda.utility.MachoBinary import get_active_macho_binary, get_macho_address_adjustment
from smda.utility.PriorityQueue import PriorityQueue

from .EhFrameDecoder import decodeEhFrameFdeRanges, decodeEhFrameHdrStarts, decodeEhFrameLandingPads
from .LanguageAnalyzer import LanguageAnalyzer

LOGGER = logging.getLogger(__name__)


class FunctionCandidateManager:
    #: architecture-specific FunctionCandidate subclass used by ensureCandidate()
    CANDIDATE_CLASS = None
    #: instruction-start alignment a recovered candidate address has to satisfy
    CANDIDATE_ALIGNMENT = 1
    _object_image = None

    def __init__(self, config):
        self.config = config
        self.lang_analyzer = None
        self.delphi_resolvers = None
        self.disassembly = None
        self.bitness = None
        self._code_areas = []
        self.candidates = {}
        self.candidate_queue = PriorityQueue()
        self.cached_candidates = None
        self._candidate_offsets = set()
        self.candidate_index = 0
        self._all_call_refs = {}
        self._delphi_detected = False
        self.symbol_addresses = []
        self.identified_alignment = 0
        self.go_objects = None
        self.delphi_kb_objects = None
        self.language_candidates_only = False
        # gap filling
        self.function_gaps = []
        self.max_function_addr = 0
        self.gap_pointer = None
        self.previously_analyzed_gap = 0
        self.capstone = None
        # backstop against memory usage explosion during candidate identification
        self._candidate_cap_logged = False
        self._cb_analysis_timeout = None
        #: (start, end, is_fragment) per exception-directory record, filled by whichever
        #: backend reads that directory. Sorted lazily on first lookup because seeding
        #: appends in table order. Uncapped, unlike the candidate registry: one tuple per
        #: record is about 145 bytes, so an image with 200,000 functions holds ~29 MB here,
        #: and capping it would silently stop suppressing on exactly the largest images
        #: rather than bounding anything that matters.
        self._pdata_ranges = []
        self._pdata_range_starts = None
        self._pdata_range_reach = []
        self._eh_frame_fde_ranges = None
        self._eh_frame_fde_starts = []
        self._declared_landing_pads = None
        self._plt_ranges = None

    def init(self, disassembly, cbAnalysisTimeout=None):
        self._pdata_ranges = []
        self._pdata_range_starts = None
        self._pdata_range_reach = []
        self._eh_frame_fde_ranges = None
        self._eh_frame_fde_starts = []
        self._declared_landing_pads = None
        self._plt_ranges = None
        self._code_area_index = None
        if disassembly.binary_info.code_areas:
            self._code_areas = disassembly.binary_info.code_areas
        self.disassembly = disassembly
        self._object_image = getattr(disassembly.binary_info, "object_image", None)
        self._cb_analysis_timeout = cbAnalysisTimeout
        self.lang_analyzer = LanguageAnalyzer(disassembly, self.delphi_resolvers)
        self.disassembly.language = self.lang_analyzer.identify()
        self.disassembly.language_guess = self.lang_analyzer.getGuess()
        self.bitness = disassembly.binary_info.bitness
        self.locateCandidates()
        self.disassembly.identified_alignment = self.identified_alignment
        self._buildQueue()

    def _passesCodeFilter(self, addr, allow_function_interior=False):
        if addr is None:
            return False
        image = self._object_image
        if image is not None and not allow_function_interior and image.is_function_interior(addr):
            return False
        areas = self._code_areas
        if not areas:
            return True
        index = getattr(self, "_code_area_index", None)
        if index is None or index[0] is not areas:
            ordered = sorted((start, end) for start, end in areas)
            merged = [list(ordered[0])]
            for start, end in ordered[1:]:
                if start <= merged[-1][1]:
                    if end > merged[-1][1]:
                        merged[-1][1] = end
                else:
                    merged.append([start, end])
            starts = [start for start, _end in merged]
            self._code_area_index = (areas, starts, merged)
            index = self._code_area_index
        _areas, starts, merged = index
        pos = bisect.bisect_right(starts, addr) - 1
        return pos >= 0 and addr < merged[pos][1]

    def getBitMask(self):
        if self.bitness == 64:
            return 0xFFFFFFFFFFFFFFFF
        return 0xFFFFFFFF

    def setInitialCandidate(self, addr):
        if addr in self.candidates:
            self.candidates[addr].setInitialCandidate(True)

    def isFunctionCandidate(self, addr):
        return addr in self.candidates

    def getFunctionCandidate(self, addr):
        if addr in self.candidates:
            return self.candidates[addr]
        return None

    def getAbortedCandidates(self):
        aborted = []
        for addr, candidate in self.candidates.items():
            if candidate.analysis_aborted:
                aborted.append(addr)
        return aborted

    def updateAnalysisAborted(self, addr, reason):
        LOGGER.debug("function analysis of 0x%08x aborted: %s", addr, reason)
        if addr in self.candidates:
            self.candidates[addr].setAnalysisAborted(reason)

    def updateAnalysisFinished(self, addr):
        LOGGER.debug("function analysis of 0x%08x successfully completed.", addr)
        if addr in self.candidates:
            self.candidates[addr].setAnalysisCompleted()

    def updateCandidates(self, state):
        if self.config.HIGH_ACCURACY:
            conflicts = state.identifyCallConflicts(self._all_call_refs)
            if conflicts:
                dirty_candidates = []
                for candidate_addr, conflict in conflicts.items():
                    candidate = self.candidates[candidate_addr]
                    if candidate.removeCallRefs(conflict):
                        dirty_candidates.append(candidate)
                for candidate in dirty_candidates:
                    self.candidate_queue.update(candidate)

    def _addCappedCallRef(self, candidate, source_ref):
        """add an inbound call reference, honoring MAX_CALL_REFS_PER_CANDIDATE to bound set growth and rescoring."""
        cap = getattr(self.config, "MAX_CALL_REFS_PER_CANDIDATE", 0)
        if cap == 0 or len(candidate.call_ref_sources) < cap:
            return candidate.addCallRef(source_ref)
        return False

    def addCandidate(self, addr, is_gap=False, reference_source=None):
        if not self._passesCodeFilter(addr):
            return False
        is_new = self.ensureCandidate(addr)
        if addr not in self.candidates:
            return False
        candidate = self.candidates[addr]
        candidate.setIsGapCandidate(is_gap)
        score_changed = False
        if reference_source:
            # register in _all_call_refs as well so late references still
            # participate in HIGH_ACCURACY call-conflict resolution
            self._all_call_refs[reference_source] = addr
            score_changed = self._addCappedCallRef(candidate, reference_source)
        self.candidate_queue.add(candidate)
        if score_changed and not is_new:
            self.candidate_queue.update(candidate)

    def getNextFunctionStartCandidate(self):
        for candidate in self.candidate_queue:
            if not (candidate.isFinished() or candidate.getScore() == 0):
                if self.language_candidates_only and candidate.lang_spec is None:
                    continue
                if (
                    self.identified_alignment
                    and candidate.alignment < self.identified_alignment
                    and not candidate.is_exception_handler
                    and not candidate.call_ref_sources
                ):
                    # The floor is inferred from call-referenced candidates, so it only bounds
                    # a guess; an exception record is the image's own declaration, and so is a
                    # direct call to the address. The inference tolerates a twentieth of that
                    # population sitting off the alignment, so applying the floor to all of it
                    # discards exactly what the inference allowed for. Exempting symbols as
                    # well was measured to cost true positives -- do not widen this.
                    continue
                yield candidate

    def getFunctionStartCandidates(self):
        return self._candidate_offsets

    def updateFunctionGaps(self):
        if self.disassembly is None:
            return
        gaps = []
        prev_end = 0
        code_runs = codeRuns(self.disassembly.code_map)
        min_code = code_runs[0][0] if code_runs else self.getBitMask()
        max_code = code_runs[-1][1] - 1 if code_runs else 0
        # Raw memory dumps are loaded without section info, so self._code_areas is empty; fall back to
        # the full mapped image so the head (before the first instruction) and tail (after the last
        # instruction) still get gap-scanned. Without this, functions that lie entirely before the
        # first or after the last already-discovered instruction (e.g. trailing jmp/thunk tables) are
        # never reached by the gap pass.
        using_synthetic_area = not self._code_areas
        code_areas = self._code_areas or [
            [
                self.disassembly.binary_info.base_addr,
                self.disassembly.binary_info.base_addr + self.disassembly.binary_info.binary_size,
            ]
        ]
        for code_area in code_areas:
            if code_area[0] < min_code < code_area[1] and min_code != code_area[0]:
                gaps.append([code_area[0], min_code, min_code - code_area[0]])
            if code_area[0] < max_code < code_area[1] and max_code != code_area[1]:
                # For the synthetic full-image fallback (raw memory dumps with no section info),
                # the tail gap must start AFTER the last instruction's address, mirroring the
                # interior-hole branch's prev_end below. max_code is itself in code_map, so a
                # gap starting at max_code leaves the gap-pointer on a code_map address;
                # getNextGap()'s strict "gap[0] > gap_pointer" test then finds no further gap,
                # returns the end-of-image sentinel, and the scan terminates -- abandoning the whole tail
                # region unscanned. Section-derived code areas keep the legacy start (behavior-neutral).
                tail_start = max_code + 1 if using_synthetic_area else max_code
                gaps.append([tail_start, code_area[1], code_area[1] - tail_start])
        for code_run in code_runs:
            # a hole right behind a code byte at address 0 has never been listed here
            if prev_end > 1:
                gaps.append([prev_end, code_run[0], code_run[0] - prev_end + 1])
            prev_end = code_run[1]
        self.function_gaps = sorted(gaps)

    def _gapScanEnd(self):
        """The gap pointer that means no gap is left: the first address past the image.

        Not the address mask, which is past the image only while the image fits below it. For a
        32-bit image based at or above 4 GiB, or across it, the mask lies below the base or inside
        the image, and for one ending at 4 GiB it is the last byte, so a scan could run until the
        timeout without reaching the image end.
        """
        binary_info = self.disassembly.binary_info if self.disassembly is not None else None
        if binary_info is None:
            return self.getBitMask()
        return binary_info.base_addr + binary_info.binary_size

    def initGapSearch(self):
        if self.gap_pointer is None:
            LOGGER.debug("initGapSearch()")
            self.gap_pointer = self._gapScanEnd()
            self.updateFunctionGaps()
            if self.function_gaps:
                self.gap_pointer = self.function_gaps[0][0]
        LOGGER.debug("initGapSearch() gaps are:")
        for gap in self.function_gaps:
            LOGGER.debug("initGapSearch() 0x%08x - 0x%08x == %d", gap[0], gap[1], gap[2])
        return

    def getNextGap(self, dont_skip=False):
        next_gap = self._gapScanEnd()
        gap_index = bisect.bisect_right(
            self.function_gaps, self.gap_pointer if self.gap_pointer is not None else 0, key=lambda gap: gap[0]
        )
        if gap_index < len(self.function_gaps):
            next_gap = self.function_gaps[gap_index][0]
        elif self.gap_pointer is not None and self.disassembly is not None and self.disassembly.binary_info is not None:
            # no gap left: an address mask inside the image (32-bit image across 4 GiB) is offered once, while still
            # ahead of the gap pointer, so a failed gap candidate can recover the upper part without looping back.
            address_mask = self.getBitMask()
            if self.disassembly.binary_info.base_addr <= self.gap_pointer < address_mask < next_gap:
                next_gap = address_mask
        LOGGER.debug(
            "getNextGap(%s) for 0x%08x based on gap_map: 0x%08x",
            dont_skip,
            self.gap_pointer,
            next_gap,
        )
        # we potentially just disassembled a function and want to continue directly behind it in case we would otherwise miss more
        if (
            dont_skip
            and self.gap_pointer is not None
            and self.disassembly is not None
            and self.gap_pointer in self.disassembly.code_map
        ):
            function = self.disassembly.ins2fn[self.gap_pointer]
            next_gap = min(next_gap, self.disassembly.function_borders[function][1])
            LOGGER.debug(
                "getNextGap(%s) without skip => after checking versus code map: 0x%08x",
                dont_skip,
                next_gap,
            )
        elif dont_skip and self.gap_pointer is not None and self.disassembly is not None:
            # The branch above only fires for a candidate that became a function. One that did
            # not leaves gap_pointer outside code_map, so the scan resumes at the next entry of
            # the gap map -- snapshotted once in initGapSearch() and never refreshed -- which
            # abandons whatever is left of the gap this candidate was found in.
            resume = self._failedGapResumeTarget()
            if resume is not None:
                next_gap = min(next_gap, resume)
                LOGGER.debug(
                    "getNextGap(%s) => resuming inside the gap a failed candidate was in: 0x%08x",
                    dont_skip,
                    next_gap,
                )
        LOGGER.debug("getNextGap(%s) final gap_ptr: 0x%08x", dont_skip, next_gap)
        return next_gap

    def noteFailedGapCandidate(self, state, start_addr):
        """Called with the analysis state of a gap candidate that failed, before the next gap.

        A backend whose resume target depends on what the candidate decoded reads it here; the
        rest pay nothing for it.
        """

    def _failedGapResumeTarget(self):
        """Where to resume after a gap candidate failed to become a function, or None.

        None keeps the historical behaviour of abandoning the rest of the gap. A backend
        overrides this when it can name the next plausible entry cheaply; scanning byte by byte
        from the failed address instead costs an order of magnitude in runtime, because the
        candidates it then walks are mostly the interior of whatever the failed one was.
        """
        return None

    def nextGapCandidate(self, start_gap_pointer=None):
        """Architecture-specific gap scan; implemented per backend."""
        raise NotImplementedError

    def checkFunctionOverlap(self):
        if self.disassembly is None:
            return False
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
            if self.CANDIDATE_CLASS is None:
                return False
            self.candidates[addr] = self.CANDIDATE_CLASS(self.disassembly.binary_info, addr)
            return True
        return False

    def addGapCandidate(self, addr):
        if not self._passesCodeFilter(addr):
            return False
        self.ensureCandidate(addr)
        if addr in self.candidates:
            self.candidates[addr].setIsGapCandidate(True)

    def addTailcallCandidate(self, addr):
        if not self._passesCodeFilter(addr):
            return False
        self.ensureCandidate(addr)
        if addr in self.candidates:
            self.candidates[addr].setIsTailcallCandidate(True)

    def addReferenceCandidate(self, addr, source_ref):
        if not self._passesCodeFilter(addr):
            return False
        self.ensureCandidate(addr)
        if addr in self.candidates:
            self._all_call_refs[source_ref] = addr
        if addr in self.candidates:
            self._addCappedCallRef(self.candidates[addr], source_ref)

    def addLanguageSpecCandidate(self, addr, lang_spec):
        if not self._passesCodeFilter(addr):
            return False
        self.ensureCandidate(addr)
        if addr in self.candidates:
            self.candidates[addr].setLanguageSpec(lang_spec)

    def addPrologueCandidate(self, addr):
        if not self._passesCodeFilter(addr):
            return False
        return self.ensureCandidate(addr)

    def addSymbolCandidate(self, addr):
        if not self._passesCodeFilter(addr):
            return False
        self.ensureCandidate(addr)
        if addr in self.candidates:
            self.candidates[addr].setIsSymbol(True)
            self.candidates[addr].setInitialCandidate(True)

    def addExceptionCandidate(self, addr):
        if not self._passesCodeFilter(addr):
            return False
        self.ensureCandidate(addr)
        if addr in self.candidates:
            self.candidates[addr].setIsExceptionHandler(True)
            self.candidates[addr].setInitialCandidate(True)

    def _identifyAlignment(self):
        identified_alignment = 0
        if self.config.USE_ALIGNMENT:
            candidates_with_refs = [c for c in self.candidates.values() if len(c.call_ref_sources) > 1]
            num_candidates = len(candidates_with_refs)
            if num_candidates > 20:
                max_unaligned_16_budget = int(0.05 * num_candidates)
                max_unaligned_4_budget = int(0.05 * num_candidates)
                unaligned_16_count = 0
                unaligned_4_count = 0
                for candidate in candidates_with_refs:
                    if candidate.alignment != 16:
                        unaligned_16_count += 1
                    if candidate.alignment < 4:
                        unaligned_4_count += 1
                    if unaligned_16_count > max_unaligned_16_budget and unaligned_4_count > max_unaligned_4_budget:
                        break
                if unaligned_4_count <= max_unaligned_4_budget:
                    identified_alignment = 4
                if unaligned_16_count <= max_unaligned_16_budget:
                    identified_alignment = 16
        return identified_alignment

    def _candidateTimeoutTripped(self):
        """returns True once the wall-clock analysis timeout has been hit during candidate identification."""
        if self.disassembly is not None and self.disassembly.analysis_timeout:
            return True
        if self._cb_analysis_timeout is not None and self._cb_analysis_timeout():
            if self.disassembly is not None:
                self.disassembly.analysis_timeout = True
            return True
        return False

    def locateCandidates(self):
        """Architecture-specific candidate discovery; implemented per backend."""
        raise NotImplementedError

    def locateDeferredCandidates(self):
        """Deferred candidate sources that need the primary pass's results (e.g.
        code_map claims) before they can be filtered; yields addresses the engine
        analyzes between the primary pass and gap analysis. No sources here."""
        return ()

    def _executableRanges(self):
        """Ranges an FDE start has to fall inside to be a function start."""
        return self._code_areas

    def locateEhFrameCandidates(self):
        """ELF .eh_frame FDE starts (opt-in).

        Every FDE names a code range that unwinding treats as one routine, so an FDE
        start the primary pass left unclaimed is strong evidence of a missed function
        (e.g. a wrapper only reached through data). Runs after the primary pass so
        code_map claims can veto entries: an already-claimed start would split existing
        functions, which this pass must never do. Accepted starts get ordinary candidate
        bookkeeping - deliberately NOT the PE exception-candidate priority, since
        .eh_frame commonly also covers non-function ranges.
        """
        if not self.config.USE_ELF_EH_FRAME_CANDIDATES:
            return
        fde_starts = self._ehFrameFunctionStarts()
        if not fde_starts:
            return
        exec_ranges = self._executableRanges()

        def in_exec(addr):
            return not exec_ranges or any(start <= addr < end for start, end in exec_ranges)

        accepted = []
        for fde_start in sorted(fde_starts):
            if self._candidateTimeoutTripped():
                return
            if fde_start % self.CANDIDATE_ALIGNMENT != 0 or not in_exec(fde_start):
                continue
            if not self._passesCodeFilter(fde_start):
                continue
            if self.disassembly.isCode(fde_start):
                continue
            self.ensureCandidate(fde_start)
            # MAX_FUNCTION_CANDIDATES can reject the registration; never analyze
            # a start that was not actually recorded
            if fde_start in self.candidates:
                accepted.append(fde_start)
        # register ALL accepted starts as known function starts before analyzing
        # any of them: the branch classifier consults getFunctionStartCandidates()
        # during analysis, so an earlier deferred function could otherwise absorb
        # a later FDE start it branches or tailcalls into
        self._candidate_offsets.update(accepted)
        for fde_start in accepted:
            if self._candidateTimeoutTripped():
                return
            # re-checked per yield: an earlier deferred candidate's analysis may
            # still have claimed this start in the meantime (e.g. as a callee)
            if self.disassembly.isCode(fde_start):
                continue
            yield fde_start

    def locateLateCandidates(self):
        """Candidate sources that need a near-complete function set, not just the primary
        pass: they run after gap analysis and its drain. No sources here."""
        return ()

    def _machoActiveBinaryAndAdjustment(self):
        binary_info = self.disassembly.binary_info
        lief_binary = binary_info.getLiefBinary()
        if not isinstance(lief_binary, (lief.MachO.Binary, lief.MachO.FatBinary)):
            return None, 0
        macho = get_active_macho_binary(lief_binary, bitness=binary_info.bitness, architecture=binary_info.architecture)
        if macho is None or not isinstance(macho, lief.MachO.Binary):
            return None, 0
        adjustment = get_macho_address_adjustment(
            macho,
            base_addr=binary_info.base_addr,
            bitness=binary_info.bitness,
            architecture=binary_info.architecture,
        )
        return macho, adjustment

    def locateMachoFunctionStartCandidates(self):
        """Mach-O LC_FUNCTION_STARTS entries.

        The load command carries a delta-encoded list of every function start in the
        image, written by the linker and kept when the binary is stripped, so it is
        the Mach-O counterpart of the PE exception directory rather than of
        .eh_frame's unwind ranges. Runs deferred like the other metadata sources so a
        start the primary pass already claimed is left alone.

        lief accumulates the load command's deltas into offsets from the __TEXT
        segment's virtual address, not into virtual addresses, so each entry has to be
        rebased on that segment - which is also where a fat slice's own base comes from.
        """
        if not self.config.USE_MACHO_FUNCTION_STARTS:
            return
        macho, adjustment = self._machoActiveBinaryAndAdjustment()
        if macho is None:
            return
        function_starts = getattr(macho, "function_starts", None)
        if function_starts is None:
            return
        text_segment = next((segment for segment in macho.segments if segment.name == "__TEXT"), None)
        if text_segment is None:
            return
        image_base = text_segment.virtual_address + adjustment
        accepted = []
        for offset in sorted(set(function_starts.functions)):
            if self._candidateTimeoutTripped():
                return
            start = image_base + offset
            if start % self.CANDIDATE_ALIGNMENT != 0:
                continue
            if not self._passesCodeFilter(start) or not self.disassembly.isAddrWithinMemoryImage(start):
                continue
            if self.disassembly.isCode(start):
                continue
            self.ensureCandidate(start)
            if start in self.candidates:
                self.candidates[start].setIsSymbol(True)
                accepted.append(start)
        self._candidate_offsets.update(accepted)
        for start in accepted:
            if self._candidateTimeoutTripped():
                return
            if self.disassembly.isCode(start):
                continue
            yield start

    def declaredExceptionRangeContaining(self, addr):
        """The RUNTIME_FUNCTION extent `addr` sits inside without being an entry, or None.

        `(start, end, is_fragment)`. A primary record's own start is the function's entry, so
        only a strictly interior address answers; a fragment record describes part of some
        other function, so its first byte is interior too and answers as well.

        The extents come from whichever backend read the exception directory -- x64 reads an
        EndAddress field, ARM64 reconstructs the length from packed or .xdata unwind data --
        but what to do with a range once it is known does not differ between them.

        Extents are deliberately not merged. Functions are laid out end-to-start, so merging
        adjacent records would collapse the text section into a handful of spans in which
        every address but the first reads as interior.
        """
        if self._pdata_range_starts is None:
            self._pdata_ranges.sort()
            self._pdata_range_starts = [start for start, _, _ in self._pdata_ranges]
            # Sorting by start does not order the ends, so "the previous record ends before
            # `addr`" says nothing about the one before that. Two short records in front of
            # a long one would end the walk on top of the extent that actually covers the
            # address. The running maximum is what can be tested in one step: once no record
            # at or before this index reaches past `addr`, none of them contains it.
            highest = 0
            self._pdata_range_reach = []
            for _, end, _fragment in self._pdata_ranges:
                highest = max(highest, end)
                self._pdata_range_reach.append(highest)
        index = bisect.bisect_right(self._pdata_range_starts, addr) - 1
        while index >= 0 and self._pdata_range_reach[index] > addr:
            start, end, fragment = self._pdata_ranges[index]
            if addr < end and (start < addr or fragment):
                return start, end, fragment
            index -= 1
        return None

    def _ehFrameSection(self):
        """(virtual address, size) of the image's `.eh_frame` section, or None.

        ELF images carry one, and so do PE images built with DWARF unwinding (mingw-w64 i686,
        and the Rust and Go toolchains that link with it). On a PE the section address is
        relative to the image base.
        """
        lief_binary = self.disassembly.binary_info.getLiefBinary()
        if isinstance(lief_binary, lief.ELF.Binary):
            image_base = 0
        elif isinstance(lief_binary, lief.PE.Binary):
            image_base = self.disassembly.binary_info.base_addr
        else:
            return None
        # a PE section name is cut to eight bytes once the string table holding the long one is
        # stripped
        names = (".eh_frame", ".eh_fram") if isinstance(lief_binary, lief.PE.Binary) else (".eh_frame",)
        eh_frame = next((section for section in lief_binary.sections if section.name in names), None)
        if eh_frame is None or not eh_frame.virtual_address or not eh_frame.size:
            return None
        return image_base + eh_frame.virtual_address, eh_frame.size

    def ehFrameFdeRanges(self):
        """(start, end) for every FDE the image's own `.eh_frame` section declares.

        Only the section carries each record's length. `.eh_frame_hdr`'s search table names
        starts alone, so an image reduced to its segments has no ranges here and callers that
        need an extent are inert on it rather than wrong. Decoded once per binary because the
        section is walked record by record in Python.
        """
        if getattr(self, "_eh_frame_fde_ranges", None) is not None:
            return self._eh_frame_fde_ranges
        ranges = []
        binary_info = self.disassembly.binary_info
        eh_frame = self._ehFrameSection()
        if eh_frame is not None:
            eh_frame_va, eh_frame_size = eh_frame
            section_bytes = self.disassembly.getBytes(eh_frame_va, eh_frame_size)
            if section_bytes:
                pointer_size = 8 if binary_info.bitness == 64 else 4
                ranges = sorted(
                    (start, start + length)
                    for start, length in decodeEhFrameFdeRanges(
                        bytes(section_bytes), eh_frame_va, pointer_size=pointer_size
                    )
                    if length
                )
        self._eh_frame_fde_ranges = ranges
        self._eh_frame_fde_starts = [start for start, _ in ranges]
        return ranges

    def declaredLandingPads(self):
        """Every exception landing pad the image's own LSDAs declare.

        A landing pad is where the personality routine resumes, so it is interior to a function
        by construction and is never a function start. Under `-fcf-protection` each carries an
        `endbr64`, which is why a scan looking for entry shapes finds them at all. Decoded once
        per binary; an image with no `.eh_frame`, or none carrying an 'L' augmentation, declares
        none and every rule built on this is inert on it.
        """
        if getattr(self, "_declared_landing_pads", None) is not None:
            return self._declared_landing_pads
        pads = set()
        binary_info = self.disassembly.binary_info
        eh_frame = self._ehFrameSection()
        if eh_frame is not None:
            eh_frame_va, eh_frame_size = eh_frame
            section_bytes = self.disassembly.getBytes(eh_frame_va, eh_frame_size)
            if section_bytes:
                pointer_size = 8 if binary_info.bitness == 64 else 4
                pads = decodeEhFrameLandingPads(
                    bytes(section_bytes),
                    eh_frame_va,
                    lambda addr, length: bytes(self.disassembly.getBytes(addr, length) or b""),
                    pointer_size=pointer_size,
                )
        self._declared_landing_pads = pads
        return pads

    def isDeclaredLandingPad(self, addr):
        return addr in self.declaredLandingPads()

    #: sections an ELF names as a procedure linkage table, in the order a linker emits them
    PLT_SECTION_NAMES = (".plt", ".plt.sec", ".plt.got", ".iplt")

    def declaredPltRanges(self):
        """(start, end) for every section the image names as a procedure linkage table.

        The whole table sits under a single FDE, so any test that reads an unwind range as one
        function treats every stub after the first as interior to it. The section table is what
        says otherwise. An image reduced to its segments names no sections, so this is empty
        there and anything built on it is inert rather than wrong.
        """
        if getattr(self, "_plt_ranges", None) is not None:
            return self._plt_ranges
        ranges = []
        lief_binary = self.disassembly.binary_info.getLiefBinary()
        if isinstance(lief_binary, lief.ELF.Binary):
            for section in lief_binary.sections:
                if section.name in self.PLT_SECTION_NAMES and section.virtual_address and section.size:
                    ranges.append((section.virtual_address, section.virtual_address + section.size))
        self._plt_ranges = ranges
        return ranges

    def isInDeclaredPltSection(self, addr):
        return any(start <= addr < end for start, end in self.declaredPltRanges())

    def declaredLandingPadSkipTarget(self, addr):
        """Where a gap scan should resume after refusing the declared landing pad at `addr`.

        The end of the FDE that declares it, or None when the image declares no range around
        it. Everything between a landing pad and the end of its own function is that
        function's body, so resuming there skips interior addresses only. Resuming one
        instruction on instead lands inside the pad, and the scan books that in the pad's
        place -- a worse candidate than the one just refused, because it opens mid-body and
        its analysis runs on through whatever follows.
        """
        containing = self.declaredFdeRangeContaining(addr)
        return containing[1] if containing else None

    def declaredFdeRangeContaining(self, addr):
        """The declared FDE range `addr` falls inside, or None when it starts one or is outside.

        The unwinder's own record says an interior address belongs to the routine the range
        begins at, so it is not an entry. Ranges are deliberately not merged: consecutive
        functions are laid out end-to-start, and merging adjacent ones collapses the text
        section into a handful of spans where every address but the first looks interior.
        """
        ranges = self.ehFrameFdeRanges()
        starts = self._eh_frame_fde_starts
        index = bisect.bisect_right(starts, addr) - 1
        while index >= 0:
            start, end = ranges[index]
            if start < addr < end:
                return start, end
            # Ranges are sorted by start and a preceding one can still cover `addr` only while
            # its own end does; once one ends at or before it, no earlier one reaches further.
            if end <= addr and index and ranges[index - 1][1] <= addr:
                break
            index -= 1
        return None

    def _pdataInteriorRefusalEnabled(self):
        """Whether this backend's exception-directory interior rule is enabled.

        `_pdata_ranges` is filled by whichever backend read the directory, and the two that do
        answer to separate flags: the x64 and ARM64 PE rules are separate features with separate
        defaults. Naming either flag here would leave one architecture's rule answering to the
        other architecture's switch, so each backend says instead. Those two are also the only
        managers this engine builds today, so what is inherited here is the answer for one that
        carves no directory at all: off, there being no extents for the rule to read.
        """
        return False

    def declaredInteriorOwner(self, addr):
        """The recovered function whose declared range contains `addr`, or None.

        Either structure that declares one answers: an ELF's `.eh_frame` FDE ranges, or a PE
        exception directory's `RUNTIME_FUNCTION` extents.

        The same evidence the gap scan already refuses on, asked at the point a candidate from
        any source is about to be analysed rather than only where the gap pointer reaches. Both
        of that rule's guards apply unchanged. A PLT is exempt because the whole table sits
        under one FDE, so the range test reads every stub after the first as interior to the
        first. And the range's own start has to be a recovered function, because an FDE can
        begin in the alignment padding ahead of its function, which leaves the real entry a few
        bytes in interior to nothing.

        Both structures answer here, as they do in the gap scan, and they are format-disjoint:
        `_pdata_ranges` is only ever filled from a PE exception directory and the `.eh_frame`
        ranges decode nothing unless lief reports an ELF, so no address is arbitrated between
        them. Disjointness is load-bearing rather than merely tidy, unlike in the gap scan: a
        declared FDE range whose start was never recovered sets `owner` and then fails the
        recovered-owner test, so on an image carrying both structures the exception directory
        would never be asked about that address. A fragment record is not the shortcut it is in
        the gap scan: its own start is not the function that covers the address, so it fails the
        recovered-owner test below and declines, which is the conservative reading at a point
        where a better one is available.

        A third guard the gap scan does not need: the owner's own recovered extent has to
        surround the address. An FDE can reach past everything its function's control flow
        arrives at, and refusing an address out there discards bytes nothing else claims --
        along with any reference only those bytes carry, which costs real functions elsewhere.
        Inside the extent, the address is never one the owner decoded: a candidate landing on
        recovered code is refused a step earlier against a byte-level code map, and
        `function_borders` records only the extremes of that code, not its coverage. What
        reaches here sits in the holes -- alignment between blocks, an unreached tail, a data
        island -- so the exposure is a real entry with no FDE of its own in one of them, which
        loses whatever reference only its bytes carry. An entry that carries its own FDE is
        never interior to it, so the shape needs a routine covered by a neighbour's range, and
        nothing in the format forbids that; what bounds it is measurement rather than
        structure, no true positive lost across the ELF corpora this was measured over.
        """
        owner = None
        if self.config.USE_ELF_FDE_INTERIOR_GAPS and not self.isInDeclaredPltSection(addr):
            declared = self.declaredFdeRangeContaining(addr)
            if declared is not None:
                owner = declared[0]
        if owner is None and self._pdata_ranges and self._pdataInteriorRefusalEnabled():
            declared = self.declaredExceptionRangeContaining(addr)
            if declared is not None:
                owner = declared[0]
        if owner is None or owner not in self.disassembly.functions:
            return None
        borders = self.disassembly.function_borders.get(owner)
        if borders is None or not borders[0] <= addr < borders[1]:
            return None
        return owner

    def opensInsideDeclaredFdeRange(self, addr):
        """Whether `addr` falls inside a declared FDE range without being that range's start."""
        return self.declaredFdeRangeContaining(addr) is not None

    def _ehFrameFunctionStarts(self):
        binary_info = self.disassembly.binary_info
        pointer_size = 8 if binary_info.bitness == 64 else 4
        section_starts = {fde_range[0] for fde_range in self.ehFrameFdeRanges()}
        # The two sources are unioned rather than tried in order. A memory image keeps its
        # program headers but not its section table, so .eh_frame_hdr is the only route
        # there; and the section decoder skips records whose CIE it cannot read, so a
        # partial section result would otherwise hide the starts the search table still names.
        return section_starts | decodeEhFrameHdrStarts(self.disassembly, pointer_size=pointer_size)

    def _buildQueue(self):
        LOGGER.debug("Located %d function candidates", len(self.candidates))
        # increase lookup speed with static set
        self._candidate_offsets = {c.addr for c in self.candidates.values()}
        self.cached_candidates = list(self.candidates.values())
        if self.config.CANDIDATE_QUEUE == "BracketQueue":
            self.candidate_queue = BracketQueue(candidates=self.cached_candidates)
            LOGGER.debug("Using BracketQueue")
        else:
            self.candidate_queue = PriorityQueue(content=self.cached_candidates)
            LOGGER.debug("Using PriorityQueue")

    def locateSymbolCandidates(self):
        for symbol_addr in self.symbol_addresses:
            self.addSymbolCandidate(symbol_addr)

    def locateLangSpecCandidates(self):
        if self.lang_analyzer.checkGo():
            self.go_objects = self.lang_analyzer.getGoObjects()
            LOGGER.debug(
                "Programming language recognized as Go, adding function start addresses from PCLNTAB: %d",
                len(self.go_objects),
            )
            for add in self.go_objects:
                self.addLanguageSpecCandidate(add, "go")
        if self.lang_analyzer.checkDelphiKb():
            LOGGER.debug("File recognized as Delphi knowledge base")
            self.language_candidates_only = True
            self.delphi_kb_objects = self.lang_analyzer.getDelphiKbObjects()
            LOGGER.debug("Knowledge Base Objects parsed.")
            # apply relocations with imaginary base_addr at 0x400000 (provided by file loader)
            relocations = self.lang_analyzer.delphi_kb_resolver.getRelocations()
            image_base_as_bytes = struct.pack("<I", self.disassembly.binary_info.base_addr)
            LOGGER.debug("Iterating relocations.")
            binary_as_array = bytearray(self.disassembly.binary_info.binary)
            for relocation_offset in relocations:
                if not (relocation_offset > 0 and relocation_offset + 3 < len(binary_as_array)):
                    continue
                # don't relocate relative jumps/calls
                if self.disassembly.binary_info.binary[relocation_offset - 1] not in [
                    0xE8,
                    0xE9,
                ]:
                    binary_as_array[relocation_offset] = image_base_as_bytes[0]
                    binary_as_array[relocation_offset + 1] = image_base_as_bytes[1]
                    binary_as_array[relocation_offset + 2] = image_base_as_bytes[2]
                    binary_as_array[relocation_offset + 3] = image_base_as_bytes[3]
            self.disassembly.binary_info.binary = bytes(binary_as_array)
            LOGGER.debug("Adding function start addresses via parser: %d", len(self.delphi_kb_objects))
            for add in self.delphi_kb_objects:
                self.addLanguageSpecCandidate(add, "delphi_kb")
        elif self.lang_analyzer.checkDelphi():
            self._delphi_detected = True
            LOGGER.debug("Programming language recognized as Delphi, adding function start addresses from VMTs")
            delphi_objects = self.lang_analyzer.getDelphiObjects()
            LOGGER.debug("delphi candidates based on legacy VMT analysis: %d", len(delphi_objects))
            for obj in delphi_objects:
                self.addLanguageSpecCandidate(obj, "delphi")

            # Also extract symbols using DelphiReSym metadata parsing
            LOGGER.debug("Extracting Delphi symbols using DelphiReSym metadata parsing")
            delphi_resym_objects = self.lang_analyzer.getDelphiReSymObjects()
            LOGGER.debug("delphi candidates based on DelphiReSym analysis: %d", len(delphi_resym_objects))
            for obj in delphi_resym_objects:
                self.addLanguageSpecCandidate(obj, "delphi_resym")
