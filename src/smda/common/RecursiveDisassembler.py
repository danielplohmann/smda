#!/usr/bin/python

import datetime
import logging
import re
from bisect import bisect_right
from itertools import chain

from smda.common.analysis_budget import analysisTimeoutTripped
from smda.common.BinaryInfo import BinaryInfo
from smda.common.ExceptionHandling import reraise_non_operational_exception
from smda.common.labelprovider.DelphiKbSymbolProvider import DelphiKbSymbolProvider
from smda.common.labelprovider.DelphiPythiaProvider import DelphiPythiaProvider
from smda.common.labelprovider.DelphiReSymProvider import DelphiReSymProvider
from smda.common.labelprovider.ElfApiResolver import ElfApiResolver
from smda.common.labelprovider.ElfSymbolProvider import ElfSymbolProvider
from smda.common.labelprovider.GoLabelProvider import GoSymbolProvider
from smda.common.labelprovider.MachoSymbolProvider import MachoSymbolProvider
from smda.common.labelprovider.ObjectSymbolProvider import ObjectSymbolProvider
from smda.common.labelprovider.PdbSymbolProvider import PdbSymbolProvider
from smda.common.labelprovider.PeSymbolProvider import PeSymbolProvider
from smda.common.labelprovider.RustSymbolProvider import RustSymbolProvider
from smda.common.labelprovider.WinApiResolver import WinApiResolver
from smda.common.TailcallAnalyzer import TailcallAnalyzer
from smda.DisassemblyResult import _MISSING, _PAGE_BITS, _PAGE_MASK, CodeOwners, DisassemblyResult, rangeBooker

LOGGER = logging.getLogger(__name__)

# a leading sign is preserved so that negative displacements ("[rip - 0x20]") resolve correctly
_REFERENCED_ADDR_RE = re.compile(r"(?P<sign>[+-])?\s*0x(?P<value>[a-fA-F0-9]+)")
_TIMEOUT_POLL_BLOCKS = 256


def _replayDecoded(decoded, instruction):
    """The run of already decoded instructions from `instruction` on, as disasm_lite yields it."""
    while instruction is not None:
        yield instruction
        instruction = decoded.get(instruction[0] + instruction[1])


class RecursiveDisassembler:
    """Architecture-agnostic recursive CFG-recovery engine.

    Owns the recursive traversal, function-candidate orchestration, gap/tailcall
    passes and label/symbol resolution. All architecture-specific behaviour
    (capstone setup, instruction classification, candidate manager, analysis
    state, jump-table / indirect-call analyzers, TF-IDF) is provided by an
    injected :class:`~smda.common.arch.ArchBackend.ArchBackend`.
    """

    decode_window_size = None

    def __init__(self, config, backend, forced_bitness=None):
        self.config = config
        self.backend = backend
        self._forced_bitness = forced_bitness
        self.capstone = None
        self._lite_capstone = None
        self._tfidf = None
        self.binary_info = None
        self.label_providers = []
        self.api_providers = []
        self.symbol_providers = []
        self.active_api_providers = []
        self.active_symbol_providers = []
        self._pdb_info = None
        self._addLabelProviders()
        self.fc_manager = None
        self.tailcall_analyzer = None
        self.indcall_analyzer = None
        self.jumptable_analyzer = None
        self.disassembly = DisassemblyResult()
        self.disassembly.smda_version = config.VERSION
        self.disassembly.setConfidenceThreshold(config.CONFIDENCE_THRESHOLD)
        self._symbol_cache = {}
        self._api_cache = {}
        self._stored_pointers = None
        self._cb_analysis_timeout = None

    def _addLabelProviders(self):
        self._registerLabelProvider(ObjectSymbolProvider(self.config))
        self._registerLabelProvider(WinApiResolver(self.config))
        self._registerLabelProvider(ElfApiResolver(self.config))
        # Language-specific symbol providers (checked first for proper demangling)
        self._registerLabelProvider(RustSymbolProvider(self.config))
        self._registerLabelProvider(GoSymbolProvider(self.config))
        self._registerLabelProvider(DelphiKbSymbolProvider(self.config))
        self._registerLabelProvider(DelphiReSymProvider(self.config))
        self._registerLabelProvider(DelphiPythiaProvider(self.config))
        self._registerLabelProvider(PdbSymbolProvider(self.config))
        # Generic binary format providers (fallback)
        self._registerLabelProvider(ElfSymbolProvider(self.config))
        self._registerLabelProvider(PeSymbolProvider(self.config))
        self._registerLabelProvider(MachoSymbolProvider(self.config))

    def _registerLabelProvider(self, provider):
        self.label_providers.append(provider)
        if provider.isApiProvider():
            self.api_providers.append(provider)
        if provider.isSymbolProvider():
            self.symbol_providers.append(provider)

    def _runLabelProviderUpdate(self, binary_info, pdb_only=False):
        for provider in self.label_providers:
            if pdb_only and not isinstance(provider, PdbSymbolProvider):
                continue
            try:
                provider.update(binary_info)
            except Exception as exc:
                reraise_non_operational_exception(exc)
                LOGGER.error("Label provider %s failed to update: %r", provider.__class__.__name__, exc)

    def _updateLabelProviders(self, binary_info):
        self._runLabelProviderUpdate(binary_info)
        # a provider clears its symbol map at the top of update(), so a PDB supplied before
        # analysis would be wiped by this pass; re-apply it afterwards instead
        pdb_info = getattr(self, "_pdb_info", None)
        if pdb_info is not None:
            self._runLabelProviderUpdate(pdb_info, pdb_only=True)
        self.active_api_providers = [p for p in self.api_providers if p.is_active()]
        self.active_symbol_providers = [p for p in self.symbol_providers if p.is_active()]

    def addPdbFile(self, binary_info, pdb_path):
        LOGGER.debug("adding PDB file: %s", pdb_path)
        if pdb_path and binary_info.base_addr:
            pdb_info = BinaryInfo(b"")
            pdb_info.file_path = pdb_path
            pdb_info.base_addr = binary_info.base_addr
            self._pdb_info = pdb_info
            self._runLabelProviderUpdate(pdb_info, pdb_only=True)
            self.active_api_providers = [p for p in self.api_providers if p.is_active()]
            self.active_symbol_providers = [p for p in self.symbol_providers if p.is_active()]

    def resolveApi(self, to_address, api_address):
        if not hasattr(self, "_api_cache"):
            self._api_cache = {}
        cache_key = (to_address, api_address)
        if cache_key in self._api_cache:
            return self._api_cache[cache_key]
        active_providers = getattr(self, "active_api_providers", self.api_providers)
        for provider in active_providers:
            dll, api = provider.getApi(to_address, api_address)
            if dll or api:
                self._api_cache[cache_key] = (dll, api)
                return (dll, api)

        self._api_cache[cache_key] = ("", "")
        return ("", "")

    def resolveSymbol(self, address):
        if not hasattr(self, "_symbol_cache"):
            self._symbol_cache = {}
        if address in self._symbol_cache:
            return self._symbol_cache[address]
        active_providers = getattr(self, "active_symbol_providers", self.symbol_providers)
        for provider in active_providers:
            result = provider.getSymbol(address)
            if result:
                self._symbol_cache[address] = result
                return result
        self._symbol_cache[address] = ""
        return ""

    def getSymbolCandidates(self):
        symbol_offsets = set()
        active_providers = getattr(self, "active_symbol_providers", self.symbol_providers)
        for provider in active_providers:
            function_symbols = provider.getFunctionSymbols()
            symbol_offsets.update(function_symbols)
        return list(symbol_offsets)

    def getBitMask(self):
        binary_info = self.disassembly.binary_info
        if binary_info is not None and binary_info.bitness == 64:
            return 0xFFFFFFFFFFFFFFFF
        return 0xFFFFFFFF

    def getReferencedAddr(self, op_str):
        if "0x" not in op_str:
            return 0
        if op_str.startswith("0x"):
            try:
                return int(op_str, 16)
            except ValueError:
                pass
        # preserve a leading sign so that negative displacements (e.g. "qword ptr [rip - 0x20]")
        # resolve to the correct address instead of being treated as positive
        referenced_addr = _REFERENCED_ADDR_RE.search(op_str)
        if referenced_addr:
            value = int(referenced_addr.group("value"), 16)
            return -value if referenced_addr.group("sign") == "-" else value
        return 0

    def _handleCallTarget(self, state, from_addr, to_addr):
        # explicit None check: address 0 is valid in base-0 buffers
        if to_addr is not None and self.disassembly.isAddrWithinMemoryImage(to_addr):
            state.addCodeRef(from_addr, to_addr)
        if state.start_addr == to_addr:
            state.setRecursion(True)

    def _handleApiTarget(self, from_addr, to_addr, dereferenced, slot=None):
        if to_addr:
            # identify API calls on the fly
            dll, api = self.resolveApi(to_addr, dereferenced)
            if dll or api:
                self._updateApiInformation(from_addr, dereferenced, dll, api)
                if slot is not None:
                    self.disassembly.addImportSlot(slot, dll, api)
                return (dll, api)
            elif not self.disassembly.isAddrWithinMemoryImage(to_addr):
                LOGGER.debug("potentially uncovered DLL address: 0x%08x", to_addr)

    def _updateApiInformation(self, from_addr, to_addr, dll, api):
        self.disassembly.addApiReference(to_addr, from_addr, dll, api)

    def getDisasmWindowBuffer(self, addr, size=None):
        binary_info = self.disassembly.binary_info
        if binary_info is None:
            return b""
        relative_start = addr - binary_info.base_addr
        if relative_start < 0 or relative_start >= len(binary_info.binary):
            return b""
        window_size = self.backend.max_instruction_size if size is None else size
        relative_end = relative_start + window_size
        return binary_info.binary[relative_start:relative_end]

    def _revertGapFunction(self, colliding_addr, current_start_addr):
        """When a tailcall-discovered candidate's analysis reaches bytes already
        claimed by a gap function, the gap function is almost certainly part of
        the candidate's body (the gap scan over-eagerly claimed the fall-through
        before the tailcall candidate was known). Revert the gap function so the
        current analysis can absorb its bytes as ordinary blocks.

        That premise does not hold for a gap function whose entry carries an indirect-branch
        landing pad: the scan did not guess such a start, the image declared it as somewhere an
        indirect branch may land, so reverting it for a candidate found inside its body would
        demote a declared entry in favour of an address carrying no such marker.
        Nor does it hold for a gap function entered ahead of the candidate: it only branches
        into the candidate's body, a second entry sharing its tail.

        Returns True if a gap function was reverted.
        """
        owner_fn = self.disassembly.ins2fn.get(colliding_addr)
        if owner_fn is None or owner_fn == current_start_addr:
            return False
        candidate = self.fc_manager.candidates.get(owner_fn)
        if candidate is None or not candidate.is_gap_candidate:
            return False
        if candidate.isLandingPadEntry() or candidate.is_symbol:
            # a start the image declares (a symbol, LC_FUNCTION_STARTS) is not a guess either
            return False
        if owner_fn not in self.disassembly.functions:
            return False
        if owner_fn < current_start_addr:
            # entered ahead of the candidate, whose own entry it did not claim (or the candidate
            # would not be analyzed): a separate entry that jumps into the candidate's body, a
            # shared tail, not a guessed fall-through
            return False
        self._revertStoredFunction(owner_fn)
        self.fc_manager.updateAnalysisAborted(
            owner_fn, f"Reverted: absorbed by tailcall candidate 0x{current_start_addr:08x}"
        )
        LOGGER.debug(
            "Reverted gap function 0x%08x (absorbed by tailcall candidate 0x%08x)",
            owner_fn,
            current_start_addr,
        )
        return True

    def _revertStoredFunction(self, function_addr, with_refs=False):
        owner_state = self.backend.createAnalysisState(function_addr, self.disassembly)
        # Rebuild a minimal state from the disassembly's stored instructions
        # so revertAnalysis can undo code_map/ins2fn/function_borders entries.
        owner_state.instructions = [
            instruction for block in self.disassembly.functions[function_addr] for instruction in block
        ]
        owner_state.code_refs = set()
        owner_state.data_refs = set()
        if with_refs:
            # the refs leave with the code: whoever decodes it next books them again
            code_refs_from = self.disassembly.code_refs_from
            data_refs_from = self.disassembly.data_refs_from
            for instruction in owner_state.instructions:
                for addr_to in code_refs_from.get(instruction[0], ()):
                    owner_state.code_refs_from.setdefault(instruction[0], set()).add(addr_to)
                for addr_to in data_refs_from.get(instruction[0], ()):
                    owner_state.data_refs.add((instruction[0], addr_to))
        owner_state.revertAnalysis()

    def _revertRefutedCallFunctions(self, candidates):
        """Undo functions whose only evidence, e8 bytes, turned out to lie inside instructions of
        code decoded after them. The candidate order can analyze such a start before the code
        that refutes it, and the function then sits on bytes the gap pass would decode properly
        (often in the middle of the real function's instructions)."""
        code_refs_to = self.disassembly.code_refs_to
        ins2fn = self.disassembly.ins2fn
        for candidate in candidates:
            function_addr = candidate.addr
            if function_addr not in self.disassembly.functions or candidate.call_ref_sources:
                continue
            if candidate.is_gap_candidate:
                # the gap pass opened it, and has moved past its bytes
                continue
            if not self.fc_manager.isRefutedCallCandidate(candidate):
                continue
            # a jump from another function names it as a branch target of that function, which
            # then decodes it as its own block once analyzed again; a call keeps it
            jumpers = set()
            for source in code_refs_to.get(function_addr, ()):
                owner = ins2fn.get(source, function_addr)
                if owner == function_addr:
                    continue
                instruction = self.disassembly.instructions.get(source)
                if instruction is None or not instruction[0].startswith("j"):
                    jumpers = None
                    break
                jumpers.add(owner)
            if jumpers is None or len(jumpers) > 1:
                continue
            # a function whose branches ran into this one's blocks stopped there; it gets them
            # back once analyzed again
            for block in self.disassembly.functions[function_addr]:
                for instruction in block:
                    for source in code_refs_to.get(instruction[0], ()):
                        owner = ins2fn.get(source, function_addr)
                        if (
                            owner != function_addr
                            and source in self.disassembly.instructions
                            and self.disassembly.instructions[source][0].startswith("j")
                        ):
                            jumpers.add(owner)
            self._revertStoredFunction(function_addr, with_refs=True)
            self.tailcall_analyzer.discardFunction(function_addr)
            self.fc_manager.updateAnalysisAborted(function_addr, "Reverted: its call evidence was refuted.")
            for owner in sorted(jumpers):
                if owner not in self.disassembly.functions:
                    continue
                self._revertStoredFunction(owner, with_refs=True)
                self.tailcall_analyzer.discardFunction(owner)
                owner_candidate = self.fc_manager.candidates.get(owner)
                self.analyzeFunction(owner, as_gap=bool(owner_candidate and owner_candidate.is_gap_candidate))

    def _isLocalCallFunclet(self, addr, state, as_gap=False):
        """Whether the function at `addr`, which the code being analyzed runs into, is a block
        of it: one it also calls (MSVC calls a `__finally` block from inside the function that
        holds it), or one only undecoded e8 bytes name. Nothing but those calls says a
        function starts there."""
        candidate = self.fc_manager.candidates.get(addr)
        if candidate is None or not candidate.call_ref_sources:
            return False
        if candidate.is_symbol or candidate.is_exception_handler or candidate.lang_spec is not None:
            return False
        if candidate.is_stub or candidate.is_tailcall or candidate.is_loader_entry or candidate.isLandingPadEntry():
            return False
        if all(source in state.instruction_start_bytes for source in candidate.call_ref_sources):
            return True
        if as_gap and not all(state.start_addr < source < addr for source in candidate.call_ref_sources):
            # a gap start is a guess itself: running into a function some e8 bytes further on
            # name says nothing against that function. Bytes inside the guess's own stretch,
            # ahead of the function, are a misread part of the same code
            return False
        # or no decoded call names it, only e8 bytes nothing decoded as an instruction, and
        # it does not open like a function either
        instructions = self.disassembly.instructions
        return not candidate.found_by_prologue and not any(
            source in instructions or source in state.instruction_start_bytes for source in candidate.call_ref_sources
        )

    def absorbFunction(self, function_addr, state):
        """Undo a function so the one being analyzed decodes its blocks as its own.

        For a function that turns out to be the body of another one: a prologue-shaped block
        behind an early return that won the candidate order against the function it belongs to.
        Its analysis state also leaves the tailcall pass, which would otherwise revert it again
        and take the addresses away from the function that now owns them. If the function being
        analyzed does not finish, the undone one is analyzed again on its own.

        A gap function is left alone: the gap pass runs after the candidate order, so its
        functions (thunk tables, code no reference reached) did not win against anything.

        Returns True if the function was undone.
        """
        if function_addr == state.start_addr or function_addr not in self.disassembly.functions:
            return False
        candidate = self.fc_manager.candidates.get(function_addr)
        if candidate is None or candidate.is_gap_candidate:
            return False
        self._revertStoredFunction(function_addr, with_refs=True)
        self.tailcall_analyzer.discardFunction(function_addr)
        self.fc_manager.updateAnalysisAborted(function_addr, f"Reverted: body of function 0x{state.start_addr:08x}")
        state.absorbed_functions.append(function_addr)
        LOGGER.debug("Reverted function 0x%08x (body of 0x%08x)", function_addr, state.start_addr)
        return True

    def _restoreAbsorbedFunctions(self, absorbed_functions):
        """Analyze again the functions an analysis undid and then did not keep."""
        for function_addr in absorbed_functions:
            if function_addr in self.disassembly.ins2fn:
                continue
            candidate = self.fc_manager.candidates.get(function_addr)
            if candidate is not None:
                candidate.analysis_aborted = False
                candidate.abortion_reason = ""
            self.analyzeFunction(function_addr)

    def _restoreRevertedGapFunctions(self, gap_functions):
        """Analyze again the gap functions a discarded pass reverted and the pass after it left alone.

        A pass that decodes through a switch table can run on into a gap function and revert it.
        The pass repeated with the table known stops in front of the table, so a reverted gap
        function it did not reach would otherwise be lost.
        """
        for gap_function in gap_functions:
            if gap_function in self.disassembly.ins2fn:
                continue
            candidate = self.fc_manager.candidates.get(gap_function)
            if candidate is not None:
                candidate.analysis_aborted = False
                candidate.abortion_reason = ""
            self.analyzeFunction(gap_function, as_gap=True)
            if gap_function not in self.disassembly.functions:
                self.fc_manager.updateAnalysisAborted(gap_function, "Gap candidate did not fulfil function criteria.")

    def analyzeFunction(self, start_addr, as_gap=False, known_table_bytes=None):
        LOGGER.debug("analyzeFunction() starting analysis of candidate @0x%08x", start_addr)
        binary_info = self.disassembly.binary_info
        if binary_info is None:
            return None
        self.tailcall_analyzer.initFunction()
        # analyzeBuffer() takes these out when it is done; a function analyzed on its own needs them
        if self.indcall_analyzer is None:
            self.indcall_analyzer = self.backend.createIndirectCallAnalyzer(self)
        if self.jumptable_analyzer is None:
            self.jumptable_analyzer = self.backend.createJumpTableAnalyzer(self)
        i = None
        state = self.backend.createAnalysisState(start_addr, self.disassembly)
        if known_table_bytes:
            state.data_bytes.update(known_table_bytes)
            state.table_bytes.update(known_table_bytes)
        if state.isProcessedFunction():
            self.fc_manager.updateAnalysisAborted(
                start_addr,
                f"collision with existing code of function 0x{self.disassembly.ins2fn[start_addr]:08x}",
            )
            # return the (empty) state, not a bare list, so every caller path can safely call
            # state.getBlocks(); this collision path is unreachable from the gap pass today, so
            # the change is behavior-neutral (output stays byte-for-byte identical).
            return state
        declared_owner = self.fc_manager.declaredInteriorOwner(start_addr)
        if declared_owner is None:
            declared_owner = self.fc_manager.declaredRoutineInterior(start_addr)
        if declared_owner is not None:
            self.fc_manager.updateAnalysisAborted(
                start_addr,
                f"inside the declared range of function 0x{declared_owner:08x}",
            )
            return state
        # in capstone, disassembly is more expensive than calling the function, so we decode a window of several
        # instructions per call. disasm_lite() also provides faster disassembly than disasm(), so we work with tuples.
        decode_window_size = self.decode_window_size or self.backend.max_instruction_size * 2
        # an object's symbol table sizes its functions: falling through the declared end means
        # the last instruction was a call that does not return, not that the padding is code
        object_image = getattr(binary_info, "object_image", None)
        declared_size = object_image.function_sizes.get(start_addr, 0) if object_image is not None else 0
        declared_end = start_addr + declared_size if declared_size else None
        for landing_pad in self.fc_manager.declaredLandingPadsOf(start_addr):
            state.addUnreferencedBlock(landing_pad)
        # a split-off part (gcc's `.cold`) carries pads of its own, taken in with the part
        fragment_pads = self.fc_manager.fragmentLandingPads()
        blocks_processed = 0
        reverted_gap_functions = []
        # a window decodes past the end of most blocks, and the block that starts right there is
        # usually queued; its instructions are already decoded, so the window is kept to be
        # continued instead of decoding the same bytes again
        open_windows = {} if self.backend.resumes_decode_windows else None
        window_guard = self.backend.decodeWindowGuard(self)
        lite_capstone = self._lite_capstone if self._lite_capstone is not None else self.capstone
        decoded_instructions = self.backend.decodedInstructions
        decoded = None
        while state.hasUnprocessedBlocks() or self.backend.resumeAnalysis(self, state):
            blocks_processed += 1
            if blocks_processed % _TIMEOUT_POLL_BLOCKS == 0 and self._analysisTimeoutTripped():
                break
            debug_logging = LOGGER.isEnabledFor(logging.DEBUG)
            if debug_logging:
                LOGGER.debug(
                    "  current block queue: %s",
                    ", ".join([f"0x{addr:x}" for addr in state.block_queue]),
                )
            state.chooseNextBlock()
            if fragment_pads and state.block_start in fragment_pads and state.block_start != start_addr:
                for landing_pad in fragment_pads[state.block_start]:
                    state.addUnreferencedBlock(landing_pad)
            if debug_logging:
                LOGGER.debug("  analyzeFunction() now processing block @0x%08x", state.block_start)
            cache = open_windows.pop(state.block_start, None) if open_windows else None
            if cache is not None and window_guard is not None and not window_guard.resumeWindow(state.block_start):
                cache = None
            # a guarded decoder is told when a block outruns the window it took over
            continues_guarded = cache is not None and window_guard is not None
            if cache is None:
                if decoded is None:
                    decoded = decoded_instructions(self)
                first_decoded = decoded.get(state.block_start) if decoded is not None else None
                if first_decoded is not None:
                    cache = _replayDecoded(decoded, first_decoded)
            if cache is None:
                cache = iter(
                    lite_capstone.disasm_lite(
                        self.getDisasmWindowBuffer(state.block_start, size=decode_window_size),
                        state.block_start,
                    )
                )
            cache_pos = 0
            previous_i = None
            last_decoded = None
            # per-instruction locals: the maps are only ever mutated in place during
            # analysis, so aliasing them here stays identity-safe through the whole loop
            code_map = self.disassembly.code_map
            # CodeOwners membership read off its pages right here: a method call per
            # instruction costs more than the lookup
            code_pages = code_map._pages if code_map.__class__ is CodeOwners else None
            data_map = self.disassembly.data_map
            ins2fn = self.disassembly.ins2fn
            operand_strings = self.disassembly.operand_strings
            raw_binary = binary_info.binary
            base_addr = binary_info.base_addr
            analyze_instruction = self.backend.analyzeInstruction
            zero_is_suspicious = self.backend.zero_is_suspicious
            add_instruction = state.addInstruction
            processed_bytes = state.processed_bytes
            table_bytes = state.table_bytes
            while True:
                for i in cache:
                    last_decoded = i
                    i_address, i_size, i_mnemonic, i_op_str = i
                    # a table this function reads (a switch's jump table) is not code, however
                    # its bytes decode: the block ran into it past a call that does not return
                    if (table_bytes and not table_bytes.isdisjoint(range(i_address, i_address + i_size))) or (
                        i_address == declared_end and previous_i is not None
                    ):
                        if previous_i is not None and previous_i[0] + previous_i[1] == i_address:
                            state.removeCodeRef(previous_i[0], i_address)
                        state.setBlockEndingInstruction(True)
                        state.endBlock()
                        state.setSanelyEnding(True)
                        break

                    # equal operand strings become one object: about three in four repeat
                    i_op_str = i_op_str.strip()
                    i_op_str = operand_strings.setdefault(i_op_str, i_op_str)
                    i_relative_address = i_address - base_addr
                    i_bytes = raw_binary[i_relative_address : i_relative_address + i_size]
                    if debug_logging:
                        LOGGER.debug(
                            "  analyzeFunction() now processing instruction @0x%08x: %s",
                            i_address,
                            i_mnemonic + " " + i_op_str,
                        )
                    cache_pos += i_size
                    state.is_next_instruction_reachable = True
                    # count "suspicious" all-zero instructions (e.g. x86 `00 00`,
                    # AArch64 `udf #0`) that indicate non-function code. Testing for an
                    # all-zero decoded instruction is architecture-independent; a
                    # fixed-width constant would never match wider fixed-width ISAs.
                    if i_bytes and not i_bytes[0] and not any(i_bytes) and zero_is_suspicious:
                        if (
                            previous_i is not None
                            and previous_i[2] == "call"
                            and previous_i[0] + previous_i[1] == i_address
                            # a call into the zeros themselves is a dword of data decoded as code
                            and not (previous_i[3].startswith("0x") and 0 <= int(previous_i[3], 16) - i_address < 16)
                        ):
                            # zeros right behind a call: the callee does not return, and the
                            # bytes are what follows the function (Zig debug builds)
                            state.removeCodeRef(previous_i[0], i_address)
                            state.setBlockEndingInstruction(True)
                            state.endBlock()
                            state.setSanelyEnding(True)
                            break
                        state.suspicious_ins_count += 1
                        LOGGER.debug(
                            "    analyzeFunction() found suspicious function @0x%08x",
                            i_address,
                        )
                        if state.suspicious_ins_count > 1:
                            self.fc_manager.updateAnalysisAborted(
                                start_addr,
                                f"too many suspicious instructions @0x{i_address:08x}",
                            )
                            self._restoreAbsorbedFunctions(state.absorbed_functions)
                            return state
                    # delegate architecture-specific control-flow analysis to the backend;
                    # a True return means: cut the block here without booking this instruction
                    if analyze_instruction(self, i, state, previous_i, start_addr):
                        break
                    previous_i = i
                    if code_pages is not None:
                        code_page = code_pages.get(i_address >> _PAGE_BITS)
                        in_code = code_page is not None and code_page[i_address & _PAGE_MASK] is not _MISSING
                    else:
                        in_code = i_address in code_map
                    if not in_code and i_address not in data_map and i_address not in processed_bytes:
                        if debug_logging:
                            LOGGER.debug(
                                "  analyzeFunction() booked instruction @0x%08x: %s for processed state",
                                i_address,
                                i_mnemonic + " " + i_op_str,
                            )
                        add_instruction(i_address, i_size, i_mnemonic, i_op_str, i_bytes)
                    elif in_code:
                        if debug_logging:
                            LOGGER.debug(
                                "  analyzeFunction() was already present?! instruction @0x%08x: %s (function: 0x%08x)",
                                i_address,
                                i_mnemonic + " " + i_op_str,
                                ins2fn[i_address],
                            )
                        # If the collision is with a gap function, revert it and
                        # book this instruction so the current function absorbs it.
                        # Only apply during the tailcall re-drain (as_gap=False),
                        # not during the gap pass itself — gap candidates are
                        # expected to have independent analysis there.
                        gap_owner = ins2fn.get(i_address)
                        if not as_gap and self._revertGapFunction(i_address, start_addr):
                            reverted_gap_functions.append(gap_owner)
                            add_instruction(i_address, i_size, i_mnemonic, i_op_str, i_bytes)
                        elif (
                            i_address != state.block_start
                            and self._isLocalCallFunclet(i_address, state, as_gap)
                            and self.absorbFunction(i_address, state)
                        ):
                            add_instruction(i_address, i_size, i_mnemonic, i_op_str, i_bytes)
                        else:
                            state.setBlockEndingInstruction(True)
                            state.addCollision(i_address)
                    else:
                        LOGGER.debug("  analyzeFunction() was already present in local function.")
                        state.setBlockEndingInstruction(True)
                    if state.is_block_ending_instruction:
                        state.endBlock()
                        break
                else:
                    # if the inner loop did not break, we need to refill the cache in order to finish the block-analysis
                    first_of_refill = None
                    if continues_guarded:
                        continues_guarded = False
                        cache = window_guard.restOfWindow(
                            self.getDisasmWindowBuffer(state.block_start, size=decode_window_size),
                            state.block_start,
                            state.block_start + cache_pos,
                        )
                        if cache is not None:
                            first_of_refill = next(cache, None)
                    if first_of_refill is None:
                        cache = lite_capstone.disasm_lite(
                            self.getDisasmWindowBuffer(state.block_start + cache_pos, size=decode_window_size),
                            state.block_start + cache_pos,
                        )
                        # a generator is always truthy, so emptiness has to be probed by consuming
                        first_of_refill = next(cache, None)
                        if first_of_refill is None:
                            break
                    cache = chain((first_of_refill,), cache)
                    continue
                # if the inner loop did break, the cache didn't run empty and thus block-analysis is finished
                if (
                    open_windows is not None
                    and last_decoded is not None
                    and (window_guard is None or window_guard.canKeepWindow())
                ):
                    open_windows[last_decoded[0] + last_decoded[1]] = cache
                break
            if not state.is_block_ending_instruction:
                if i is not None:
                    i_address, i_size, i_mnemonic, i_op_str = i
                    LOGGER.debug(
                        "No block submitted, last instruction: 0x%08x -> 0x%08x %s || %s",
                        start_addr,
                        i_address,
                        i_mnemonic + " " + i_op_str,
                        self.fc_manager.getFunctionCandidate(start_addr),
                    )
                else:
                    LOGGER.debug(
                        "No block submitted with no ins, last instruction: 0x%08x || %s",
                        start_addr,
                        self.fc_manager.getFunctionCandidate(start_addr),
                    )
        if known_table_bytes is None and not state.table_bytes.isdisjoint(state.processed_bytes):
            # blocks are taken last-in first-out, so a path that runs into a table can be decoded
            # before the dispatch that reads the table is; once more, with the tables known
            absorbed_functions = state.absorbed_functions
            state = self.analyzeFunction(start_addr, as_gap, known_table_bytes=state.table_bytes)
            self._restoreRevertedGapFunctions(reverted_gap_functions)
            self._restoreAbsorbedFunctions(absorbed_functions)
            return state
        state.label = self.resolveSymbol(state.start_addr)
        analysis_result = state.finalizeAnalysis(as_gap)
        if analysis_result:
            if self.config.RESOLVE_REGISTER_CALLS:
                self.indcall_analyzer.resolveRegisterCalls(state)
            # only the intel backend fills call_memreg_ins, so the non-empty check also
            # keeps this off analyzers that have no such pass
            if self.config.RESOLVE_COMPUTED_IMPORT_SLOTS and state.call_memreg_ins:
                self.indcall_analyzer.resolveComputedImportSlots(state)
            if self.config.RECORD_IMPORT_SLOT_LOADS:
                self.backend.recordImportSlotLoads(self, state)
            state.dropAnalysisCaches()
            # finalizeFunction is the only place that flushes TailcallAnalyzer's per-function
            # jumps into its cross-function state, and initFunction() clears them at the start
            # of every function - so gating it on RESOLVE_REGISTER_CALLS made RESOLVE_TAILCALLS
            # a silent no-op whenever register-call resolution was off (the third pass then
            # iterated empty structures and recovered nothing). The two flags are documented as
            # independent; the accumulated state has no consumer other than resolveTailcalls.
            if self.config.RESOLVE_TAILCALLS:
                self.tailcall_analyzer.finalizeFunction(state)
        # also when the function finished without reaching an absorbed body (a timeout right
        # after the absorb); _restoreAbsorbedFunctions skips whatever is owned
        self._restoreAbsorbedFunctions(state.absorbed_functions)
        self.fc_manager.updateAnalysisFinished(start_addr)
        self._revertRefutedCallFunctions(self.fc_manager.updateCandidates(state))
        return state

    def _deadCodeIslandEnd(self, addr):
        """Where unreferenced code ends that a function runs up to and continues after, or None.

        The instruction ending right at `addr` belongs to a function that also owns code within
        the next 4 KiB: the bytes are a stretch inside that function nothing branches to (code
        after a trap that only a debugger or the runtime resumes, an unreferenced landing pad),
        not the entry of another function.
        """
        ins2fn = self.disassembly.ins2fn
        if (addr - 1) not in ins2fn:
            return None
        owner = ins2fn[addr - 1]
        if self.disassembly.code_refs_to.get(addr):
            return None
        teardown_end = self._frameTeardownEnd(addr)
        if teardown_end is not None:
            return teardown_end
        if (
            addr % 16
            and self._isRetBehindJump(addr)
            and ((addr + 1) % 16 == 0 or self.getDisasmWindowBuffer(addr + 1, 1) == b"\x00")
            and not self._isStoredPointer(addr)
        ):
            # Free Pascal keeps the `ret` of an assembler routine that ends in a jump, with fill
            # or an aligned function behind it; musl's `dummy` sits right in front of the next
            # function's code
            return addr + 1
        # the first decoded byte behind the island has to be the same function's again
        first_booked = getattr(ins2fn, "firstBooked", None)
        if first_booked is not None:
            booked = first_booked(addr + 1, addr + 0x1000)
            return booked[0] if booked is not None and booked[1] == owner else None
        for offset in range(addr + 1, addr + 0x1000):
            if offset in ins2fn:
                return offset if ins2fn[offset] == owner else None
        return None

    def _isRetBehindJump(self, addr):
        """Whether `addr` holds a lone `ret` right behind an unconditional jump."""
        if self.getDisasmWindowBuffer(addr, 1) != b"\xc3":
            return False
        instructions = self.disassembly.instructions
        for start in range(addr - 1, max(addr - 16, -1), -1):
            if start in instructions:
                return start + instructions[start][1] == addr and instructions[start][0] == "jmp"
        return False

    def _isStoredPointer(self, addr):
        """Whether the image stores `addr` as an aligned pointer (a slot in an ops table)."""
        if self._stored_pointers is None:
            binary_info = self.disassembly.binary_info
            size = binary_info.bitness // 8
            image = binary_info.binary
            base, end = binary_info.base_addr, binary_info.base_addr + len(image)
            start = -base % size
            words = memoryview(image)[start : start + (len(image) - start) // size * size].cast(
                "Q" if size == 8 else "I"
            )
            self._stored_pointers = {word for word in words if base <= word < end}
        return addr in self._stored_pointers

    _FRAME_TEARDOWNS = frozenset(("leave", "mov esp, ebp", "mov rsp, rbp"))
    _TEARDOWN_STEPS = frozenset(("pop", "add", "leave", "mov"))
    _ENDING_CALLS = frozenset(("call", "syscall", "sysenter", "int"))

    def _frameTeardownEnd(self, addr):
        """Where a frame teardown ends that sits right behind a call and nothing reaches, or None.

        `mov esp, ebp; pop ebp; ret` behind a call to ExitProcess, or `pop rax; ret` behind an
        exit syscall, is the epilogue the compiler kept for a call it did not know never
        returns; `pop eax; ud2` behind a panic call is the argument cleanup LLVM keeps ahead of
        its trap. No function opens by tearing down a frame it never built, so the run is the
        caller's dead tail rather than an entry.
        """
        instructions = self.disassembly.instructions
        caller = next(
            (start for start in range(addr - 1, max(addr - 16, -1), -1) if start in instructions),
            None,
        )
        if (
            caller is None
            or caller + instructions[caller][1] != addr
            or instructions[caller][0] not in self._ENDING_CALLS
        ):
            return None
        window = self.getDisasmWindowBuffer(addr, 48)
        for position, (i_address, i_size, mnemonic, op_str) in enumerate(self.capstone.disasm_lite(window, addr)):
            if position == 0:
                # popping into a register first is no entry either: it takes the return address
                if f"{mnemonic} {op_str}".strip() not in self._FRAME_TEARDOWNS and mnemonic != "pop":
                    return None
                continue
            # LLVM ends the dead tail behind a call it knows never returns with a trap instead
            if mnemonic in ("ret", "retn", "ud2"):
                return i_address + i_size
            if mnemonic not in self._TEARDOWN_STEPS or position > 6:
                return None
        return None

    def analyzeBuffer(self, binary_info, cbAnalysisTimeout=None):
        try:
            return self._analyzeBuffer(binary_info, cbAnalysisTimeout)
        finally:
            self._untieAnalysis()

    def _untieAnalysis(self):
        """Drop the references that tie this object, its helpers and its caller into loops.

        The timeout callback is a method of the Disassembler that owns this object, and the two
        analyzers point back at it. While those stand, nothing here goes by reference counting
        once the caller lets go: the whole DisassemblyResult waits for a collector run. The
        next analyzeBuffer() sets all three up again, and analyzeFunction() the analyzers.
        """
        self._cb_analysis_timeout = None
        if self.fc_manager is not None:
            self.fc_manager._cb_analysis_timeout = None
            # the x86 noreturn analyzer points back here and keeps the decode of every address
            # it walked, which the collector would otherwise walk after every file
            self.fc_manager.__dict__.pop("_x86_noreturn_analyzer", None)
        self.indcall_analyzer = None
        self.jumptable_analyzer = None

    def _analyzeBuffer(self, binary_info, cbAnalysisTimeout=None):
        LOGGER.debug(
            "Analyzing buffer with %d bytes @0x%08x",
            binary_info.binary_size,
            binary_info.base_addr,
        )
        self._symbol_cache = {}
        self._api_cache = {}
        self._stored_pointers = None
        self._cb_analysis_timeout = cbAnalysisTimeout
        self.disassembly = DisassemblyResult()
        self.disassembly.smda_version = self.config.VERSION
        # analyzeBuffer replaces the DisassemblyResult allocated in __init__; re-apply
        # CONFIDENCE_THRESHOLD so report filtering actually sees the configured value.
        self.disassembly.setConfidenceThreshold(self.config.CONFIDENCE_THRESHOLD)
        self.disassembly.setBinaryInfo(binary_info)
        binary_info.architecture = self.backend.name
        self.disassembly.analysis_start_ts = datetime.datetime.now(datetime.timezone.utc)
        if binary_info.bitness not in [32, 64]:
            binary_info.bitness = self.backend.probeBitness(self.disassembly)
            LOGGER.warning(
                "No bitness was supplied; inferred %d-bit from the buffer's contents. "
                "Pass the bitness explicitly when it is known - decoding in the wrong mode "
                "yields a plausible-looking report whose blocks and edges are all wrong.",
                binary_info.bitness,
            )
        else:
            LOGGER.debug("Using defined Bitness as: %d", binary_info.bitness)
        if self._forced_bitness:
            binary_info.bitness = self._forced_bitness
            LOGGER.debug("Forced Bitness override to: %d", binary_info.bitness)

        # update providers after bitness is finalized: some (e.g. DelphiPythiaProvider) key parsing on it
        self._updateLabelProviders(binary_info)

        self.tailcall_analyzer = TailcallAnalyzer()
        self.indcall_analyzer = self.backend.createIndirectCallAnalyzer(self)
        self.jumptable_analyzer = self.backend.createJumpTableAnalyzer(self)

        self.fc_manager = self.backend.createCandidateManager(self.config)
        self.fc_manager.delphi_resolvers = {
            type(provider): provider
            for provider in self.symbol_providers
            if isinstance(provider, (DelphiReSymProvider, DelphiPythiaProvider))
        }
        if self.config.USE_SYMBOLS_AS_CANDIDATES:
            self.fc_manager.symbol_addresses = self.getSymbolCandidates()
        # once we are initialized, add OEP
        if binary_info.oep is not None:
            self.fc_manager.symbol_addresses.append(binary_info.base_addr + binary_info.oep)
        self.fc_manager.init(self.disassembly, cbAnalysisTimeout)
        self.capstone = self.backend.createCapstone(binary_info.bitness)
        self._lite_capstone = self.backend.createLiteCapstone(binary_info.bitness) or self.capstone
        self._tfidf = self.backend.createTfIdf(binary_info.bitness)
        LOGGER.debug("Starting heuristical analysis.")
        # first pass, analyze locations identifiable by heuristics (e.g. call-reference, common prologue)
        self._drainCandidateQueue(cbAnalysisTimeout)
        LOGGER.debug(
            "Finished heuristical analysis, functions: %d",
            len(self.disassembly.functions),
        )
        # deferred candidate sources need the primary pass's code_map claims to filter
        # against; they run before gap analysis so accepted starts anchor real functions
        for deferred_addr in self.fc_manager.locateDeferredCandidates():
            if self._analysisTimeoutTripped(cbAnalysisTimeout):
                break
            state = self.analyzeFunction(deferred_addr)
        # second pass, analyze remaining gaps for additional candidates in an iterative way
        gap_candidate = self.fc_manager.nextGapCandidate()
        while gap_candidate is not None:
            if self._analysisTimeoutTripped(cbAnalysisTimeout):
                break
            LOGGER.debug("based on gap, performing function analysis of 0x%08x", gap_candidate)
            island_end = self._deadCodeIslandEnd(gap_candidate)
            if island_end is not None:
                self.fc_manager.updateAnalysisAborted(gap_candidate, "Gap candidate is dead code inside a function.")
                gap_candidate = self.fc_manager.nextGapCandidate(island_end)
                continue
            state = self.analyzeFunction(gap_candidate, as_gap=True)
            function_blocks = state.getBlocks()
            if function_blocks:
                LOGGER.debug("+ got some blocks here -> 0x%08x", gap_candidate)
            if gap_candidate in self.disassembly.functions:
                fn_min = self.disassembly.function_borders[gap_candidate][0]
                fn_max = self.disassembly.function_borders[gap_candidate][1]
                LOGGER.debug("+++ YAY, is now a function! -> 0x%08x - 0x%08x", fn_min, fn_max)
                # start looking directly after our new function
            else:
                self.fc_manager.updateAnalysisAborted(gap_candidate, "Gap candidate did not fulfil function criteria.")
                self.fc_manager.noteFailedGapCandidate(state, gap_candidate)
            next_gap = self.fc_manager.getNextGap(dont_skip=True)
            gap_candidate = self.fc_manager.nextGapCandidate(next_gap)
        LOGGER.debug("Finished gap analysis, functions: %d", len(self.disassembly.functions))
        # candidates may have been discovered during gap analysis (e.g. tailcall targets triggered
        # by _analyzeUncondBranch); drain them before moving to the tailcall pass.
        self._drainCandidateQueue(cbAnalysisTimeout)
        for late_addr in self.fc_manager.locateLateCandidates():
            if self._analysisTimeoutTripped(cbAnalysisTimeout):
                break
            self.analyzeFunction(late_addr)
        # a late function can resolve a register-indirect call and register its callee; the
        # tailcall pass below is off by default, so nothing else would drain that candidate.
        self._drainCandidateQueue(cbAnalysisTimeout)
        # third pass, fix potential tailcall functions that were identified during analysis
        if self.config.RESOLVE_TAILCALLS:
            tailcalled_functions = self.tailcall_analyzer.resolveTailcalls(self)
            for addr in tailcalled_functions:
                self.fc_manager.addTailcallCandidate(addr)
            LOGGER.debug("Finished tailcall analysis, functions.")
            # drain any candidates that were added during tailcall resolution
            self._drainCandidateQueue(cbAnalysisTimeout)
        if self.config.USE_PE_X64_PDATA_ENDS:
            self._splitMergedFunctionsAtPdataEnds(cbAnalysisTimeout)
        self.disassembly.failed_analysis_addr = self.fc_manager.getAbortedCandidates()
        # package up and finish
        for addr, candidate in self.fc_manager.candidates.items():
            if addr in self.disassembly.functions:
                # score from the raw instruction tuples directly: both backend TF-IDF
                # scorers only read ins[2] (mnemonic), so the hex-transformed
                # getBlocksAsDict() copy would be discarded work.
                function_blocks = {block[0][0]: block for block in self.disassembly.functions[addr]}
                function_tfidf = self._tfidf.getTfIdfFromBlocks(function_blocks)
                candidate.setTfIdf(function_tfidf)
                candidate.getConfidence()
            self.disassembly.candidates[addr] = candidate
        lang_analyzer = getattr(self.fc_manager, "lang_analyzer", None)
        if lang_analyzer is not None:
            # identify() ran before any function existed (candidate-discovery time), so its
            # c++ score always divided by 1; re-normalize now that the real function count
            # is known, so the exported SmdaReport.language reflects it correctly.
            self.disassembly.language = lang_analyzer.rescore(
                self.disassembly.language, len(self.disassembly.functions)
            )
            self.disassembly.language_guess = lang_analyzer.getGuess()
        self.disassembly.analysis_end_ts = datetime.datetime.now(datetime.timezone.utc)
        if self._analysisTimeoutTripped(cbAnalysisTimeout):
            self.disassembly.analysis_timeout = True
        return self.disassembly

    def _splitMergedFunctionsAtPdataEnds(self, cbAnalysisTimeout=None):
        if not self.config.USE_PE_X64_PDATA_ENDS:
            return 0
        if self.backend.name != "intel":
            return 0
        pdata_ends = self.fc_manager.pdata_end_addresses
        if not pdata_ends:
            return 0
        if self._analysisTimeoutTripped(cbAnalysisTimeout):
            return 0
        split_points_by_owner = {}
        for index, end_addr in enumerate(sorted(pdata_ends)):
            if index and index % 4096 == 0 and self._analysisTimeoutTripped(cbAnalysisTimeout):
                return 0
            fn_start = self.disassembly.ins2fn.get(end_addr)
            if (
                fn_start is None
                or end_addr == fn_start
                or end_addr not in self.disassembly.instructions
                or fn_start not in self.disassembly.functions
            ):
                continue
            fn_min, fn_max = self.disassembly.function_borders[fn_start]
            if not fn_min < end_addr < fn_max:
                continue
            if self._hasNonFallthroughCodeRef(end_addr, fn_start):
                split_points_by_owner.setdefault(fn_start, []).append(end_addr)
        splits_performed = 0
        for fn_start, genuine_splits in sorted(split_points_by_owner.items()):
            if self._analysisTimeoutTripped(cbAnalysisTimeout):
                break
            splits_performed += self._partitionFunctionAtPdataEnds(fn_start, genuine_splits)
        return splits_performed

    def _drainCandidateQueue(self, cbAnalysisTimeout):
        """Analyse every queued candidate that is still unfinished, until the budget is spent.

        Three passes drain the queue this way - the heuristic pass, the one after gap analysis
        and the one after tailcall resolution - and they were three copies of the same four
        lines. The tailcall drain is the reason to have it in one place: `resolveTailcalls`
        analyses each address it returns, so the queue is normally empty by the time that copy
        ran, and a poll that is only ever reached through the other two is a poll nobody can
        check.
        """
        for candidate in self.fc_manager.getNextFunctionStartCandidate():
            if self._analysisTimeoutTripped(cbAnalysisTimeout):
                break
            if self.fc_manager.isRefutedCallCandidate(candidate):
                self.fc_manager.updateAnalysisAborted(
                    candidate.addr, "Only call evidence lies inside its own instructions."
                )
                continue
            self.analyzeFunction(candidate.addr)

    def _analysisTimeoutTripped(self, cbAnalysisTimeout=None):
        """Whether the analysis budget is spent, latching the verdict onto the result.

        Falls back to the callback analyzeBuffer was given, so a pass that is not handed one
        is still bounded by the same budget as the passes around it.
        """
        callback = cbAnalysisTimeout if cbAnalysisTimeout is not None else self._cb_analysis_timeout
        return analysisTimeoutTripped(self.disassembly, callback)

    def _hasNonFallthroughCodeRef(self, target_addr, owner_fn):
        for source_addr in self.disassembly.code_refs_to.get(target_addr, ()):
            instruction = self.disassembly.instructions.get(source_addr)
            source_owner = self.disassembly.ins2fn.get(source_addr)
            if instruction is not None and source_addr + instruction[1] != target_addr and source_owner is not None:
                return True
        return False

    def _partitionFunctionAtPdataEnds(self, fn_start, split_points):
        split_points = sorted(set(split_points))
        segment_starts = [fn_start, *split_points]
        partitioned_blocks = {start: [] for start in segment_starts}

        for block in self.disassembly.functions[fn_start]:
            current_segment = None
            block_fragment = []
            for instruction in block:
                segment = segment_starts[bisect_right(split_points, instruction[0])]
                if segment != current_segment and block_fragment:
                    partitioned_blocks[current_segment].append(block_fragment)
                    block_fragment = []
                current_segment = segment
                block_fragment.append(instruction)
            if block_fragment:
                partitioned_blocks[current_segment].append(block_fragment)

        if any(not blocks for blocks in partitioned_blocks.values()):
            return 0

        self.disassembly.recursive_functions.discard(fn_start)
        self.disassembly.leaf_functions.discard(fn_start)
        self.disassembly.thunk_functions.discard(fn_start)

        for segment_start, blocks in partitioned_blocks.items():
            instructions = [instruction for block in blocks for instruction in block]
            self.disassembly.functions[segment_start] = blocks
            self.disassembly.function_borders[segment_start] = (
                min(instruction[0] for instruction in instructions),
                max(instruction[0] + instruction[1] for instruction in instructions),
            )
            book_run = rangeBooker(self.disassembly.ins2fn)
            for instruction in instructions:
                book_run(instruction[0], instruction[0] + instruction[1], segment_start)

            self.disassembly.function_symbols[segment_start] = self.resolveSymbol(segment_start)
            if not any(instruction[2].split(" ")[-1] == "call" for instruction in instructions):
                self.disassembly.leaf_functions.add(segment_start)
            if any(
                instruction[2].split(" ")[-1] == "call"
                and segment_start in self.disassembly.code_refs_from.get(instruction[0], ())
                for instruction in instructions
            ):
                self.disassembly.recursive_functions.add(segment_start)
            if self._isApiJumpThunk(instructions):
                self.disassembly.thunk_functions.add(segment_start)

            candidate = self.fc_manager.candidates.get(segment_start)
            if candidate is not None:
                candidate.analysis_aborted = False
                candidate.abortion_reason = ""
                candidate.setAnalysisCompleted()

        for split_point in split_points:
            for source_addr in tuple(self.disassembly.code_refs_to.get(split_point, ())):
                instruction = self.disassembly.instructions.get(source_addr)
                if (
                    instruction is not None
                    and source_addr + instruction[1] == split_point
                    and self.disassembly.ins2fn.get(source_addr) != split_point
                ):
                    self.disassembly.removeCodeRefs(source_addr, split_point)

        return len(split_points)

    def _isApiJumpThunk(self, instructions):
        if len(instructions) != 1 or instructions[0][2].split(" ")[-1] != "jmp":
            return False
        instruction_addr = instructions[0][0]
        return any(instruction_addr in api.get("referencing_addr", ()) for api in self.disassembly.apis.values())
