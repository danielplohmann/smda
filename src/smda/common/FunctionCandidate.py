"""Architecture-neutral function-start candidate.

Carries the candidate bookkeeping shared by every native backend: inbound call
references, evidence flags (symbol / exception record / stub / language spec /
gap / tailcall), priority-queue scoring and confidence estimation. The only
architecture-specific decision — whether the candidate's first bytes look like
a function entry — is delegated to :meth:`getFunctionStartScore`, which each
backend's subclass implements against its own prologue definitions.
"""

from binascii import hexlify


class FunctionCandidate:
    #: number of bytes captured at the candidate address for entry-shape checks;
    #: subclasses size this to their architecture's widest prologue window
    #: (intel: widest COMMON_PROLOGUES entry + endbr64; aarch64: one instruction
    #: word). The base value is only a fallback for the abstract class, which is
    #: never instantiated directly.
    BYTE_WINDOW_SIZE = 16

    def __init__(self, binary_info, addr):
        self.bitness = binary_info.bitness
        self.addr = addr
        rel_start_addr = addr - binary_info.base_addr
        if rel_start_addr < 0:
            # candidate lies below the mapped image start (e.g. a raw memory dump with no
            # code_areas, where _passesCodeFilter defaults True): a negative slice start would
            # wrap to the *end* of the image and score an unrelated window. There are no valid
            # bytes for this candidate, so leave the window empty.
            self.bytes = b""
        else:
            self.bytes = binary_info.binary[rel_start_addr : rel_start_addr + self.BYTE_WINDOW_SIZE]
        self.lang_spec = None
        # set, not list: addCallRef / removeCallRefs do membership tests in the inner
        # CFG-recovery loop. Order is never read externally (only len + truthiness).
        self.call_ref_sources = set()
        self.lost_call_refs = False
        self.found_by_prologue = False
        self.finished = False
        self.is_symbol = False
        self.is_gap_candidate = False
        self.is_tailcall = False
        self.alignment = 0
        if addr % 16 == 0:
            self.alignment = 16
        elif addr % 4 == 0:
            self.alignment = 4
        self.analysis_aborted = False
        self.abortion_reason = ""
        self._score = None
        self._tfidf_score = None
        self._confidence = None
        self.function_start_score = None
        self.is_stub = False
        self.is_initial_candidate = False
        self.is_exception_handler = False
        # a compiler wrote a per-function prefix (clang -fsanitize=function) right before it
        self.is_sanitizer_entry = False
        # DT_INIT / DT_FINI: the loader runs it, nothing in the image calls it
        self.is_loader_entry = False

    def setTfIdf(self, tfidf_score):
        self._tfidf_score = tfidf_score

    def getTfIdf(self):
        if self._tfidf_score is None:
            return None
        return round(self._tfidf_score, 3)

    def getConfidence(self):
        if self._confidence is None:
            # based on evaluation over Andriesse, Bao, and Plohmann data sets
            weighted_confidence = 0.298 * (1 if self.hasCommonFunctionStart() else 0)
            if self._tfidf_score is not None:
                weighted_confidence += (
                    0.321 * (1 if self._tfidf_score < 0 else 0)
                    + 0.124 * (1 if self._tfidf_score < -2 else 0)
                    + 0.120 * (1 if self._tfidf_score < -4 else 0)
                    + 0.101 * (1 if self._tfidf_score < -1 else 0)
                    + 0.025 * (1 if self._tfidf_score < -8 else 0)
                )
            # above experiments show that multiple inbound call references are basically always indeed functions
            if len(self.call_ref_sources) > 1:
                self._confidence = 1.0
            # initially recognized candidates are also almost always functions as they follow this heuristic
            elif self.is_initial_candidate:
                self._confidence = round(0.5 + 0.5 * (weighted_confidence), 3)
            else:
                self._confidence = round(weighted_confidence, 3)
        return self._confidence

    def hasCommonFunctionStart(self):
        return self.getFunctionStartScore() > 0

    def getFunctionStartScore(self):
        """Architecture-specific entry-shape score; implemented per backend."""
        raise NotImplementedError

    def isLandingPadEntry(self):
        """Whether this candidate starts on an indirect-branch landing pad.

        A landing pad is the image's own declaration that an indirect branch may target the
        address, so a candidate carrying one was not discovered by guessing. Backends without
        the concept answer False.
        """
        return False

    def hasEntryEvidence(self):
        """Whether anything besides the bytes at the address says a function starts here.

        A symbol, an exception record, a call, language metadata, a stub or tailcall chain,
        or an indirect-branch landing pad all do. A prologue shape, the alignment or a gap
        scan hit do not: a compiler emits the same bytes inside a function, behind an early
        return.
        """
        return bool(
            self.is_symbol
            or self.is_exception_handler
            or self.is_sanitizer_entry
            or self.is_loader_entry
            or self.call_ref_sources
            or self.lang_spec is not None
            or self.is_stub
            or self.is_tailcall
            or self.isLandingPadEntry()
        )

    def addCallRef(self, source_addr):
        previous_size = len(self.call_ref_sources)
        self.call_ref_sources.add(source_addr)
        changed = len(self.call_ref_sources) != previous_size
        if changed:
            self._score = None
        return changed

    def removeCallRefs(self, source_addrs):
        previous_size = len(self.call_ref_sources)
        self.call_ref_sources.difference_update(source_addrs)
        changed = len(self.call_ref_sources) != previous_size
        if changed:
            self._score = None
            # decoding showed every call that named it to be the inside of an instruction
            self.lost_call_refs = not self.call_ref_sources
        return changed

    def setIsTailcallCandidate(self, is_tailcall):
        self.is_tailcall = is_tailcall

    def setInitialCandidate(self, initial):
        self.is_initial_candidate = initial

    def setIsGapCandidate(self, gap):
        self.is_gap_candidate = gap

    def setLanguageSpec(self, lang_spec):
        self.lang_spec = lang_spec
        self._score = None

    def setIsSymbol(self, is_symbol):
        self.is_symbol = is_symbol
        self._score = None

    def setIsExceptionHandler(self, is_exception_handler):
        self.is_exception_handler = is_exception_handler
        self._score = None

    def setIsStub(self, is_stub):
        self.is_stub = is_stub
        self._score = None

    def setAnalysisAborted(self, reason):
        self.finished = True
        self.analysis_aborted = True
        self.abortion_reason = reason

    def setAnalysisCompleted(self):
        self.finished = True

    def isFinished(self):
        return self.finished

    def calculateScore(self):
        score = 0
        score += 10000 if self.is_symbol else 0
        score += 5000 if self.is_exception_handler else 0
        score += 1000 if self.is_stub else 0
        score += 100 if self.lang_spec is not None else 0
        score += self.getFunctionStartScore()
        num_call_refs = len(self.call_ref_sources)
        call_ref_score = 10 + int(num_call_refs / 10) if num_call_refs >= 10 else num_call_refs
        score += 10 * call_ref_score
        score += 1 if self.alignment else 0
        return score

    def getScore(self):
        if self._score is None:
            self._score = self.calculateScore()
        return self._score

    def __lt__(self, other):
        own_score = self.getScore()
        other_score = other.getScore()
        if own_score == other_score:
            return self.addr > other.addr
        return own_score < other_score

    def getCharacteristics(self):
        is_aligned = "a" if self.alignment else "-"
        is_finished = "f" if self.finished else "-"
        is_gap = "g" if self.is_gap_candidate else "-"
        is_initial = "i" if self.is_initial_candidate else "-"
        is_lang_spec = "l" if self.lang_spec is not None else "-"
        is_prologue = "p" if self.hasCommonFunctionStart() else "-"
        is_ref = "r" if self.call_ref_sources else "-"
        is_symbol = "s" if self.is_symbol else "-"
        is_tailcall = "t" if self.is_tailcall else "-"
        is_stub = "u" if self.is_stub else "-"
        is_aborted = "x" if self.analysis_aborted else "-"
        characteristics = (
            is_initial
            + is_symbol
            + is_stub
            + is_aligned
            + is_lang_spec
            + is_prologue
            + is_ref
            + is_tailcall
            + is_gap
            + is_finished
            + is_aborted
        )
        return characteristics

    def __str__(self):
        characteristics = self.getCharacteristics()
        prologue_score = f"{self.getFunctionStartScore()}"
        if len(self.call_ref_sources) == 1:
            ref_summary = f"1: 0x{next(iter(self.call_ref_sources)):x}"
        else:
            ref_summary = f"{len(self.call_ref_sources)}"
        return f"0x{self.addr:x}: {hexlify(self.bytes)} -> {prologue_score} (total score: {self.getScore()}), inref: {ref_summary} | {characteristics}"

    def toJson(self):
        return {
            "addr": self.addr,
            "bytes": self.bytes.hex(),
            "alignment": self.alignment,
            "reason": self.abortion_reason,
            "num_refs": len(self.call_ref_sources),
            "characteristics": self.getCharacteristics(),
            "prologue_score": self.getFunctionStartScore(),
            "score": self.calculateScore(),
            "confidence": self.getConfidence(),
        }
