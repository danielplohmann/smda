"""Architecture backend interface for the recursive native-code disassembler.

:class:`~smda.common.RecursiveDisassembler.RecursiveDisassembler` is the
architecture-agnostic CFG-recovery engine: it owns the recursive traversal,
candidate orchestration and label/symbol resolution, and delegates every
architecture-specific decision to an ``ArchBackend`` instance.

A concrete backend (e.g. the x86/x64 ``X86Backend`` under ``smda.intel``)
supplies the capstone configuration, the architecture-specific collaborators
(candidate manager, per-function analysis state, jump-table / indirect-call
analyzers, TF-IDF model) and the per-instruction control-flow analysis. The
engine treats all of these abstractly, so new architectures (ARM, MIPS, ...)
can be added by implementing this interface without touching the engine.

Function-candidate discovery follows the same pattern: a backend's
``createCandidateManager`` returns a subclass of the architecture-neutral
:class:`smda.common.FunctionCandidateManager`, which supplies the byte-level
scans and names its :class:`smda.common.FunctionCandidate` subclass via the
``CANDIDATE_CLASS`` attribute. That candidate subclass is the per-architecture
function-start scoring hook: ``getFunctionStartScore`` feeds the priority
queue (AArch64 deliberately returns 0 so mid-function frame-record stores do
not outrank call-ref seeds) and ``hasCommonFunctionStart`` feeds confidence.
"""

from smda.utility.ElfFileLoader import ElfFileLoader
from smda.utility.MachoBinary import get_macho_stub_ranges


class ArchBackend:
    #: short architecture identifier, written to ``binary_info.architecture``
    name = "abstract"
    #: maximum instruction size in bytes; sizes the disassembly look-ahead window
    max_instruction_size = 16
    #: whether a decode window left open at the end of one block may be continued by the block
    #: that starts where it stopped. Needs a decoder whose result at an address does not
    #: depend on which call reached it, or a decodeWindowGuard() that knows when it does.
    resumes_decode_windows = False
    #: whether an all-zero instruction speaks against the bytes being code. Not where it is the
    #: instruction set's nop (MIPS).
    zero_is_suspicious = True

    # --- architecture-specific collaborator factories ---------------------
    def createCapstone(self, bitness):
        """Return a capstone ``Cs`` instance configured for this architecture/bitness."""
        raise NotImplementedError

    def decodeWindowGuard(self, disassembler):
        """An object with canKeepWindow(), resumeWindow(address) and restOfWindow(code, start,
        address), or None if any window may be kept and continued. For a decoder that carries
        state from one instruction to the next: it refuses whenever a fresh call would not
        decode what the open window holds, and restOfWindow() supplies what a fresh window at
        a block's start held past the end of the one the block took over (None or nothing at
        all if that is where it ended, and the usual refill follows)."""
        del disassembler
        return None

    def decodedInstructions(self, disassembler):
        """Instructions decoded ahead of the traversal, {address: tuple as disasm_lite yields
        it}, or None. A block starting at one of them takes them in place of a fresh window."""
        del disassembler
        return None

    def createLiteCapstone(self, bitness):
        """An engine for the traversal's ``disasm_lite`` calls, or None to use createCapstone's.

        A backend whose analyzers read instruction detail needs detail switched on for those,
        and capstone then fills it in for every instruction it decodes, tuples included.
        """
        del bitness
        return None

    def createTfIdf(self, bitness):
        """Return a TF-IDF mnemonic scorer for confidence estimation."""
        raise NotImplementedError

    def createCandidateManager(self, config):
        """Return the function-candidate manager driving function-start discovery."""
        raise NotImplementedError

    def createAnalysisState(self, start_addr, disassembly):
        """Return a fresh per-function analysis state object."""
        raise NotImplementedError

    def createJumpTableAnalyzer(self, disassembler):
        """Return the jump-table resolver bound to ``disassembler``."""
        raise NotImplementedError

    def createIndirectCallAnalyzer(self, disassembler):
        """Return the indirect-call resolver bound to ``disassembler``."""
        raise NotImplementedError

    def probeBitness(self, disassembly):
        """Heuristically determine bitness when it is not supplied by the loader."""
        raise NotImplementedError

    def recordImportSlotLoads(self, disassembler, state):
        """Record APIs whose slot is loaded into a register rather than called through.

        Optional annotation pass; a backend that does not implement it records nothing.
        """

    # --- per-instruction control-flow analysis ---------------------------
    @staticmethod
    def _followDispatch(disassembler, state, address, targets):
        for target in targets:
            if disassembler.disassembly.isAddrWithinMemoryImage(target):
                state.addBlockToQueue(target)
                state.addCodeRef(address, target, by_jump=True)

    def resumeAnalysis(self, disassembler, state):
        """Called when a function's block queue runs empty. A backend that put off work it can
        only do with the rest of the function decoded (a switch dispatch whose table base is
        set on a way not yet walked) does it now and returns whether that queued more blocks."""
        return False

    def analyzeInstruction(self, disassembler, instruction, state, previous_instruction, start_addr):
        """Analyze a single decoded instruction and update ``state`` accordingly.

        ``instruction`` and ``previous_instruction`` are raw capstone
        ``disasm_lite`` tuples ``(address, size, mnemonic, op_str)``;
        ``previous_instruction`` is ``None`` for the first instruction of a block.

        The backend records CFG edges / code references, queues successor blocks
        and sets block-ending flags on ``state``.

        Returns ``True`` to tell the engine to stop processing the current block
        immediately *without* booking ``instruction`` (used by x86 to cut a block
        when an alignment sequence is found after a call); returns ``False`` for
        normal flow, where the engine books the instruction and then honours the
        block-ending flag set on ``state``.
        """
        raise NotImplementedError

    # --- shared import-stub range resolution (concrete, not abstract) -----
    # Every native backend that resolves a direct call/jmp/branch target
    # against ELF PLT or Mach-O stub ranges needs the same range lookup;
    # this lives here once instead of being duplicated per backend.
    @staticmethod
    def _getPltRanges(binary_info):
        if not hasattr(binary_info, "_plt_ranges"):
            binary_info._plt_ranges = ElfFileLoader.getPltRanges(
                binary_info.raw_data or binary_info.binary,
                parsed=binary_info.getLiefBinary(),
            )
        return binary_info._plt_ranges

    @staticmethod
    def _getMachoStubRanges(binary_info):
        if not hasattr(binary_info, "_macho_stub_ranges"):
            binary_info._macho_stub_ranges = get_macho_stub_ranges(
                binary_info.getLiefBinary(),
                base_addr=binary_info.base_addr,
                bitness=binary_info.bitness,
                architecture=getattr(binary_info, "architecture", ""),
            )
        return binary_info._macho_stub_ranges

    @classmethod
    def _getImportStubRanges(cls, binary_info):
        if not hasattr(binary_info, "_import_stub_ranges"):
            binary_info._import_stub_ranges = cls._getPltRanges(binary_info) + cls._getMachoStubRanges(binary_info)
        return binary_info._import_stub_ranges
