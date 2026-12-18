import datetime
import gc
import hashlib
import logging
import traceback
from typing import TYPE_CHECKING, Any, List, Optional, Union

from smda.aarch64.AArch64Disassembler import AArch64Disassembler
from smda.aarch64.definitions import looksLikeAArch64
from smda.arm.ArmDisassembler import ArmDisassembler
from smda.arm.definitions import looksLikeArm
from smda.common.BinaryInfo import BinaryInfo
from smda.common.ExceptionHandling import reraise_non_operational_exception
from smda.common.instruction_set_probe import detectUnsupportedInstructionSet
from smda.common.labelprovider.GoLabelProvider import GoSymbolProvider
from smda.common.SmdaReport import SmdaReport
from smda.dalvik.DalvikDisassembler import DalvikDisassembler
from smda.export.Exporter import Exporter
from smda.ida.IdaExporter import IdaExporter
from smda.intel.IntelDisassembler import IntelDisassembler
from smda.mips.definitions import looksLikeMips
from smda.ppc.definitions import looksLikePpc
from smda.SmdaConfig import SmdaConfig
from smda.utility.DexFileLoader import DexFileLoader
from smda.utility.ElfFileLoader import ElfFileLoader
from smda.utility.FileLoader import FileLoader
from smda.utility.MachoFileLoader import MachoFileLoader
from smda.utility.MemoryFileLoader import MemoryFileLoader
from smda.utility.PeFileLoader import PeFileLoader
from smda.utility.StringExtractor import extract_strings

if TYPE_CHECKING:
    from smda.cil.CilDisassembler import CilDisassembler
    from smda.mips.MipsDisassembler import MipsDisassembler
    from smda.ppc.PpcDisassembler import PpcDisassembler

LOGGER = logging.getLogger(__name__)

#: instruction sets a container header can name that a backend exists for. A managed
#: PE resolves to intel here rather than to cil: its CLR metadata is addressed by file
#: offset, which a mapped image no longer has, so routing a dump there on the strength
#: of the header alone would lose it.
_BACKEND_ARCHITECTURES = ("intel", "aarch64", "arm", "mips", "mipsel", "ppc", "ppcle")


def _peDeclaredArchitecture(file_content: bytes) -> str:
    return PeFileLoader.ARCHITECTURE_MAP.get(PeFileLoader.getMachineType(file_content), "")


#: (does this buffer carry the container, what instruction set does it name)
_DECLARED_ARCHITECTURE_READERS = (
    (PeFileLoader.isCompatible, _peDeclaredArchitecture),
    (ElfFileLoader.isCompatible, ElfFileLoader.getArchitecture),
    (MachoFileLoader.isCompatible, MachoFileLoader.getArchitecture),
)


def declaredArchitecture(file_content: bytes) -> str:
    """Instruction set the buffer's own container header names, or "".

    A memory dump of a mapped image still begins with the headers it was mapped
    from, and those name the instruction set outright. Reading them is not a
    retreat from working without structural metadata: it decides only what the
    bytes are, and every pass after it still runs the same way on a headerless
    buffer, which is what an empty answer here selects.
    """
    for is_compatible, read_architecture in _DECLARED_ARCHITECTURE_READERS:
        if not is_compatible(file_content):
            continue
        # str() rather than a bare return: the loaders' readers are untyped, so the value
        # arrives as Unknown and only a subtype of str may be returned here
        architecture = str(read_architecture(file_content))
        return architecture if architecture in _BACKEND_ARCHITECTURES else ""
    return ""


def _cilDisassembler(config):
    # dnfile and dncil are about 4% of the import and only a .NET image needs them
    from smda.cil.CilDisassembler import CilDisassembler

    return CilDisassembler(config)


def _mipsDisassembler(config, architecture):
    # only a MIPS image needs the backend
    from smda.mips.MipsDisassembler import MipsDisassembler

    return MipsDisassembler(config, big_endian=architecture == "mips")


def _backendArchitecture(binary_info):
    """The architecture to pick the backend by: none where the container is one the PowerPC
    backend does not read (Mach-O), although its code is PowerPC."""
    if binary_info.architecture in ("ppc", "ppcle") and not binary_info.has_backend:
        return ""
    return binary_info.architecture


def _ppcDisassembler(config, architecture):
    from smda.ppc.PpcDisassembler import PpcDisassembler

    return PpcDisassembler(config, big_endian=architecture == "ppc")


class Disassembler:
    def __init__(self, config: Optional[SmdaConfig] = None, backend: Optional[str] = None) -> None:
        if config is None:
            config = SmdaConfig()
        self.config = config
        self.disassembler: Optional[
            Union[
                IntelDisassembler,
                AArch64Disassembler,
                ArmDisassembler,
                MipsDisassembler,
                PpcDisassembler,
                CilDisassembler,
                DalvikDisassembler,
                Exporter,
            ]
        ] = None
        self._explicit_backend = bool(backend)
        self._active_architecture = (
            backend
            if backend in ("intel", "aarch64", "arm", "mips", "mipsel", "ppc", "ppcle", "cil", "dalvik")
            else None
        )
        if backend == "intel":
            self.disassembler = IntelDisassembler(self.config)
        elif backend == "aarch64":
            self.disassembler = AArch64Disassembler(self.config)
        elif backend == "arm":
            self.disassembler = ArmDisassembler(self.config)
        elif backend in ("mips", "mipsel"):
            self.disassembler = _mipsDisassembler(self.config, backend)
        elif backend in ("ppc", "ppcle"):
            self.disassembler = _ppcDisassembler(self.config, backend)
        elif backend == "cil":
            self.disassembler = _cilDisassembler(self.config)
        elif backend == "dalvik":
            self.disassembler = DalvikDisassembler(self.config)
        elif backend == "IDA":
            self.disassembler = IdaExporter(self.config)
        self._start_time = None
        self._timeout = 0
        self._last_timeout_log_second = -1
        self._timeout_reported = False
        # cache the last DisassemblyResult
        self.disassembly = None

    def setExporter(self, exporter: Exporter) -> None:
        """Build reports from a frontend's analysis through *exporter* instead of disassembling."""
        self.disassembler = exporter
        self._explicit_backend = True
        self._active_architecture = None

    def initDisassembler(self, architecture: str = "intel") -> None:
        """Initialize disassembler backend to given architecture, default: intel.
        Re-creates the backend if a differing architecture is requested later, unless a
        backend was explicitly pinned at construction time (self._explicit_backend)."""
        if self.disassembler is not None and (self._explicit_backend or self._active_architecture == architecture):
            return
        if architecture == "intel":
            self.disassembler = IntelDisassembler(self.config)
        elif architecture == "aarch64":
            self.disassembler = AArch64Disassembler(self.config)
        elif architecture == "arm":
            self.disassembler = ArmDisassembler(self.config)
        elif architecture in ("mips", "mipsel"):
            self.disassembler = _mipsDisassembler(self.config, architecture)
        elif architecture in ("ppc", "ppcle"):
            self.disassembler = _ppcDisassembler(self.config, architecture)
        elif architecture == "cil":
            self.disassembler = _cilDisassembler(self.config)
        elif architecture == "dalvik":
            self.disassembler = DalvikDisassembler(self.config)
        else:
            # Unsupported architecture: do not keep a stale backend from a previous
            # analyze call on a reused instance, or it would silently disassemble
            # foreign-ISA bytes and stamp the report with the wrong architecture.
            self.disassembler = None
            self._active_architecture = None
            return
        self._active_architecture = architecture

    def _getDurationInSeconds(self, start_ts, end_ts):
        return (end_ts - start_ts).seconds + ((end_ts - start_ts).microseconds / 1000000.0)

    def _callbackAnalysisTimeout(self):
        if not self._timeout:
            return False
        start_time = self._start_time
        if start_time is None:
            return False
        time_diff = datetime.datetime.now(datetime.timezone.utc) - start_time
        elapsed_seconds = int(time_diff.total_seconds())
        if elapsed_seconds >= self._timeout:
            if not self._timeout_reported:
                self._timeout_reported = True
                LOGGER.warning(
                    "Analysis stopped after %ds by the configured timeout (%ds): the report is "
                    'incomplete, its function set is a lower bound, and its status is "timeout".',
                    elapsed_seconds,
                    self._timeout,
                )
            LOGGER.debug("Current analysis callback time %s", time_diff)
            return True
        # Log on 30s bucket transitions (not exact-second boundaries) so the message
        # still fires when callback timing skips past 30/60/... whole seconds.
        current_bucket = elapsed_seconds // 30
        if current_bucket >= 1 and current_bucket != self._last_timeout_log_second:
            self._last_timeout_log_second = current_bucket
            LOGGER.debug("Current analysis callback time %s", time_diff)
        return False

    def _addStringsToReport(self, smda_report, buffer, mode=None):
        # StringExtractor reads the buffer off the report, so set it only for the duration of
        # extraction and then restore the previous value. This keeps a buffer captured purely for
        # string extraction from being serialized later (persisting it is gated by STORE_BUFFER,
        # which assigns smda_report.buffer after this call).
        previous_buffer = smda_report.buffer
        smda_report.buffer = buffer
        try:
            self._extractStrings(smda_report, mode=mode)
        finally:
            smda_report.buffer = previous_buffer
            # both are built from this buffer and would otherwise live as long as the report
            smda_report._referenced_targets = None
            smda_report._string_cache.clear()
            smda_report._string_cache_chars = 0

    #: backends that record non-buffer-backed strings via disassembly.addStringRef
    #: (the string only exists as a runtime/decode-time side effect, e.g. CIL's
    #: ldstr token or an AArch64 stack-built string — there are no corresponding
    #: bytes anywhere in the file for the generic StringExtractor to find).
    _ANALYZER_STRINGREF_TYPES = {"dalvik": "dex", "cil": "cil", "aarch64": "stack"}

    def _extractStrings(self, smda_report, mode=None):
        architecture = smda_report.architecture
        analyzer_type = self._ANALYZER_STRINGREF_TYPES.get(architecture, "analyzer")
        for smda_function in smda_report.getFunctions():
            # SmdaFunction.__init__ sets stringrefs to the raw addStringRef dict
            # (ref_addr -> string) for every architecture when WITH_STRINGS is set;
            # normalize it into the same shape the generic extractor below produces.
            analyzer_provided = []
            if isinstance(smda_function.stringrefs, dict):
                analyzer_provided = [
                    {
                        "string": string_value,
                        "ins_addr": referencing_addr,
                        "data_addr": None,
                        "type": analyzer_type,
                    }
                    for referencing_addr, string_value in sorted(smda_function.stringrefs.items())
                ]
            if architecture == "dalvik":
                # DEX strings are part of the parsed file structure, not the raw
                # buffer bytes: the generic StringExtractor cannot see them either.
                continue
            function_strings = analyzer_provided
            # a string can be reached through more than one ref of the same instruction
            # (e.g. ARM records both the literal pool word and the value loaded from it)
            seen_refs = set()
            for string_result in extract_strings(smda_function, mode=mode):
                string, referencing_addr, string_addr, string_type = string_result
                if (referencing_addr, string_addr) in seen_refs:
                    continue
                seen_refs.add((referencing_addr, string_addr))
                function_strings.append(
                    {
                        "string": string,
                        "ins_addr": referencing_addr,
                        "data_addr": string_addr,
                        "type": string_type,
                    }
                )
            smda_function.stringrefs = function_strings

    def _populateBinaryInfo(self, loader, file_path=""):
        file_content = loader.getData()
        binary_info = BinaryInfo(file_content)
        binary_info.raw_data = loader.getRawData()
        # we want the SHA256/SHA1/MD5 of the unmapped file not how we mapped it to memory
        binary_info.sha256 = hashlib.sha256(binary_info.raw_data).hexdigest()
        binary_info.sha1 = hashlib.sha1(binary_info.raw_data).hexdigest()
        binary_info.md5 = hashlib.md5(binary_info.raw_data).hexdigest()
        binary_info.file_path = file_path
        binary_info.base_addr = loader.getBaseAddress()
        binary_info.bitness = loader.getBitness()
        binary_info.architecture = loader.getArchitecture()
        if self.config.USE_READYTORUN_NATIVE_ROUTING and binary_info.architecture == "cil":
            # the loader answers "" for anything that is not a ReadyToRun assembly it can
            # name an instruction set for, so this is a no-op on every other .NET image
            binary_info.architecture = loader.getReadyToRunArchitecture() or binary_info.architecture
        binary_info.abi = loader.getAbi()
        # a header can declare a code area far larger than the image; nothing past the mapped
        # bytes can be disassembled, and scans that walk the areas would run for the whole budget
        image_start = binary_info.base_addr
        image_end = image_start + len(binary_info.binary)
        # (an area wholly outside stays as an empty one: no areas at all would mean all of it)
        binary_info.code_areas = [
            [min(max(start, image_start), image_end), min(max(end, image_start), image_end)]
            for start, end in loader.getCodeAreas()
        ]
        binary_info.has_backend = loader.getHasBackend()
        binary_info.format_recognized = loader.getFormatRecognized()
        binary_info.object_image = loader.getObjectImage()
        return binary_info

    def _ensureHashes(self, binary_info):
        if binary_info.sha256 and binary_info.sha1 and binary_info.md5:
            return
        data = binary_info.raw_data if binary_info.raw_data else binary_info.binary
        if data is None:
            return
        if not binary_info.sha256:
            binary_info.sha256 = hashlib.sha256(data).hexdigest()
        if not binary_info.sha1:
            binary_info.sha1 = hashlib.sha1(data).hexdigest()
        if not binary_info.md5:
            binary_info.md5 = hashlib.md5(data).hexdigest()

    def disassembleFile(self, file_path: str, pdb_path: str = "", buffer: Optional[bytes] = None) -> SmdaReport:
        start = datetime.datetime.now(datetime.timezone.utc)
        try:
            loader = FileLoader(file_path, map_file=True, buffer=buffer, config=self.config)
            binary_info = self._populateBinaryInfo(loader, file_path)
            self.initDisassembler(_backendArchitecture(binary_info))
            if self.disassembler:
                self.disassembler.addPdbFile(binary_info, pdb_path)
            smda_report = self._disassemble(binary_info, timeout=self.config.TIMEOUT)
            if self.config.WITH_STRINGS:
                go_pclntab_offset = GoSymbolProvider(None).getPcLntabOffset(binary_info)
                string_mode = "go" if go_pclntab_offset is not None else None
                self._addStringsToReport(smda_report, binary_info.binary, mode=string_mode)
            if self.config.STORE_BUFFER:
                smda_report.buffer = binary_info.binary
        except Exception as exc:
            smda_report = self._handleDisassemblyException(
                start,
                exc,
                "An error occurred while disassembling file.",
            )
        return smda_report

    def disassembleUnmappedBuffer(self, file_content: bytes) -> SmdaReport:
        start = datetime.datetime.now(datetime.timezone.utc)
        try:
            loader = MemoryFileLoader(file_content, map_file=True, config=self.config)
            binary_info = self._populateBinaryInfo(loader)
            self.initDisassembler(_backendArchitecture(binary_info))
            smda_report = self._disassemble(binary_info, timeout=self.config.TIMEOUT)
            if self.config.WITH_STRINGS:
                go_pclntab_offset = GoSymbolProvider(None).getPcLntabOffset(binary_info)
                string_mode = "go" if go_pclntab_offset is not None else None
                self._addStringsToReport(smda_report, binary_info.binary, mode=string_mode)
            if self.config.STORE_BUFFER:
                smda_report.buffer = binary_info.binary
        except Exception as exc:
            smda_report = self._handleDisassemblyException(
                start,
                exc,
                "An error occurred while disassembling unmapped buffer.",
            )
        return smda_report

    def disassembleBuffer(
        self,
        file_content: bytes,
        base_addr: int,
        bitness: Optional[int] = None,
        code_areas: Optional[List[Any]] = None,
        oep: Optional[int] = None,
        architecture: str = "",
    ) -> SmdaReport:
        """
        Disassemble a given buffer (file_content), with given base_addr.
        Optionally specify bitness, the areas to which disassembly should be limited to (code_areas), an entry point (oep)
        and the architecture. Leaving the architecture empty asks for auto-detection and falls back to intel;
        naming one is honoured as given, so a caller can hand foreign bytes to a specific backend deliberately.
        """
        # disassembleUnmappedBuffer / disassembleFile detect the architecture through
        # FileLoader; this path bypasses it, so an unspecified architecture is decided
        # from the bytes here.
        unsupported_instruction_set = None
        if not self._explicit_backend and not architecture:
            declared = declaredArchitecture(file_content)
            if DexFileLoader.isCompatible(file_content):
                architecture = "dalvik"
                if bitness is None:
                    bitness = DexFileLoader.getBitness(file_content)
            elif declared:
                # the container names the instruction set, which settles what the
                # byte heuristics below can only estimate from code density
                LOGGER.debug("Buffer's container header names %s; disassembling as that.", declared)
                architecture = declared
                if bitness is None and architecture == "aarch64":
                    bitness = 64
                elif bitness is None and architecture == "arm":
                    bitness = 32
            elif looksLikeAArch64(file_content):
                # A dump carries no container header to read the instruction set from, and
                # decoding AArch64 as x86 produces a full report whose every block is wrong.
                LOGGER.warning("Buffer contains AArch64 machine code; disassembling as aarch64 rather than intel.")
                architecture = "aarch64"
                if bitness is None:
                    bitness = 64
            elif looksLikeArm(file_content):
                LOGGER.warning("Buffer contains 32-bit ARM machine code; disassembling as arm rather than intel.")
                architecture = "arm"
                if bitness is None:
                    bitness = 32
            elif mips := looksLikeMips(file_content):
                LOGGER.warning("Buffer contains MIPS machine code; disassembling as %s rather than intel.", mips)
                architecture = mips
                if bitness is None:
                    bitness = 32
            elif ppc := looksLikePpc(file_content):
                LOGGER.warning("Buffer contains PowerPC machine code; disassembling as %s rather than intel.", ppc)
                # the backend tells 32 from 64 bit by the frames the code opens
                architecture = ppc
            else:
                unsupported_instruction_set = detectUnsupportedInstructionSet(file_content)
        architecture = architecture or "intel"
        binary_info = BinaryInfo(file_content)
        binary_info.base_addr = base_addr
        binary_info.bitness = bitness
        binary_info.is_buffer = True
        binary_info.code_areas = code_areas
        binary_info.architecture = architecture
        binary_info.oep = oep
        self.initDisassembler(binary_info.architecture)
        start = datetime.datetime.now(datetime.timezone.utc)
        try:
            if unsupported_instruction_set:
                raise RuntimeError(
                    f"The buffer holds {unsupported_instruction_set} machine code, which SMDA has no "
                    "backend for. Disassembling it as intel would return a report whose every block is "
                    "wrong, so nothing is analysed. Name an architecture explicitly to override this."
                )
            smda_report = self._disassemble(binary_info, timeout=self.config.TIMEOUT)
            if self.config.WITH_STRINGS:
                go_pclntab_offset = GoSymbolProvider(None).getPcLntabOffset(binary_info)
                string_mode = "go" if go_pclntab_offset is not None else None
                self._addStringsToReport(smda_report, binary_info.binary, mode=string_mode)
            if self.config.STORE_BUFFER:
                smda_report.buffer = binary_info.binary
        except Exception as exc:
            smda_report = self._handleDisassemblyException(
                start,
                exc,
                "An error occurred while disassembling buffer.",
            )
        return smda_report

    def _disassemble(self, binary_info, timeout=0) -> SmdaReport:
        self._start_time = datetime.datetime.now(datetime.timezone.utc)
        self._timeout = timeout
        self._last_timeout_log_second = -1
        self._timeout_reported = False
        self._ensureHashes(binary_info)
        if self.disassembler:
            # analysis builds millions of long-lived objects and almost no reference cycles, so
            # every full collection the allocations trigger walks the whole growing heap for
            # nothing; on large images that was a third of the run time
            collecting = gc.isenabled()
            # the backend lets go of its last result when it starts on the new one; this is the
            # other reference, and with it kept the two would sit next to each other until the end
            self.disassembly = None
            gc.disable()
            try:
                self.disassembly = self.disassembler.analyzeBuffer(binary_info, self._callbackAnalysisTimeout)
                return SmdaReport(self.disassembly, config=self.config)
            finally:
                if collecting:
                    gc.enable()
        if not binary_info.has_backend:
            if not binary_info.architecture:
                if binary_info.format_recognized:
                    raise RuntimeError(
                        "The container was recognized but names an instruction set SMDA has no "
                        "backend for, so there is nothing to disassemble it with."
                    )
                raise RuntimeError(
                    "Input is not a PE, ELF, Mach-O, DEX or Delphi knowledge base, so neither its "
                    "instruction set nor its load address can be read from it. A memory dump has to "
                    "be passed to disassembleBuffer() with its base address."
                )
            raise RuntimeError(f"No disassembly backend available for architecture '{binary_info.architecture}'.")
        raise RuntimeError("Disassembler backend not initialized.")

    def _createErrorReport(self, start, exception) -> SmdaReport:
        report = SmdaReport(config=self.config)
        report.smda_version = self.config.VERSION
        report.status = "error"
        report.execution_time = self._getDurationInSeconds(start, datetime.datetime.now(datetime.timezone.utc))
        report.message = traceback.format_exc()
        # stamp the report like the regular path so error reports (e.g. for
        # unsupported architectures) survive toDict()/toFile() serialization
        report.timestamp = datetime.datetime.now(datetime.timezone.utc)
        return report

    def _handleDisassemblyException(self, start, exception, log_message) -> SmdaReport:
        reraise_non_operational_exception(exception)
        LOGGER.error(log_message)
        return self._createErrorReport(start, exception)
