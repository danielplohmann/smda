import datetime
import itertools
import operator
import struct
from collections.abc import MutableMapping

from smda.common.BasicBlock import BasicBlock

_MISSING = object()


class AddressRefs(dict):
    """Maps an address to the set of addresses it references, or is referenced by.

    Nearly every instruction has exactly one entry here, its fall-through, and a set holding a
    single address costs 216 bytes. A lone address is therefore stored bare and only becomes a
    set once a second one arrives. Lookups, items() and values() still return a set, a frozenset
    for a lone address; change entries through add() and discard(). The remaining dict methods
    see the stored form.
    """

    __slots__ = ()

    def __reduce__(self):
        # dict(self) copies the stored form; pickling through items() would store frozensets
        return self.__class__, (dict(self),)

    def copy(self):
        return self.__class__(self)

    def __getitem__(self, addr):
        refs = dict.__getitem__(self, addr)
        return frozenset((refs,)) if refs.__class__ is int else refs

    def get(self, addr, default=None):
        refs = dict.get(self, addr, _MISSING)
        if refs is _MISSING:
            return default
        return frozenset((refs,)) if refs.__class__ is int else refs

    def items(self):
        for addr, refs in dict.items(self):
            yield addr, frozenset((refs,)) if refs.__class__ is int else refs

    def values(self):
        for refs in dict.values(self):
            yield frozenset((refs,)) if refs.__class__ is int else refs

    def __eq__(self, other):
        if not isinstance(other, dict):
            return NotImplemented
        return len(self) == len(other) and all(addr in other and other[addr] == refs for addr, refs in self.items())

    def __ne__(self, other):
        equal = self.__eq__(other)
        return equal if equal is NotImplemented else not equal

    __hash__ = None

    def add(self, addr, ref):
        refs = dict.get(self, addr)
        if refs is None:
            dict.__setitem__(self, addr, ref)
        elif refs.__class__ is int:
            if refs != ref:
                dict.__setitem__(self, addr, {refs, ref})
        else:
            refs.add(ref)

    def discard(self, addr, ref):
        """Remove ref from addr's entry, leaving an empty set behind as a set.discard() would."""
        refs = dict.get(self, addr)
        if refs is None or refs == ref:
            dict.__setitem__(self, addr, set())
        elif refs.__class__ is not int:
            refs.discard(ref)


_PAGE_BITS = 8
_PAGE_SIZE = 1 << _PAGE_BITS
_PAGE_MASK = _PAGE_SIZE - 1


class CodeOwners(MutableMapping):
    """Maps the address of every byte of recovered code to the start of the function owning it.

    As a dict this was the largest thing an analysis held on to: one entry and one int object
    per code byte, about 80 bytes each. Code is dense, so the owners sit in one list per 256
    addresses instead, at 8 bytes per address. The lists are kept that short so a lone
    function in the middle of data costs about what its dict entries did. It reads and writes
    like a dict, iterates in address order, and books a whole stretch with setRange().
    """

    __slots__ = ("_pages",)

    def __init__(self, owners=None):
        self._pages = {}
        if owners:
            self.update(owners)

    def __reduce__(self):
        return self.__class__, (dict(self.items()),)

    def __contains__(self, addr):
        try:
            page = self._pages.get(addr >> _PAGE_BITS)
        except TypeError:
            return False
        return page is not None and page[addr & _PAGE_MASK] is not _MISSING

    def __getitem__(self, addr):
        owner = self.get(addr, _MISSING)
        if owner is _MISSING:
            raise KeyError(addr)
        return owner

    def get(self, addr, default=None):
        try:
            page = self._pages.get(addr >> _PAGE_BITS)
        except TypeError:
            return default
        if page is None:
            return default
        owner = page[addr & _PAGE_MASK]
        return default if owner is _MISSING else owner

    def __setitem__(self, addr, owner):
        page = self._pages.get(addr >> _PAGE_BITS)
        if page is None:
            page = self._pages[addr >> _PAGE_BITS] = [_MISSING] * _PAGE_SIZE
        page[addr & _PAGE_MASK] = owner

    def setRange(self, start, end, owner):
        """Book every address in [start, end) for owner."""
        pages = self._pages
        while start < end:
            page = pages.get(start >> _PAGE_BITS)
            if page is None:
                page = pages[start >> _PAGE_BITS] = [_MISSING] * _PAGE_SIZE
            offset = start & _PAGE_MASK
            count = min(end - start, _PAGE_SIZE - offset)
            page[offset : offset + count] = [owner] * count
            start += count

    def __delitem__(self, addr):
        if self.pop(addr, _MISSING) is _MISSING:
            raise KeyError(addr)

    def pop(self, addr, *default):
        owner = self.get(addr, _MISSING)
        if owner is not _MISSING:
            self._pages[addr >> _PAGE_BITS][addr & _PAGE_MASK] = _MISSING
            return owner
        if default:
            return default[0]
        raise KeyError(addr)

    def copy(self):
        return self.__class__(self)

    def firstBooked(self, start, end):
        """The first booked address in [start, end) and its owner, or None."""
        pages = self._pages
        while start < end:
            page = pages.get(start >> _PAGE_BITS)
            offset = start & _PAGE_MASK
            stop = min(_PAGE_SIZE, offset + end - start)
            if page is not None:
                # the scan stays in C: map/compress find the first booked slot
                index = next(
                    itertools.compress(
                        itertools.count(offset), map(operator.is_not, page[offset:stop], itertools.repeat(_MISSING))
                    ),
                    None,
                )
                if index is not None:
                    return start - offset + index, page[index]
            start += stop - offset
        return None

    def runs(self):
        """The booked addresses as a list of [start, end) stretches, in address order."""
        runs = []
        run_start = None
        page_end = None
        for index in sorted(self._pages):
            base = index << _PAGE_BITS
            if run_start is not None and base != page_end:
                runs.append((run_start, page_end))
                run_start = None
            for offset, owner in enumerate(self._pages[index]):
                if owner is _MISSING:
                    if run_start is not None:
                        runs.append((run_start, base + offset))
                        run_start = None
                elif run_start is None:
                    run_start = base + offset
            page_end = base + _PAGE_SIZE
        if run_start is not None:
            runs.append((run_start, page_end))
        return runs

    def __iter__(self):
        # runs() walks every slot of every page, so iterating or len() costs a full scan each
        # time; outside a single pass, ask runs() once and keep its result
        for start, end in self.runs():
            yield from range(start, end)

    def __len__(self):
        # a full scan, see __iter__
        return sum(end - start for start, end in self.runs())

    def __bool__(self):
        return any(owner is not _MISSING for page in self._pages.values() for owner in page)

    def __repr__(self):
        return f"{self.__class__.__name__}({dict(self.items())!r})"


def rangeBooker(owners):
    """A callable(start, end, owner) that books [start, end) in owners.

    CodeOwners does it per stretch. Any other mapping, such as a plain dict set as ``ins2fn``
    or a stub's ``code_map``, gets the same entries one address at a time.
    """
    book = getattr(owners, "setRange", None)
    if book is None:

        def book(start, end, owner):
            for addr in range(start, end):
                owners[addr] = owner

    return book


def codeRuns(owners):
    """The addresses in owners as a list of [start, end) stretches, in address order."""
    runs = getattr(owners, "runs", None)
    if runs is not None:
        return runs()
    result = []
    run_start = run_end = None
    for addr in sorted(owners):
        if addr != run_end:
            if run_start is not None:
                result.append((run_start, run_end))
            run_start = addr
        run_end = addr + 1
    if run_start is not None:
        result.append((run_start, run_end))
    return result


class DisassemblyResult:
    def __init__(self):
        self.analysis_start_ts = datetime.datetime.now(datetime.timezone.utc)
        self.analysis_end_ts = self.analysis_start_ts
        self.analysis_timeout = False
        self.binary_info = None
        self.identified_alignment = 0
        self.oep = None
        self.data_map = set()
        # key: offset, value: {"type": <str>, "instruction_bytes": <hexstr>}
        self.errors = {}
        # stored as key:
        self.functions = {}
        self.recursive_functions = set()
        self.leaf_functions = set()
        self.thunk_functions = set()
        self.exported_functions = set()
        self.failed_analysis_addr = []
        self.function_borders = {}
        self.function_metadata = {}
        # stored as key: int(i.address) = (i.size, i.mnemonic, i.op_str)
        self.instructions = {}
        # key: every byte of every recovered instruction, value: start of the owning function
        self.ins2fn = CodeOwners()
        # every distinct operand string seen so far, so equal ones are one object. Their variety
        # has no bound, which is why they live here and are not interned for the whole process
        self.operand_strings = {}
        self.language = {}
        self.language_guess = None
        self.data_refs_from = {}
        self.data_refs_to = {}
        self.code_refs_from = AddressRefs()
        self.code_refs_to = AddressRefs()
        # key: address of API in target DLL, value: {referencing_addr, api_name, dll_name}
        self.apis = {}
        # key: address of the pointer slot an API was reached through, value: (dll_name, api_name)
        self.import_slots = {}
        self._api_ref_sources = {}
        self._api_refs_initialized = False
        self.addr_to_api = {}
        # address:name
        self.function_symbols = {}
        # address:string
        self.stringrefs = {}
        self.candidates = {}
        self._confidence_threshold = 0.0
        self.code_areas = []
        self.smda_version = ""

    @property
    def code_map(self):
        """The bytes covered by recovered instructions.

        The same object as ins2fn: both hold the same addresses, and only membership and the
        covered stretches are asked of this one.
        """
        return self.ins2fn

    def setBinaryInfo(self, binary_info):
        self.binary_info = binary_info
        exported = binary_info.getExportedFunctions()
        if exported is not None:
            self.exported_functions = self._normalize_export_addresses(exported, binary_info.base_addr)
        self.oep = binary_info.getOep()

    @staticmethod
    def _normalize_export_addresses(exported, base_addr):
        if not exported:
            return set()
        addresses: set = set(exported.keys()) if isinstance(exported, dict) else set(exported)
        if not addresses or not base_addr:
            return addresses
        if max(addresses) >= base_addr:
            return addresses
        return {address + base_addr for address in addresses}

    def getByte(self, addr):
        binary_info = self.binary_info
        if binary_info is None:
            return None
        if self.isAddrWithinMemoryImage(addr):
            return binary_info.binary[addr - binary_info.base_addr]
        return None

    def getRawByte(self, offset):
        binary_info = self.binary_info
        if binary_info is None:
            return None
        return binary_info.binary[offset]

    def getBytes(self, addr, num_bytes):
        binary_info = self.binary_info
        if binary_info is None:
            return None
        if self.isAddrWithinMemoryImage(addr):
            rel_start_addr = addr - binary_info.base_addr
            return binary_info.binary[rel_start_addr : rel_start_addr + num_bytes]
        return None

    def getRawBytes(self, offset, num_bytes):
        binary_info = self.binary_info
        if binary_info is None:
            return None
        return binary_info.binary[offset : offset + num_bytes]

    def setConfidenceThreshold(self, threshold):
        self._confidence_threshold = threshold

    def getConfidenceThreshold(self):
        return self._confidence_threshold

    def getAnalysisDuration(self):
        return (self.analysis_end_ts - self.analysis_start_ts).seconds + (
            (self.analysis_end_ts - self.analysis_start_ts).microseconds / 1000000.0
        )

    def getAnalysisOutcome(self):
        outcome = "ok"
        if self.analysis_timeout:
            outcome = "timeout"
        return outcome

    def getFunctions(self):
        return sorted(self.functions.keys())

    def getBlocks(self, function_addr):
        disasm_blocks = []
        if function_addr in self.functions:
            disasm_blocks = self.functions[function_addr]
        bblocks = []

        for block in disasm_blocks:
            bblock = BasicBlock()
            bblock.start_addr = block[0][0]
            bblock.end_addr = block[-1][0]
            bblock.instructions = [ins[0] for ins in block]
            if bblock.end_addr in self.code_refs_from:
                bblock.successors = list(self.code_refs_from[bblock.end_addr])
            bblocks.append(bblock)
        return bblocks

    def _transformInstruction(self, ins_tuple):
        ins_addr, _, ins_mnem, ins_ops, ins_raw_bytes = ins_tuple
        ins_hexbytes = ins_raw_bytes.hex()
        return [ins_addr, ins_hexbytes, str(ins_mnem), str(ins_ops)]

    def getBlocksAsDict(self, function_addr):
        blocks = {}
        for block in self.functions[function_addr]:
            instructions = []
            for ins in block:
                instructions.append(self._transformInstruction(ins))
            blocks[instructions[0][0]] = instructions
        return blocks

    def getInstructions(self, block):
        return block.instructions

    def getMnemonic(self, instruction_addr):
        if instruction_addr in self.instructions:
            return self.instructions[instruction_addr][0]
        return ""

    def _getContainingBlockStart(self, blocks, instruction_addr):
        for block in blocks:
            if not block:
                continue
            block_start = block[0][0]
            block_end = block[-1][0] + block[-1][1]
            if block_start <= instruction_addr < block_end:
                return block_start
        return None

    def _getExceptionSuccessors(self, func_addr, blocks):
        metadata = self.function_metadata.get(func_addr, {})
        try_ranges = metadata.get("try_ranges", [])
        if not try_ranges:
            return {}
        block_successors = {}
        for try_range in try_ranges:
            raw_targets = []
            for handler in try_range.get("handlers", []):
                target_addr = handler.get("target_addr") if isinstance(handler, dict) else None
                if target_addr is not None:
                    raw_targets.append(target_addr)
            if try_range.get("catch_all_addr") is not None:
                raw_targets.append(try_range["catch_all_addr"])
            if not raw_targets:
                continue
            normalized_targets = set()
            for target_addr in raw_targets:
                block_start = self._getContainingBlockStart(blocks, target_addr)
                if block_start is None:
                    block_start = target_addr
                normalized_targets.add(block_start)
            for block in blocks:
                if not block:
                    continue
                block_start = block[0][0]
                block_end = block[-1][0] + block[-1][1]
                if try_range["start_addr"] < block_end and block_start < try_range["end_addr"]:
                    successors = block_successors.get(block_start, set())
                    successors.update(normalized_targets)
                    block_successors[block_start] = successors
        return block_successors

    def isCode(self, addr):
        return addr in self.code_map

    def isAddrWithinMemoryImage(self, destination):
        if destination is not None:
            return (
                self.binary_info.base_addr <= destination < (self.binary_info.base_addr + self.binary_info.binary_size)
            )
        return False

    def dereferenceDword(self, addr):
        if self.isAddrWithinMemoryImage(addr):
            rel_start_addr = addr - self.binary_info.base_addr
            rel_end_addr = rel_start_addr + 4
            extracted_dword = self.binary_info.binary[rel_start_addr:rel_end_addr]
            if len(extracted_dword) < 4:
                return None
            return struct.unpack("<I", extracted_dword)[0]
        return None

    def dereferenceQword(self, addr):
        if self.isAddrWithinMemoryImage(addr):
            rel_start_addr = addr - self.binary_info.base_addr
            rel_end_addr = rel_start_addr + 8
            extracted_qword = self.binary_info.binary[rel_start_addr:rel_end_addr]
            if len(extracted_qword) < 8:
                return None
            return struct.unpack("<Q", extracted_qword)[0]
        return None

    def addCodeRefs(self, addr_from, addr_to):
        self.code_refs_from.add(addr_from, addr_to)
        self.code_refs_to.add(addr_to, addr_from)

    def mergeCodeRefs(self, code_refs_from):
        """Add every edge of a function's {addr_from: {addr_to}} map."""
        # AddressRefs.add() for both directions, written out: this runs once per edge of the
        # image, and nearly every edge is a fall-through that is the first for both its ends
        refs_from = self.code_refs_from
        refs_to = self.code_refs_to
        stored = dict.get
        for addr_from, dests in code_refs_from.items():
            for addr_to in dests:
                refs = stored(refs_from, addr_from)
                if refs is None:
                    refs_from[addr_from] = addr_to
                elif refs.__class__ is int:
                    if refs != addr_to:
                        refs_from[addr_from] = {refs, addr_to}
                else:
                    refs.add(addr_to)
                refs = stored(refs_to, addr_to)
                if refs is None:
                    refs_to[addr_to] = addr_from
                elif refs.__class__ is int:
                    if refs != addr_from:
                        refs_to[addr_to] = {refs, addr_from}
                else:
                    refs.add(addr_from)

    def removeCodeRefs(self, addr_from, addr_to):
        self.code_refs_from.discard(addr_from, addr_to)
        self.code_refs_to.discard(addr_to, addr_from)

    def addDataRefs(self, addr_from, addr_to):
        refs_from = self.data_refs_from.get(addr_from)
        if refs_from is None:
            self.data_refs_from[addr_from] = {addr_to}
        else:
            refs_from.add(addr_to)
        refs_to = self.data_refs_to.get(addr_to)
        if refs_to is None:
            self.data_refs_to[addr_to] = {addr_from}
        else:
            refs_to.add(addr_from)

    def removeDataRefs(self, addr_from, addr_to):
        refs_from = self.data_refs_from.get(addr_from, set())
        refs_from.discard(addr_to)
        self.data_refs_from[addr_from] = refs_from
        refs_to = self.data_refs_to.get(addr_to, set())
        refs_to.discard(addr_from)
        self.data_refs_to[addr_to] = refs_to

    def getBlockRefs(self, func_addr):
        """Return a normalized intra-function CFG keyed by block start."""
        if func_addr not in self.functions:
            return {}
        blocks = [block for block in self.functions[func_addr] if block]
        block_starts = {block[0][0] for block in blocks}
        block_refs = {block_start: [] for block_start in sorted(block_starts)}
        for block in blocks:
            last_ins_addr = block[-1][0]
            if last_ins_addr not in self.code_refs_from:
                continue
            verified_refs = sorted(block_starts.intersection(self.code_refs_from[last_ins_addr]))
            if verified_refs:
                block_refs[block[0][0]] = verified_refs
        # block_refs was seeded from sorted(block_starts), so it only needs re-sorting if the
        # exception pass introduced a key that was not already a block start
        added_key = False
        for block_start, successors in self._getExceptionSuccessors(func_addr, blocks).items():
            merged_successors = set(block_refs.get(block_start, []))
            merged_successors.update(successors)
            block_refs[block_start] = sorted(merged_successors)
            for successor in successors:
                if successor not in block_refs:
                    block_refs[successor] = []
                    added_key = True
        if not added_key:
            return block_refs
        return {block_start: block_refs[block_start] for block_start in sorted(block_refs)}

    def getInRefs(self, func_addr):
        in_refs = []
        if func_addr in self.code_refs_to:
            in_refs = list(self.code_refs_to[func_addr])
        return sorted(in_refs)

    def getOutRefs(self, func_addr):
        code_refs_from = self.code_refs_from
        blocks = self.functions[func_addr]
        ins_addrs = {ins[0] for block in blocks for ins in block}
        # function may be recursive
        ins_addrs.discard(func_addr)
        out_refs = {}
        # reduce outrefs to addresses within the memory image
        base_addr = self.binary_info.base_addr
        max_addr = base_addr + self.binary_info.binary_size
        for block in blocks:
            for ins in block:
                ins_addr = ins[0]
                # the stored form, so the lone fall-through of each instruction is not boxed
                dests = dict.get(code_refs_from, ins_addr)
                if dests is None:
                    continue
                if dests.__class__ is int:
                    dests = (dests,)
                external = [
                    to_addr for to_addr in dests if base_addr <= to_addr < max_addr and to_addr not in ins_addrs
                ]
                if external:
                    out_refs[ins_addr] = sorted(external)
        return out_refs

    def isRecursiveFunction(self, func_addr):
        ins_addrs = set()
        out_refs = set()
        for block in self.functions[func_addr]:
            for ins in block:
                ins_addr = ins[0]
                ins_addrs.add(ins_addr)
                if ins_addr in self.code_refs_from:
                    for to_addr in self.code_refs_from[ins_addr]:
                        out_refs.add(to_addr)
        return func_addr in out_refs

    def isLeafFunction(self, func_addr):
        ins_addrs = set()
        out_refs = set()
        for block in self.functions[func_addr]:
            for ins in block:
                ins_addr = ins[0]
                ins_addrs.add(ins_addr)
                if ins_addr in self.code_refs_from:
                    for to_addr in self.code_refs_from[ins_addr]:
                        out_refs.add(to_addr)
        return len(out_refs.difference(ins_addrs)) == 0

    def _initApiRefs(self):
        self._api_refs_initialized = True
        for api_offset in self.apis:
            api = self.apis[api_offset]
            for ref in api["referencing_addr"]:
                self.addr_to_api[ref] = "{}!{}".format(api["dll_name"], api["api_name"])

    def addApiReference(self, api_addr, referencing_addr, dll_name, api_name):
        api_entry = self.apis.get(
            api_addr,
            {"referencing_addr": [], "dll_name": dll_name, "api_name": api_name},
        )
        if api_addr not in self.apis:
            self._api_ref_sources[api_addr] = set()
        ref_sources = self._api_ref_sources.get(api_addr)
        if ref_sources is None:
            ref_sources = set(api_entry["referencing_addr"])
            self._api_ref_sources[api_addr] = ref_sources
        if referencing_addr not in ref_sources:
            ref_sources.add(referencing_addr)
            api_entry["referencing_addr"].append(referencing_addr)
        self.apis[api_addr] = api_entry
        self._api_refs_initialized = False

    def addImportSlot(self, slot_addr, dll_name, api_name):
        self.import_slots[slot_addr] = (dll_name, api_name)

    def getAllApiRefs(self):
        all_api_refs = {}
        for function_addr in self.functions:
            all_api_refs.update(self.getApiRefs(function_addr))
        return all_api_refs

    def getApiRefs(self, func_addr):
        # an explicit flag, not a truthiness test: the old guard re-walked every API on every
        # call for a binary with zero APIs, and never refreshed once the map was non-empty
        if not self._api_refs_initialized:
            self._initApiRefs()
        api_refs = {}
        for block in self.functions[func_addr]:
            for ins in block:
                if ins[0] in self.addr_to_api:
                    api_refs[ins[0]] = self.addr_to_api[ins[0]]
        return api_refs

    def addStringRef(self, func_addr, ref_addr, string):
        if func_addr not in self.stringrefs:
            self.stringrefs[func_addr] = {}
        self.stringrefs[func_addr][ref_addr] = string

    def getStringRefsForFunction(self, func_addr):
        # addr with ref: str
        if func_addr in self.stringrefs:
            return self.stringrefs[func_addr]
        return {}

    def __str__(self):
        return f"-> {self.getAnalysisDuration():5.2f}s | {len(self.functions):5d} Func (status: {self.getAnalysisOutcome()})"
