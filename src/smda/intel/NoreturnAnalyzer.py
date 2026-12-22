import logging

from smda.common.noreturn import is_noreturn_api

from .definitions import (
    CALL_INS,
    CJMP_INS,
    JMP_INS,
    LOOP_INS,
    RET_INS,
    SYSTEM_RETURN_INS,
    TRAP_INS,
    stripFlatSegmentOverride,
)

LOGGER = logging.getLogger(__name__)

# a function that never returns is a short error path in practice; a walk this long without
# settling the question is treated as "returns", the answer that changes nothing
MAX_WALK_INSTRUCTIONS = 400
MAX_CALL_DEPTH = 8
# how far ahead one decode reaches
_RUN_WINDOW = 128
# capstone decodes the whole window up front, and a run is half a window on the median: the rest
# is decoded again by the run that continues it
_RUN_COUNT = 16
# what the walk does with an instruction, decided once when it is decoded
_PLAIN, _RETURN, _TRAP, _STACK_SWITCH, _JUMP, _BRANCH, _CALL, _UNDECIDED = range(8)
# `int3` and `hlt` raise an exception a handler can resume from (anti-debug, Dridex's
# `int3; ret` API calls), and privileged or I/O instructions are what encrypted or junk bytes
# decode to: neither shows that a path ends
_RESUMABLE_INS = frozenset(
    ("int3", "hlt", "int", "into", "in", "out", "insb", "insw", "insd", "outsb", "outsw", "outsd", "cli", "sti")
)
_KINDS = {
    **dict.fromkeys(CJMP_INS, _BRANCH),
    **dict.fromkeys(LOOP_INS, _BRANCH),
    **dict.fromkeys(("jecxz", "jrcxz", "jcxz"), _BRANCH),
    **dict.fromkeys(CALL_INS, _CALL),
    **dict.fromkeys(JMP_INS, _JUMP),
    **dict.fromkeys(TRAP_INS, _TRAP),
    **dict.fromkeys(RET_INS, _RETURN),
    **dict.fromkeys(SYSTEM_RETURN_INS, _RETURN),
    **dict.fromkeys(_RESUMABLE_INS, _UNDECIDED),
}
# the instructions after which the walk leaves the run
_RUN_ENDS = frozenset((_RETURN, _TRAP, _JUMP, _STACK_SWITCH, _UNDECIDED))
_STACK_POINTERS = ("rsp, ", "esp, ")
_FRAME_POINTERS = (", rbp", ", ebp")
# a callee that opens by dropping its return address or by writing another one over it does not
# come back behind its call: the retpoline thunks of gcc and clang, which put a loop there that
# only speculation enters
_RETURN_ADDRESS_DROPS = frozenset(
    (
        ("lea", "rsp, [rsp + 8]"),
        ("lea", "esp, [esp + 4]"),
        ("add", "rsp, 8"),
        ("add", "esp, 4"),
    )
)
_RETURN_ADDRESS_WRITES = ("qword ptr [rsp], ", "dword ptr [esp], ")


class NoreturnAnalyzer:
    """Decides whether a local function can return, by walking its code ahead of the analysis.

    A call into an import is settled by the import's name. A call into the image itself names
    no API, and toolchains route their fatal paths through local functions (Rust's panic entry
    points, a static libc's `exit`, gcc's cold `.part` blocks calling `abort`), so the code after
    such a call is padding or the next function, and analysing it as fall-through pulls it into
    the caller. The walk follows every branch of the callee and calls it "noreturn" only when no
    path reaches a return and every path ends in a trap or in a call that itself never returns.
    Anything it cannot follow (an indirect jump, a decode failure, the budget) counts as returning.
    """

    def __init__(self, disassembler, backend):
        self._d = disassembler
        self._backend = backend
        self._verdicts = {}
        # walks overlap (a callee's code is walked again for every caller that is), so the
        # decode of each address is kept; and how many walks were cut short by the depth limit
        # or a cycle, whose undecided answer is then not final
        self._decoded = {}
        # and each decode as capstone gave it, for the analysis to take over: a decode of x86
        # code depends only on the bytes and the address, so it is what a fresh window gives
        self.decoded_instructions = {}
        self._cuts = 0
        # call target -> what a PE import thunk there means for the caller (False: no thunk)
        self.thunk_verdicts = {}
        # target -> (depth, noreturn verdicts found by then) of a walk a cut left undecided
        self._open = {}
        self._noreturn_found = 0

    def isSettledReturning(self, target):
        """Whether `target` already has a verdict other than noreturn."""
        verdict = self._verdicts.get(target, True)
        return verdict is not True

    def isNoreturn(self, target):
        return self._verdict(target, 0, set()) is True

    def _verdict(self, target, depth, in_progress):
        if target in self._verdicts:
            return self._verdicts[target]
        if depth > MAX_CALL_DEPTH or target in in_progress:
            self._cuts += 1
            return None
        if self._analyzedWithReturn(target):
            # the analysis already reached a return there, which the walk would find as well
            self._verdicts[target] = False
            return False
        # A walk a cut left open is walked again only from shallower, or once a noreturn verdict
        # was found since: only that can close an open path (one found returning still leaves
        # the caller returning). Otherwise mutually recursive code with something undecided in
        # it is walked again along every path, which is exponential in the call depth.
        reused = self._open.get(target)
        if reused is not None and reused[0] <= depth and reused[1] == self._noreturn_found:
            self._cuts += 1
            return None
        if self._d._analysisTimeoutTripped():
            self._cuts += 1
            return None
        cuts = self._cuts
        in_progress.add(target)
        verdict = self._walk(target, depth, in_progress)
        in_progress.discard(target)
        if verdict is not None or cuts == self._cuts:
            self._verdicts[target] = verdict
            self._noreturn_found += verdict is True
        else:
            self._open[target] = (depth, self._noreturn_found)
        return verdict

    def _analyzedWithReturn(self, target):
        blocks = self._d.disassembly.functions.get(target)
        if not blocks:
            return False
        return any(block and block[-1][2].split(" ")[-1] in RET_INS for block in blocks)

    def _decodeRun(self, capstone, addr):
        """Decode the straight run of code at `addr` in one go and keep it; the first one back.

        Starting capstone costs more than an instruction does, and the walk mostly goes on to
        the next instruction anyway. Each is kept as (size, kind, operands)."""
        decoded = self._decoded
        raw = self.decoded_instructions
        first = None
        for insn in capstone.disasm_lite(self._d.getDisasmWindowBuffer(addr, _RUN_WINDOW), addr, _RUN_COUNT):
            address, size, mnemonic, op_str = insn
            if address in decoded:
                break
            raw[address] = insn
            mnemonic = mnemonic.split(" ")[-1]
            kind = _KINDS.get(mnemonic, _PLAIN)
            if kind == _PLAIN and mnemonic == "mov" and op_str.startswith(_STACK_POINTERS):
                if not op_str.endswith(_FRAME_POINTERS):
                    kind = _STACK_SWITCH
            elif kind in (_JUMP, _CALL):
                op_str = stripFlatSegmentOverride(op_str)
            entry = decoded[address] = (size, kind, op_str)
            if first is None:
                first = entry
            if kind in _RUN_ENDS:
                break
        if first is None:
            decoded[addr] = None
        return first

    def _walk(self, start, depth, in_progress):
        d = self._d
        if not d.disassembly.isAddrWithinMemoryImage(start):
            return None
        capstone = d.capstone
        decoded_map = self._decoded
        pending = [start]
        seen = set()
        budget = MAX_WALK_INSTRUCTIONS
        undecided = False
        while pending:
            addr = pending.pop()
            while addr not in seen:
                seen.add(addr)
                budget -= 1
                if budget < 0:
                    return None
                decoded = decoded_map.get(addr, False)
                if decoded is False:
                    decoded = self._decodeRun(capstone, addr)
                if decoded is None:
                    return None
                size, kind, op_str = decoded
                if kind == _PLAIN:
                    addr += size
                    continue
                if kind == _RETURN:
                    return False
                if kind == _TRAP:
                    break
                if kind == _UNDECIDED:
                    undecided = True
                    break
                if kind == _STACK_SWITCH:
                    # a stack switch (Go's mcall and morestack, a coroutine swap) resumes its
                    # caller on another path, so not returning by `ret` says nothing
                    return None
                if kind == _JUMP:
                    if op_str.startswith("0x"):
                        addr = d.getReferencedAddr(op_str)
                        continue
                    ends = self._slotEndsPath(addr, size, op_str, depth, in_progress)
                    if ends is False:
                        return False
                    if ends is None:
                        undecided = True
                    break
                if kind == _BRANCH:
                    if op_str.startswith("0x"):
                        pending.append(d.getReferencedAddr(op_str))
                    addr += size
                    continue
                # a call
                if op_str.startswith("0x") and d.getReferencedAddr(op_str) == start:
                    # a call back into the function itself returns only if the function does
                    # by another path, which the walk decides; this path ends here
                    break
                if self._callEndsPath(addr, size, op_str, depth, in_progress):
                    break
                if op_str.startswith("0x") and self._discardsReturnAddress(d.getReferencedAddr(op_str)):
                    # where the callee goes instead is not followed
                    undecided = True
                    break
                addr += size
        return None if undecided else True

    def _discardsReturnAddress(self, target):
        """Whether the first instruction at `target` drops or overwrites the return address."""
        if self._decoded.get(target, False) is False:
            self._decodeRun(self._d.capstone, target)
        insn = self.decoded_instructions.get(target)
        if insn is None:
            return False
        _address, _size, mnemonic, op_str = insn
        if mnemonic == "mov":
            return op_str.startswith(_RETURN_ADDRESS_WRITES)
        return (mnemonic, op_str) in _RETURN_ADDRESS_DROPS

    def _callEndsPath(self, addr, size, op_str, depth, in_progress):
        if op_str.startswith("0x"):
            target = self._d.getReferencedAddr(op_str)
            slot = self._backend._resolveImportSlot(self._d, target)
            if slot is not None:
                return self._slotApiNoreturn(slot) is True
            return self._verdict(target, depth + 1, in_progress) is True
        if op_str.startswith(("qword ptr [rip", "dword ptr [0x")):
            return self._slotEndsPath(addr, size, op_str, depth, in_progress) is True
        return False

    def _slotEndsPath(self, addr, size, op_str, depth, in_progress):
        """Whether a branch through a memory slot never comes back: True / False / None (unknown)."""
        d = self._d
        if op_str.startswith("qword ptr [rip"):
            slot = addr + size + d.getReferencedAddr(op_str)
            pointee = d.disassembly.dereferenceQword(slot)
        elif op_str.startswith("dword ptr [0x"):
            slot = d.getReferencedAddr(op_str)
            pointee = d.disassembly.dereferenceDword(slot)
        else:
            return None
        api = self._slotApiNoreturn(slot, pointee)
        if api is not None:
            return api
        local = self._backend._localSlotTarget(d, slot, pointee)
        if local is None or not self._isReadOnly(slot):
            # a writable slot's initial value is not what the call reaches at run time
            return None
        return self._verdict(local, depth + 1, in_progress)

    def _isReadOnly(self, address):
        ranges = self.__dict__.get("_read_only")
        if ranges is None:
            ranges = self._read_only = _readOnlyRanges(self._d.disassembly.binary_info)
        return any(start <= address < end for start, end in ranges)

    def _slotApiNoreturn(self, slot, pointee=None):
        dll, api = self._d.resolveApi(slot, slot if pointee is None else pointee)
        if not (dll or api):
            return None
        return is_noreturn_api(api)


def _readOnlyRanges(binary_info):
    """The address ranges a running image cannot write, from its section and segment flags.

    A dump has none to show, so none of its memory counts as read-only."""
    try:
        import lief
    except ImportError:  # pragma: no cover
        return []
    parsed = binary_info.getLiefBinary()
    ranges = []
    if isinstance(parsed, lief.PE.Binary):
        base = binary_info.base_addr
        for section in parsed.sections:
            if not section.has_characteristic(lief.PE.Section.CHARACTERISTICS.MEM_WRITE):
                start = base + section.virtual_address
                ranges.append((start, start + max(section.virtual_size, section.size)))
    elif isinstance(parsed, lief.ELF.Binary):
        for segment in parsed.segments:
            relro = segment.type == lief.ELF.Segment.TYPE.GNU_RELRO
            loaded = segment.type == lief.ELF.Segment.TYPE.LOAD and not segment.has(lief.ELF.Segment.FLAGS.W)
            if relro or loaded:
                ranges.append((segment.virtual_address, segment.virtual_address + segment.virtual_size))
    return ranges
