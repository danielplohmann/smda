"""Resolve x86 switch dispatches from what the instructions compute, not how they print.

The table arms in JumpTableAnalyzer match the operand text of a handful of compiler idioms.
This evaluator reads capstone's structured operands instead: it walks back from the dispatch,
substituting each register's definition into an expression for the branch target, until only
constants and the index the bound check tests are left. The table is then read entry by entry
for the indices the bound allows. It never guesses: no bound check, a write it does not model,
or a target that is not code, and it resolves nothing.

Expressions are small tuples:
    ("c", value)                     a constant
    ("r", register)                  a register's value at the current point of the walk
    ("m", base, displacement, size)  a stack slot's value (a spilled local)
    ("i",)                           the switch index, as the bound check saw it
    ("add", a, b), ("mul", a, k)     arithmetic
    ("and", a, mask)                 a zero extension
    ("ld", address, size, signed)    a load from the image
"""

import logging
from bisect import bisect_left
from operator import itemgetter

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_INVALID, X86_REG_RIP

from smda.intel.definitions import canonicalRegister

LOGGER = logging.getLogger(__name__)

_MAX_ENTRIES = 4096
# an expression past this is no dispatch: `add eax, eax` doubles it with every step back
_MAX_SIZE = 64
_WINDOW = 40
_FAR_WINDOW = 160
# exits a bound check takes for an index past the last case, and the bound each one gives
# (unsigned only: a signed bound lets a negative index through)
_BOUND_EXITS = {"ja": 1, "jnbe": 1, "jae": 0, "jnb": 0}
# the same, for a path that reaches the dispatch through the taken side of the check
_BOUND_STAYS = {"jbe": 1, "jna": 1, "jb": 0, "jnae": 0}
# registers a call may leave changed: cdecl/stdcall and Win64; SysV x64 adds rsi and rdi
_CALL_CLOBBERED = frozenset(("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"))
_SYSV_CALL_CLOBBERED = _CALL_CLOBBERED | {"rsi", "rdi"}
# instructions that change registers capstone does not list as written
_IMPLICIT_WRITERS = frozenset(
    (
        "int",
        "into",
        "syscall",
        "sysenter",
        "cmpxchg",
        "cmpxchg8b",
        "cmpxchg16b",
        "cpuid",
        "rdtsc",
        "rdtscp",
        "rdmsr",
        "xgetbv",
        "xlatb",
        "aam",
        "aad",
    )
)
# instructions whose memory operand comes first but is only read
_FIRST_OPERAND_READ = frozenset(("cmp", "test", "push", "bt"))
_HIGH_BYTES = frozenset(("ah", "bh", "ch", "dh"))
_FRAME = frozenset(("rbp", "rsp"))


class _Unresolvable(Exception):
    pass


def _mentions(expr, leaf):
    if expr == leaf:
        return True
    return any(isinstance(part, tuple) and _mentions(part, leaf) for part in expr[1:])


def _substitute(expr, leaf, value):
    if expr == leaf:
        return value
    if expr[0] in ("add", "mul", "ld", "and"):
        return (expr[0], *(_substitute(part, leaf, value) if isinstance(part, tuple) else part for part in expr[1:]))
    return expr


def _size(expr):
    return 1 + sum(_size(part) for part in expr[1:] if isinstance(part, tuple))


def _leaves(expr, kind, found):
    if expr[0] == kind:
        found.add(expr)
    elif expr[0] in ("add", "mul", "ld", "and"):
        for part in expr[1:]:
            if isinstance(part, tuple):
                _leaves(part, kind, found)
    return found


class SliceEvaluator:
    def __init__(self, disassembler, bitness):
        self._disassembler = disassembler
        self._disassembly = disassembler.disassembly
        self._bitness = bitness
        self._mask = (1 << bitness) - 1
        self._capstone = Cs(CS_ARCH_X86, CS_MODE_64 if bitness == 64 else CS_MODE_32)
        self._capstone.detail = True
        sysv = bitness == 64 and self._disassembly.binary_info._getLiefType() != "PE"
        self._clobbered = _SYSV_CALL_CLOBBERED if sysv else _CALL_CLOBBERED

    def _decode(self, address, size):
        raw = self._disassembler.getDisasmWindowBuffer(address, size)
        return next(self._capstone.disasm(raw, address, 1), None)

    def _family(self, insn, reg):
        name = insn.reg_name(reg)
        family = canonicalRegister(name)
        if family is None:
            raise _Unresolvable(name)
        return family

    def _memory(self, insn, operand):
        mem = operand.mem
        if mem.segment != X86_REG_INVALID:
            raise _Unresolvable("segment")
        parts = [("c", mem.disp)]
        if mem.base == X86_REG_RIP:
            parts.append(("c", insn.address + insn.size))
        elif mem.base != X86_REG_INVALID:
            parts.append(("r", self._family(insn, mem.base)))
        if mem.index != X86_REG_INVALID:
            parts.append(("mul", ("r", self._family(insn, mem.index)), mem.scale))
        expr = parts[0]
        for part in parts[1:]:
            expr = ("add", expr, part)
        return expr

    def _value(self, insn, operand):
        if operand.type == X86_OP_IMM:
            return ("c", operand.imm)
        if operand.type == X86_OP_REG:
            if operand.size < 4:
                raise _Unresolvable("narrow")
            return ("r", self._family(insn, operand.reg))
        if operand.type == X86_OP_MEM:
            return self._load(insn, operand, operand.size, False)
        raise _Unresolvable("operand")

    def _slot(self, insn, operand):
        """("m", base, displacement, size) for a frame slot (a spilled local), else None."""
        mem = operand.mem
        if mem.index != X86_REG_INVALID or mem.base == X86_REG_INVALID or mem.base == X86_REG_RIP:
            return None
        base = self._family(insn, mem.base)
        return ("m", base, mem.disp, operand.size) if base in _FRAME else None

    def _load(self, insn, operand, size, signed):
        slot = self._slot(insn, operand)
        if slot is not None:
            # a spilled local: tracked by its slot, not read from the image
            if size < 4 or signed:
                raise _Unresolvable("narrow slot")
            return slot
        return ("ld", self._memory(insn, operand), size, signed)

    def _frameWrites(self, insn, expr, written_families):
        """`expr` past a write to the frame: a whole-slot `mov` gives the slot its value, any other
        write to a live slot, or a move of the register it is based on, is not followed."""
        slots = _leaves(expr, "m", set())
        if not slots:
            return expr
        if insn.mnemonic == "enter":
            written_families = written_families | _FRAME
        if "rsp" in written_families and any(slot[1] == "rsp" for slot in slots):
            raise _Unresolvable("stack pointer moves")
        if "rbp" in written_families and any(slot[1] == "rbp" for slot in slots):
            if insn.mnemonic != "mov" or insn.op_str not in ("ebp, esp", "rbp, rsp"):
                # without a frame pointer ebp is an ordinary register: past a write to it, an
                # ebp slot names other memory
                raise _Unresolvable("frame pointer moves")
            # past the frame setup an ebp slot is the caller's: nothing written here sets it
            for slot in slots:
                if slot[1] == "rbp":
                    expr = _substitute(expr, slot, ("m", "caller") + slot[2:])
            return expr
        operands = insn.operands
        if insn.mnemonic == "lea":
            # the address of a live slot, put in a register something later stores through
            taken = self._slot(insn, operands[1])
            if (
                taken is not None
                and self._family(insn, operands[0].reg) in self._stored_through
                and any(live[1] == taken[1] and 0 <= live[2] - taken[2] < 0x40 for live in slots)
            ):
                raise _Unresolvable("store through a slot's address")
            return expr
        if not operands or operands[0].type != X86_OP_MEM:
            return expr
        destination = operands[0]
        # capstone reports many stores as reads (movq, movups, fstp, cmpxchg ...)
        if insn.mnemonic in _FIRST_OPERAND_READ:
            return expr
        slot = self._slot(insn, destination)
        if slot is None:
            if destination.mem.base not in (X86_REG_INVALID, X86_REG_RIP):
                base = self._family(insn, destination.mem.base)
                if base in _FRAME:
                    raise _Unresolvable("indexed frame write")
                self._stored_through.add(base)
            return expr
        for live in slots:
            if live[1] != slot[1] or not (slot[2] < live[2] + live[3] and live[2] < slot[2] + slot[3]):
                continue
            if live != slot or insn.mnemonic != "mov" or destination.size < 4:
                raise _Unresolvable("slot overwritten")
            expr = _substitute(expr, slot, self._value(insn, operands[1]))
        return expr

    def _pcThunkValue(self, insn):
        """The register and value a call to `mov reg, [esp]; ret` (__x86.get_pc_thunk) leaves."""
        if insn.mnemonic != "call" or insn.operands[0].type != X86_OP_IMM:
            return None
        body = self._disassembler.getDisasmWindowBuffer(insn.operands[0].imm, 4)
        if len(body) == 4 and body[0] == 0x8B and body[2] == 0x24 and body[3] == 0xC3 and body[1] & 0xC7 == 0x04:
            register = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")[(body[1] >> 3) & 7]
            return canonicalRegister(register), insn.address + insn.size
        return None

    def _step(self, insn, expr):
        """`expr` in terms of the state in front of `insn`."""
        mnemonic = insn.mnemonic
        live = _leaves(expr, "r", set())
        if mnemonic == "call":
            thunk = self._pcThunkValue(insn)
            if thunk is not None and ("r", thunk[0]) in live:
                return _substitute(expr, ("r", thunk[0]), ("c", thunk[1]))
            if any(leaf[1] in self._clobbered for leaf in live):
                raise _Unresolvable("call")
            if any(slot[1] == "rsp" for slot in _leaves(expr, "m", set())):
                raise _Unresolvable("call under a stack-pointer slot")
            return expr
        if mnemonic in _IMPLICIT_WRITERS and live:
            raise _Unresolvable(mnemonic)
        _read, written = insn.regs_access()
        written_families = {canonicalRegister(insn.reg_name(reg)) for reg in written}
        written_families.discard(None)
        # a store seen further on went through the register's later value; a lea is checked
        # against it first, and a string store writes through the value it then moves on from
        if mnemonic != "lea":
            self._stored_through -= written_families
        expr = self._frameWrites(insn, expr, written_families)
        if mnemonic == "lea":
            self._stored_through -= written_families
        live = _leaves(expr, "r", set())
        operands = insn.operands
        destination = operands[0] if operands else None
        hit = {family for family in written_families if ("r", family) in live}
        if not hit:
            return expr
        if destination is None or destination.type != X86_OP_REG or len(hit) > 1:
            raise _Unresolvable(mnemonic)
        family = self._family(insn, destination.reg)
        if family not in hit:
            raise _Unresolvable(mnemonic)
        leaf = ("r", family)
        if destination.size < 4:
            raise _Unresolvable("narrow write")
        if mnemonic == "mov":
            value = self._value(insn, operands[1])
        elif mnemonic in ("movsxd", "movsx", "movzx"):
            source = operands[1]
            if source.type == X86_OP_MEM:
                value = self._load(insn, source, source.size, mnemonic != "movzx")
            elif source.type == X86_OP_REG and mnemonic == "movzx":
                if insn.reg_name(source.reg) in _HIGH_BYTES:
                    raise _Unresolvable("high byte")
                value = ("and", ("r", self._family(insn, source.reg)), (1 << (8 * source.size)) - 1)
            else:
                raise _Unresolvable("extend reg")
        elif mnemonic == "lea":
            value = self._memory(insn, operands[1])
        elif mnemonic == "add":
            value = ("add", leaf, self._value(insn, operands[1]))
        elif mnemonic == "sub" and operands[1].type == X86_OP_IMM:
            value = ("add", leaf, ("c", -operands[1].imm))
        elif mnemonic == "shl" and operands[1].type == X86_OP_IMM:
            value = ("mul", leaf, 1 << operands[1].imm)
        elif mnemonic == "xor" and operands[1].type == X86_OP_REG and operands[1].reg == destination.reg:
            value = ("c", 0)
        else:
            raise _Unresolvable(mnemonic)
        if destination.size == 4 and self._bitness == 64:
            # a 32-bit write clears the upper half
            value = ("and", value, 0xFFFFFFFF)
        return _substitute(expr, leaf, value)

    def _boundCheck(self, near, taken):
        """(position, operand key, entries) of the compare that bounds the index, or None."""
        for position in range(len(near) - 2, -1, -1):
            if near[position][2] != "cmp":
                continue
            insn = self._decode(*near[position][:2])
            if insn is None or len(insn.operands) != 2 or insn.operands[1].type != X86_OP_IMM:
                continue
            follow = near[position + 1]
            extra = (_BOUND_STAYS if follow[0] in taken else _BOUND_EXITS).get(follow[2])
            if extra is None:
                return None
            first = insn.operands[0]
            width = first.size
            if first.type == X86_OP_REG and insn.reg_name(first.reg) not in _HIGH_BYTES:
                key = ("r", self._family(insn, first.reg))
            elif first.type == X86_OP_MEM and first.size >= 4:
                key = self._slot(insn, first)
                if key is None:
                    return None
            else:
                return None
            entries = insn.operands[1].imm + extra
            if not 0 < entries <= _MAX_ENTRIES:
                return None
            return position, key, entries, width
        return None

    def _evaluate(self, expr, index):
        kind = expr[0]
        if kind == "c":
            return expr[1]
        if kind == "i":
            return index
        if kind == "add":
            return self._evaluate(expr[1], index) + self._evaluate(expr[2], index)
        if kind == "mul":
            return self._evaluate(expr[1], index) * expr[2]
        if kind == "and":
            return self._evaluate(expr[1], index) & expr[2]
        if kind == "ld":
            address = self._evaluate(expr[1], index) & self._mask
            size, signed = expr[2], expr[3]
            base = self._disassembly.binary_info.base_addr
            raw = self._disassembly.getRawBytes(address - base, size) if address >= base else b""
            if len(raw) != size:
                raise _Unresolvable("read")
            self._reads.append((address, size))
            return int.from_bytes(raw, "little", signed=signed)
        raise _Unresolvable(kind)

    @staticmethod
    def _path(state, address, limit):
        """Up to `limit` (address, size, mnemonic) on the way into `address`, oldest first, and the
        conditional jumps the way takes the branch of. Where several ways merge, the fall-through
        one is followed; with none, the walk stops."""
        state.backtrackInstructions(address, 0)
        instructions = state.instructions
        code_refs_to = state.code_refs_to
        path = []
        taken = set()
        current = address
        while len(path) < limit:
            sources = code_refs_to.get(current)
            if not sources:
                break
            chosen = None
            for source in sources:
                position = bisect_left(instructions, source, key=itemgetter(0))
                if position == len(instructions) or instructions[position][0] != source:
                    continue
                instruction = instructions[position]
                if source + instruction[1] == current:
                    chosen = (instruction, False)
                    break
                if len(sources) == 1:
                    chosen = (instruction, True)
            if chosen is None:
                break
            path.append(chosen[0][:3])
            current = chosen[0][0]
            if chosen[1]:
                taken.add(current)
        path.reverse()
        return path, taken

    def _popsFramePointer(self, instruction):
        insn = self._decode(*instruction[:2])
        if insn is None or not insn.operands or insn.operands[0].type != X86_OP_REG:
            return False
        return self._family(insn, insn.operands[0].reg) == "rbp"

    @staticmethod
    def _popOfCallNext(insn, older):
        """The register and value of `call $+5; pop reg`, the x86 way to read the pc."""
        if (
            insn.mnemonic == "pop"
            and older is not None
            and older.mnemonic == "call"
            and older.operands[0].type == X86_OP_IMM
            and older.operands[0].imm == insn.address
            and insn.operands[0].type == X86_OP_REG
            and insn.operands[0].size >= 4
        ):
            return insn.operands[0].reg, insn.address
        return None

    def resolve(self, jump_instruction, state, is_code_pointer):
        """The targets of a bounded table dispatch, with the table reads behind them."""
        address, size = jump_instruction[0], jump_instruction[1]
        path, taken = self._path(state, address, _WINDOW)
        # the index a table needs comes from a bound check; most indirect jumps have none
        if not any(
            path[position][2] == "cmp"
            and (path[position + 1][2] in _BOUND_EXITS or path[position + 1][2] in _BOUND_STAYS)
            for position in range(len(path) - 1)
        ):
            return [], []
        jump = self._decode(address, size)
        if jump is None or not jump.operands:
            return [], []
        try:
            bound = self._boundCheck(path, taken)
            if bound is None:
                raise _Unresolvable("no bound")
            position, key, entries, width = bound
            for between in path[position + 1 :]:
                if between[2] == "leave" or (between[2] == "pop" and self._popsFramePointer(between)):
                    # the frame is torn down in front of the jump: a tail call through a table
                    raise _Unresolvable("epilogue before the dispatch")
            operand = jump.operands[0]
            if operand.type == X86_OP_MEM:
                expr = ("ld", self._memory(jump, operand), self._bitness // 8, False)
            elif operand.type == X86_OP_REG:
                expr = ("r", self._family(jump, operand.reg))
            else:
                raise _Unresolvable("dispatch operand")
            self._stored_through = set()
            current = len(path)
            extended = len(path) < _WINDOW
            while _free(expr):
                if current == 0:
                    if extended:
                        break
                    # what the table is read against (a GOT, an image base spilled to the frame)
                    # can be set up further back than the dispatch's own block
                    extended = True
                    farther = self._path(state, path[0][0], _FAR_WINDOW)[0]
                    if not farther:
                        break
                    path = farther + path
                    position += len(farther)
                    current = len(farther)
                current -= 1
                if current == position:
                    if not _mentions(expr, key):
                        raise _Unresolvable("index not the bounded value")
                    if width < 4 and not _onlyMasked(expr, key, (1 << (8 * width)) - 1):
                        # a compare on the low byte bounds only what a zero extension keeps
                        raise _Unresolvable("index wider than the bound")
                    expr = _substitute(expr, key, ("i",))
                    continue
                insn = self._decode(*path[current][:2])
                if insn is None:
                    raise _Unresolvable("decode")
                if insn.mnemonic == "pop" and current > 0:
                    pc = self._popOfCallNext(insn, self._decode(*path[current - 1][:2]))
                    if pc is not None:
                        expr = _substitute(expr, ("r", self._family(insn, pc[0])), ("c", pc[1]))
                        continue
                stepped = self._step(insn, expr)
                if stepped is not expr and _size(stepped) > _MAX_SIZE:
                    raise _Unresolvable("expression too large")
                expr = stepped
            if _free(expr):
                raise _Unresolvable(f"unresolved {expr}")
            if not _indexedLoad(expr):
                # one target computed outright (`lea r8, [rip + x]; jmp r8`) is as often a tail
                # call as a local branch, and a load without an index is a pointer, not a table
                raise _Unresolvable("no table")
            # an image the loader relocates keeps switch tables as offsets; whole addresses there
            # are label tables (computed goto) or function pointers a tail call dispatches through
            relocated = expr[0] == "ld" and self._disassembly.binary_info.isPositionIndependentElf()
            candidates = self._disassembler.fc_manager.candidates
            targets = []
            self._reads = []
            for index in range(entries):
                target = self._evaluate(expr, index) & self._mask
                if not target or not is_code_pointer(target):
                    raise _Unresolvable(f"entry {index} 0x{target:x} not code")
                if relocated and target in candidates:
                    raise _Unresolvable(f"entry {index} 0x{target:x} is a function entry")
                targets.append(target)
            return sorted(set(targets)), self._reads
        except _Unresolvable as reason:
            LOGGER.debug("slice at 0x%x unresolved: %s", address, reason)
            return [], []


def _indexedLoad(expr):
    """Whether a load in `expr` reads at an address that moves with the index: a table."""
    if expr[0] == "ld":
        return _mentions(expr[1], ("i",)) or _indexedLoad(expr[1])
    if expr[0] in ("add", "mul", "and"):
        return any(isinstance(part, tuple) and _indexedLoad(part) for part in expr[1:])
    return False


def _onlyMasked(expr, leaf, mask):
    """Whether every use of `leaf` in `expr` sits under an `and` with no bit above `mask`."""
    if expr == leaf:
        return False
    if expr[0] == "and" and expr[2] & ~mask == 0:
        return True
    return all(_onlyMasked(part, leaf, mask) for part in expr[1:] if isinstance(part, tuple))


def _free(expr):
    return bool(_leaves(expr, "r", set()) or _leaves(expr, "m", set()))
