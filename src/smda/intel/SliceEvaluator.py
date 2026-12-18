"""Resolve x86 switch dispatches from what the instructions compute, not how they print.

The table arms in JumpTableAnalyzer match the operand text of a handful of compiler idioms.
This evaluator reads capstone's structured operands instead: it walks back from the dispatch,
substituting each register's definition into an expression for the branch target, until only
constants and the index the bound check tests are left. The table is then read entry by entry
for the indices the bound allows. It never guesses: no bound check, a write it does not model,
or a target that is not code, and it resolves nothing.

The walk and the table read are smda.common.slicing's; this is the x86 instruction semantics.
"""

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_INVALID, X86_REG_RIP

from smda.common.slicing import INDEX, Unresolvable, indexedLoad, leaves, size, substitute
from smda.common.slicing import SliceEvaluator as _SliceEvaluator
from smda.intel.definitions import canonicalRegister

# tests/testSliceEvaluator.py measures the walk through these names
_size = size
_MAX_SIZE = _SliceEvaluator.MAX_SIZE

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


def _onlyMasked(expr, leaf, mask):
    """Whether every use of `leaf` in `expr` sits under an `and` with no bit above `mask`."""
    if expr == leaf:
        return False
    if expr[0] == "and" and expr[2] & ~mask == 0:
        return True
    return all(_onlyMasked(part, leaf, mask) for part in expr[1:] if isinstance(part, tuple))


class SliceEvaluator(_SliceEvaluator):
    def __init__(self, disassembler, bitness):
        super().__init__(disassembler, bitness)
        self._capstone = Cs(CS_ARCH_X86, CS_MODE_64 if bitness == 64 else CS_MODE_32)
        self._capstone.detail = True
        sysv = bitness == 64 and self._disassembly.binary_info._getLiefType() != "PE"
        self._clobbered = _SYSV_CALL_CLOBBERED if sysv else _CALL_CLOBBERED

    def _decode(self, address, size, mnemonic=None):
        raw = self._disassembler.getDisasmWindowBuffer(address, size)
        return next(self._capstone.disasm(raw, address, 1), None)

    def _family(self, insn, reg):
        name = insn.reg_name(reg)
        family = canonicalRegister(name)
        if family is None:
            raise Unresolvable(name)
        return family

    def _memory(self, insn, operand):
        mem = operand.mem
        if mem.segment != X86_REG_INVALID:
            raise Unresolvable("segment")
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
                raise Unresolvable("narrow")
            return ("r", self._family(insn, operand.reg))
        if operand.type == X86_OP_MEM:
            return self._load(insn, operand, operand.size, False)
        raise Unresolvable("operand")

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
                raise Unresolvable("narrow slot")
            return slot
        return ("ld", self._memory(insn, operand), size, signed)

    def _frameWrites(self, insn, expr, written_families):
        """`expr` past a write to the frame: a whole-slot `mov` gives the slot its value, any other
        write to a live slot, or a move of the register it is based on, is not followed."""
        slots = leaves(expr, ("m",), set())
        if not slots:
            return expr
        if insn.mnemonic == "enter":
            written_families = written_families | _FRAME
        if "rsp" in written_families and any(slot[1] == "rsp" for slot in slots):
            raise Unresolvable("stack pointer moves")
        if "rbp" in written_families and any(slot[1] == "rbp" for slot in slots):
            if insn.mnemonic != "mov" or insn.op_str not in ("ebp, esp", "rbp, rsp"):
                # without a frame pointer ebp is an ordinary register: past a write to it, an
                # ebp slot names other memory
                raise Unresolvable("frame pointer moves")
            # past the frame setup an ebp slot is the caller's: nothing written here sets it
            for slot in slots:
                if slot[1] == "rbp":
                    expr = substitute(expr, slot, ("m", "caller") + slot[2:])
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
                raise Unresolvable("store through a slot's address")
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
                    raise Unresolvable("indexed frame write")
                self._stored_through.add(base)
            return expr
        for live in slots:
            if live[1] != slot[1] or not (slot[2] < live[2] + live[3] and live[2] < slot[2] + slot[3]):
                continue
            if live != slot or insn.mnemonic != "mov" or destination.size < 4:
                raise Unresolvable("slot overwritten")
            expr = substitute(expr, slot, self._value(insn, operands[1]))
        return expr

    def _callsNext(self, insn):
        """Whether the instruction in front of `insn` on the way is a call to it, placed right
        before it: `call $+5`."""
        if self._behind is None or self._behind[0] + self._behind[1] != insn.address:
            return False
        older = self._decode(*self._behind[:3])
        return (
            older is not None
            and older.mnemonic == "call"
            and older.operands[0].type == X86_OP_IMM
            and older.operands[0].imm == insn.address
        )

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
        live = leaves(expr, ("r",), set())
        if (
            mnemonic == "pop"
            and insn.operands[0].type == X86_OP_REG
            and insn.operands[0].size >= 4
            and self._callsNext(insn)
        ):
            # `call $+5; pop reg`, the x86 way to read the pc
            return substitute(expr, ("r", self._family(insn, insn.operands[0].reg)), ("c", insn.address))
        if mnemonic == "call":
            thunk = self._pcThunkValue(insn)
            if thunk is not None and ("r", thunk[0]) in live:
                return substitute(expr, ("r", thunk[0]), ("c", thunk[1]))
            if any(leaf[1] in self._clobbered for leaf in live):
                raise Unresolvable("call")
            if any(slot[1] == "rsp" for slot in leaves(expr, ("m",), set())):
                raise Unresolvable("call under a stack-pointer slot")
            return expr
        if mnemonic in _IMPLICIT_WRITERS and live:
            raise Unresolvable(mnemonic)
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
        live = leaves(expr, ("r",), set())
        operands = insn.operands
        destination = operands[0] if operands else None
        hit = {family for family in written_families if ("r", family) in live}
        if not hit:
            return expr
        if destination is None or destination.type != X86_OP_REG or len(hit) > 1:
            raise Unresolvable(mnemonic)
        family = self._family(insn, destination.reg)
        if family not in hit:
            raise Unresolvable(mnemonic)
        leaf = ("r", family)
        if destination.size < 4:
            raise Unresolvable("narrow write")
        if mnemonic == "mov":
            value = self._value(insn, operands[1])
        elif mnemonic in ("movsxd", "movsx", "movzx"):
            source = operands[1]
            if source.type == X86_OP_MEM:
                value = self._load(insn, source, source.size, mnemonic != "movzx")
            elif source.type == X86_OP_REG and mnemonic == "movzx":
                if insn.reg_name(source.reg) in _HIGH_BYTES:
                    raise Unresolvable("high byte")
                value = ("and", ("r", self._family(insn, source.reg)), (1 << (8 * source.size)) - 1)
            else:
                raise Unresolvable("extend reg")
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
            raise Unresolvable(mnemonic)
        if destination.size == 4 and self._bitness == 64:
            # a 32-bit write clears the upper half
            value = ("and", value, 0xFFFFFFFF)
        return substitute(expr, leaf, value)

    def _boundCheck(self, way, taken):
        for position in range(len(way) - 2, -1, -1):
            if way[position][2] != "cmp":
                continue
            insn = self._decode(*way[position][:3])
            if insn is None or len(insn.operands) != 2 or insn.operands[1].type != X86_OP_IMM:
                continue
            extra = (_BOUND_STAYS if position + 1 in taken else _BOUND_EXITS).get(way[position + 1][2])
            if extra is None:
                break
            first = insn.operands[0]
            if first.type == X86_OP_REG and insn.reg_name(first.reg) not in _HIGH_BYTES:
                key = ("r", self._family(insn, first.reg))
            elif first.type == X86_OP_MEM and first.size >= 4:
                key = self._slot(insn, first)
                if key is None:
                    break
            else:
                break
            entries = insn.operands[1].imm + extra
            if not 0 < entries <= self.MAX_ENTRIES:
                break
            for between in way[position + 1 :]:
                if between[2] == "leave" or (between[2] == "pop" and self._popsFramePointer(between)):
                    # the frame is torn down in front of the jump: a tail call through a table
                    raise Unresolvable("epilogue before the dispatch")
            self._width = first.size
            return position, key, entries
        raise Unresolvable("no bound")

    def _onlyBound(self, way, taken, bound):
        # compilers split x86 switches by range and branch on other things between the bound
        # and the dispatch; the last compare is the bound all the same
        return bound

    def _popsFramePointer(self, instruction):
        insn = self._decode(*instruction[:3])
        if insn is None or not insn.operands or insn.operands[0].type != X86_OP_REG:
            return False
        return self._family(insn, insn.operands[0].reg) == "rbp"

    @staticmethod
    def _mayBound(way, jump_instruction):
        return any(
            way[position][2] == "cmp" and (way[position + 1][2] in _BOUND_EXITS or way[position + 1][2] in _BOUND_STAYS)
            for position in range(len(way) - 1)
        )

    def _dispatch(self, jump):
        self._stored_through = set()
        operand = jump.operands[0] if jump.operands else None
        if operand is not None and operand.type == X86_OP_MEM:
            return ("ld", self._memory(jump, operand), self._bitness // 8, False)
        if operand is not None and operand.type == X86_OP_REG:
            return ("r", self._family(jump, operand.reg))
        raise Unresolvable("dispatch operand")

    def _accept(self, expr):
        if not indexedLoad(expr):
            # one target computed outright (`lea r8, [rip + x]; jmp r8`) is as often a tail
            # call as a local branch, and a load without an index is a pointer, not a table
            raise Unresolvable("no table")
        if self._width < 4 and not _onlyMasked(expr, INDEX, (1 << (8 * self._width)) - 1):
            # a compare on the low byte bounds only what a zero extension keeps
            raise Unresolvable("index wider than the bound")
        # an image the loader relocates keeps switch tables as offsets; whole addresses there
        # are label tables (computed goto) or function pointers a tail call dispatches through
        self._relocated = expr[0] == "ld" and self._disassembly.binary_info.isPositionIndependentElf()

    def _target(self, value):
        if self._relocated and value in self._disassembler.fc_manager.candidates:
            raise Unresolvable(f"entry 0x{value:x} is a function entry")
        return value
