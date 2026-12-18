"""AArch64 instruction semantics for the def-use switch evaluator (smda.common.slicing)."""

from math import inf

from capstone.arm64_const import (
    ARM64_EXT_SXTB,
    ARM64_EXT_SXTH,
    ARM64_EXT_SXTW,
    ARM64_EXT_UXTB,
    ARM64_EXT_UXTH,
    ARM64_EXT_UXTW,
    ARM64_OP_IMM,
    ARM64_OP_MEM,
    ARM64_OP_REG,
    ARM64_SFT_LSL,
)

from smda.common.slicing import SliceEvaluator, Unresolvable, frameFloor, leaves, substitute

_WORD = 0xFFFFFFFF
# exits a bound check takes for an index past the last case, and the bound each one gives
# (unsigned only: a signed bound lets a negative index through)
_BOUND_EXITS = {"b.hi": 1, "b.hs": 0, "b.cs": 0}
# the same, for a path that reaches the dispatch through the taken side of the check
_BOUND_STAYS = {"b.ls": 1, "b.lo": 0, "b.cc": 0}
_COMPARES = frozenset(("cmp", "ccmp"))
# mnemonics that test a register without giving it a new value
_TESTS = ("cmp", "cmn", "ccm", "tst", "cb", "tb")
_MASKS = frozenset(("and", "ubfx"))
# a call may leave x0-x18 and the link register changed (AAPCS64 6.1.1)
_CALL_CLOBBERED = frozenset([f"x{number}" for number in range(19)] + ["lr"])
_CALLS = frozenset(("bl", "blr", "blraa", "blrab", "blraaz", "blrabz", "svc", "hvc", "smc"))
# capstone reports the register these compare as written
_COMPARE_ALIASES = frozenset(("cmp", "cmn", "tst"))
_FRAME = frozenset(("sp", "fp"))
# capstone lists no register write for the atomics, nor the destination of an authenticated load
_UNMODELLED = ("swp", "cas", "ldadd", "ldclr", "ldeor", "ldset", "ldsm", "ldum", "ldra")
_CALLEE_SAVED = frozenset(f"x{number}" for number in range(19, 29))
_LOADS = {
    "ldr": (0, False),
    "ldur": (0, False),
    "ldrb": (1, False),
    "ldurb": (1, False),
    "ldrh": (2, False),
    "ldurh": (2, False),
    "ldrsb": (1, True),
    "ldursb": (1, True),
    "ldrsh": (2, True),
    "ldursh": (2, True),
    "ldrsw": (4, True),
    "ldursw": (4, True),
}
_STORES = {"str": 0, "stur": 0, "stp": 0, "strb": 1, "sturb": 1, "strh": 2, "sturh": 2}
_EXTENDS = {
    ARM64_EXT_UXTB: ("and", 0xFF),
    ARM64_EXT_UXTH: ("and", 0xFFFF),
    ARM64_EXT_UXTW: ("and", _WORD),
    ARM64_EXT_SXTB: ("sx", 8),
    ARM64_EXT_SXTH: ("sx", 16),
    ARM64_EXT_SXTW: ("sx", 32),
}
_EXTEND_MNEMONICS = {
    "sxtb": ("sx", 8),
    "sxth": ("sx", 16),
    "sxtw": ("sx", 32),
    "uxtb": ("and", 0xFF),
    "uxth": ("and", 0xFFFF),
}
# a mask of all ones up to here bounds an index; 0xff only zero-extends a byte
_MAX_MASK = 0x1000


_FAMILIES = {"wsp": "sp", "w29": "fp", "w30": "lr", "x29": "fp", "x30": "lr"}
_STORE_WIDTHS = {"w": 4, "x": 8, "f": 8, "l": 8, "s": 4, "d": 8, "q": 16}


def _family(name):
    family = _FAMILIES.get(name)
    if family is None:
        family = "x" + name[1:] if name[0] == "w" else name
    return family


class AArch64SliceEvaluator(SliceEvaluator):
    def __init__(self, disassembler):
        super().__init__(disassembler, 64)
        self._known = {}

    def useState(self, state):
        self._known = state.detailed_instructions
        self._state = state
        self._frame_floor = None

    @staticmethod
    def _branches(mnemonic, op_str=None):
        return mnemonic.startswith(("b.", "cb", "tb"))

    @staticmethod
    def _tests(mnemonic, op_str, key):
        if not mnemonic.startswith((*_TESTS, "subs", "ands")):
            return False
        number = key[1][1:]
        return any(name in ("x" + number, "w" + number) for name in op_str.replace(",", " ").split())

    @staticmethod
    def _boundsBelow(way, number, taken, key):
        if not 0 <= number < len(way) - 1 or way[number][2] != "cmp":
            return False
        register, _, value = way[number][3].partition(", ")
        if register[1:] != key[1][1:] or not value.startswith("#"):
            return False
        # an unsigned "higher" that holds on the way: the branch taken, or its opposite not
        return way[number + 1][2] in (_BOUND_EXITS if number + 1 in taken else _BOUND_STAYS)

    @staticmethod
    def _defines(mnemonic, op_str, key):
        number = key[1][1:]
        return op_str.split(",")[0] in ("x" + number, "w" + number) and not mnemonic.startswith(("st", *_TESTS))

    def _followed(self, slot):
        """Whether nothing the function takes the address of can overlap the slot."""
        if self._frame_floor is None:
            self._frame_floor = frameFloor(self._state.instructions, ("x29",))
        return slot[2] + slot[3] <= self._frame_floor if slot[1] == "sp" else self._frame_floor == inf

    def _read(self, address, size):
        raw = super()._read(address, size)
        if size == 8 and not any(raw):
            # lld leaves a pointer the loader relocates zero on disk: the addend is its value
            binary_info = self._disassembly.binary_info
            if not hasattr(binary_info, "_elf_relative_slots"):
                from smda.utility.ElfFileLoader import ElfFileLoader

                binary_info._elf_relative_slots = ElfFileLoader.getRelativeRelocationTargets(
                    binary_info.getLiefBinary(), binary_info.base_addr
                )
            raw = binary_info._elf_relative_slots.get(address, 0).to_bytes(8, "little")
        return raw

    def _decode(self, address, size, mnemonic=None):
        insn = self._known.get(address)
        if insn is None:
            raw = self._disassembly.getBytes(address, size)
            insn = next(self._disassembler.capstone.disasm(raw, address), None) if raw else None
            if insn is not None:
                self._known[address] = insn
        return insn

    @staticmethod
    def _mayBound(way, jump_instruction):
        previous = None
        for instruction in way:
            mnemonic = instruction[2]
            if mnemonic in _MASKS or ((mnemonic in _BOUND_EXITS or mnemonic in _BOUND_STAYS) and previous in _COMPARES):
                return True
            previous = mnemonic
        return False

    def _register(self, insn, reg):
        """The value read from a register operand: a w register is the low half of its x."""
        name = insn.reg_name(reg)
        if name in ("xzr", "wzr"):
            return ("c", 0)
        leaf = ("r", _family(name))
        return ("and", leaf, _WORD) if name[0] == "w" else leaf

    def _shifted(self, insn, operand):
        """A register operand with its extension and left shift applied."""
        value = self._register(insn, operand.reg)
        extend = _EXTENDS.get(operand.ext)
        if extend is not None:
            value = (extend[0], ("r", _family(insn.reg_name(operand.reg))), extend[1])
        if operand.shift.value:
            if operand.shift.type != ARM64_SFT_LSL:
                raise Unresolvable("shift")
            value = ("mul", value, 1 << operand.shift.value)
        return value

    def _memory(self, insn, operand):
        mem = operand.mem
        expr = ("add", ("r", _family(insn.reg_name(mem.base))), ("c", mem.disp))
        if mem.index:
            expr = ("add", expr, self._index(insn, operand))
        return expr

    def _index(self, insn, operand):
        name = insn.reg_name(operand.mem.index)
        value = ("r", _family(name))
        extend = _EXTENDS.get(operand.ext)
        if extend is not None:
            value = (extend[0], value, extend[1])
        elif name[0] == "w":
            raise Unresolvable("index extension")
        if operand.shift.value:
            if operand.shift.type != ARM64_SFT_LSL:
                raise Unresolvable("shift")
            value = ("mul", value, 1 << operand.shift.value)
        return value

    def _slot(self, insn, operand, size):
        """("m", base, displacement, size) for a frame slot (a spilled local), else None."""
        mem = operand.mem
        if mem.index:
            return None
        base = _family(insn.reg_name(mem.base))
        return ("m", base, mem.disp, size) if base in _FRAME else None

    def _load(self, insn, operand, size, signed):
        slot = self._slot(insn, operand, size)
        if slot is not None:
            # a spilled local: tracked by its slot, not read from the image
            if size < 4 or not self._followed(slot):
                raise Unresolvable("slot")
            return ("sx", slot, 32) if signed else slot
        return ("ld", self._memory(insn, operand), size, signed)

    def _frameWrites(self, insn, expr, written):
        """`expr` past a write to the frame: a whole-slot store gives the slot its value, any
        other write to a live slot, or a move of the register it is based on, is not followed."""
        slots = leaves(expr, ("m",), set())
        if not slots:
            return expr
        if any(slot[1] in written for slot in slots):
            raise Unresolvable("frame register moves")
        mnemonic = insn.mnemonic
        operands = insn.operands
        if mnemonic not in _STORES:
            if mnemonic.startswith(("st", "cas", "swp", "ldadd", "ldclr", "ldeor", "ldset", "dc")):
                # exclusive, atomic, vector and tagged stores: not modelled
                raise Unresolvable(mnemonic)
            return expr
        destination = operands[-1]
        if destination.type != ARM64_OP_MEM:
            raise Unresolvable(mnemonic)
        sources = operands[:-1]
        if any(source.type != ARM64_OP_REG for source in sources):
            raise Unresolvable(mnemonic)
        width = _STORES[mnemonic] or _STORE_WIDTHS.get(insn.reg_name(sources[0].reg)[0])
        if width is None:
            raise Unresolvable(mnemonic)
        base = _family(insn.reg_name(destination.mem.base))
        if base not in _FRAME:
            return expr
        if destination.mem.index or any(live[1] != base for live in slots):
            # sp and fp name the same frame: a slot is followed under one of them only
            raise Unresolvable("frame write")
        for number, source in enumerate(sources):
            slot = ("m", base, destination.mem.disp + number * width, width)
            for live in slots:
                if live[1] != base or not (slot[2] < live[2] + live[3] and live[2] < slot[2] + slot[3]):
                    continue
                if live != slot or width < 4:
                    raise Unresolvable("slot overwritten")
                expr = substitute(expr, slot, self._register(insn, source.reg))
        return expr

    def _step(self, insn, expr):
        mnemonic = insn.mnemonic
        live = leaves(expr, ("r",), set())
        if mnemonic in _CALLS:
            if any(leaf[1] in _CALL_CLOBBERED for leaf in live):
                raise Unresolvable("call")
            return expr
        if mnemonic.startswith(_UNMODELLED):
            raise Unresolvable(mnemonic)
        operands = insn.operands
        written = {_family(insn.reg_name(reg)) for reg in insn.regs_access()[1]}
        if mnemonic in _COMPARE_ALIASES:
            written.discard(_family(insn.reg_name(operands[0].reg)))
        if (
            not written
            and mnemonic not in _STORES
            and not self._branches(mnemonic)
            and any(o.type == ARM64_OP_REG and ("r", _family(insn.reg_name(o.reg))) in live for o in operands)
        ):
            # nothing reported written by something that is no plain store: not to be trusted
            raise Unresolvable(mnemonic)
        expr = self._frameWrites(insn, expr, written)
        live = leaves(expr, ("r",), set())
        hit = {family for family in written if ("r", family) in live}
        if not hit:
            return expr
        if insn.writeback:
            raise Unresolvable("writeback")
        if mnemonic == "ldp" and operands[2].type == ARM64_OP_MEM:
            width = 4 if insn.reg_name(operands[0].reg)[0] == "w" else 8
            for number in (0, 1):
                family = _family(insn.reg_name(operands[number].reg))
                slot = self._slot(insn, operands[2], width)
                if slot is None or not self._followed(slot):
                    raise Unresolvable("ldp")
                expr = substitute(expr, ("r", family), ("m", slot[1], slot[2] + number * width, width))
            return expr
        if not operands or operands[0].type != ARM64_OP_REG or len(hit) > 1:
            raise Unresolvable(mnemonic)
        name = insn.reg_name(operands[0].reg)
        family = _family(name)
        if family not in hit:
            raise Unresolvable(mnemonic)
        leaf = ("r", family)
        narrow = name[0] == "w"
        value = self._value(insn, mnemonic, operands, expr, leaf, narrow)
        if narrow and value[0] != "i":
            # a 32-bit write clears the upper half
            value = ("and", value, _WORD)
        return substitute(expr, leaf, value)

    def _value(self, insn, mnemonic, operands, expr, leaf, narrow):
        count = len(operands)
        second = operands[1] if count > 1 else None
        if mnemonic in ("mov", "movz") and count == 2:
            if second.type == ARM64_OP_REG:
                return self._register(insn, second.reg)
            if second.type == ARM64_OP_IMM:
                shift = second.shift.value if second.shift.type == ARM64_SFT_LSL else 0
                return ("c", (second.imm << shift) & self._mask)
        elif mnemonic == "movk" and count == 2 and second.type == ARM64_OP_IMM:
            shift = second.shift.value if second.shift.type == ARM64_SFT_LSL else 0
            return ("add", ("and", leaf, self._mask ^ (0xFFFF << shift)), ("c", second.imm << shift))
        elif mnemonic in ("adr", "adrp") and count == 2 and second.type == ARM64_OP_IMM:
            return ("c", second.imm)
        elif mnemonic in ("add", "sub", "adds", "subs") and count == 3 and second.type == ARM64_OP_REG:
            third = operands[2]
            if third.type == ARM64_OP_IMM:
                shift = third.shift.value if third.shift.type == ARM64_SFT_LSL else 0
                right = ("c", third.imm << shift)
            elif third.type == ARM64_OP_REG:
                right = self._shifted(insn, third)
            else:
                raise Unresolvable(mnemonic)
            if mnemonic.startswith("sub"):
                right = ("c", -right[1]) if right[0] == "c" else ("mul", right, -1)
            return ("add", self._register(insn, second.reg), right)
        elif mnemonic == "lsl" and count == 3 and operands[2].type == ARM64_OP_IMM:
            return ("mul", self._register(insn, second.reg), 1 << operands[2].imm)
        elif mnemonic == "lsr" and count == 3 and operands[2].type == ARM64_OP_IMM:
            return ("shr", self._register(insn, second.reg), operands[2].imm)
        elif mnemonic == "and" and count == 3 and operands[2].type == ARM64_OP_IMM:
            mask = operands[2].imm & self._mask
            if not mask & (mask + 1) and mask != 0xFF and mask < _MAX_MASK:
                index = self._maskBound(expr, leaf, mask + 1)
                if index is not None:
                    return index
            return ("and", self._register(insn, second.reg), mask)
        elif mnemonic == "ubfx" and count == 4 and operands[2].type == operands[3].type == ARM64_OP_IMM:
            low, width = operands[2].imm, operands[3].imm
            if (1 << width) <= _MAX_MASK and not (low == 0 and width == 8):
                index = self._maskBound(expr, leaf, 1 << width)
                if index is not None:
                    return index
            return ("and", ("shr", self._register(insn, second.reg), low), (1 << width) - 1)
        elif mnemonic in _EXTEND_MNEMONICS and count == 2 and second.type == ARM64_OP_REG:
            kind, bits = _EXTEND_MNEMONICS[mnemonic]
            return (kind, ("r", _family(insn.reg_name(second.reg))), bits)
        elif mnemonic in _LOADS and count == 2:
            size, signed = _LOADS[mnemonic]
            size = size or (4 if narrow else 8)
            if second.type == ARM64_OP_MEM:
                return self._load(insn, second, size, signed)
            if second.type == ARM64_OP_IMM:
                return ("ld", ("c", second.imm), size, signed)
        raise Unresolvable(mnemonic)

    def _writesRegister(self, insn, family):
        if family not in {_family(insn.reg_name(reg)) for reg in insn.regs_access()[1]}:
            return False
        return insn.mnemonic not in _COMPARE_ALIASES or _family(insn.reg_name(insn.operands[0].reg)) != family

    def _writers(self, state, leaf):
        writers = []
        if leaf[0] == "r":
            family = leaf[1]
            if family not in _CALLEE_SAVED:
                raise Unresolvable(f"unresolved {leaf}")
            names = (family, "w" + family[1:])
            for instruction in state.instructions:
                op_str = instruction[3]
                if names[0] not in op_str and names[1] not in op_str:
                    continue
                insn = self._decode(*instruction[:3])
                if insn is None:
                    raise Unresolvable("decode")
                if self._writesRegister(insn, family):
                    writers.append(instruction[:2])
        else:
            _kind, base, offset, size = leaf
            moved = []
            for instruction in state.instructions:
                op_str = instruction[3]
                if "sp" not in op_str and "x29" not in op_str:
                    continue
                insn = self._decode(*instruction[:3])
                if insn is None:
                    raise Unresolvable("decode")
                if self._writesRegister(insn, base):
                    # the epilogue's `add sp` and reload of fp end the frame, they do not move it
                    if insn.mnemonic not in ("ldp", "ldr") and (base == "fp" or insn.mnemonic != "add"):
                        moved.append(instruction[0])
                    continue
                memory = insn.operands[-1] if insn.operands else None
                if insn.mnemonic not in _STORES or memory is None or memory.type != ARM64_OP_MEM:
                    continue
                frame = _family(insn.reg_name(memory.mem.base))
                if frame in _FRAME and frame != base:
                    raise Unresolvable("frame addressed two ways")
                if memory.mem.index or frame != base:
                    continue
                width = _STORES[insn.mnemonic] or _STORE_WIDTHS.get(insn.reg_name(insn.operands[0].reg)[0], 16)
                start = memory.mem.disp
                if start < offset + size and offset < start + width * (len(insn.operands) - 1):
                    writers.append(instruction[:2])
            # the slot is the same memory only while the register it is based on stays put
            if len(writers) != 1 or any(address > writers[0][0] for address in moved):
                raise Unresolvable(f"unresolved {leaf}")
        if not writers:
            raise Unresolvable(f"unresolved {leaf}")
        return writers

    def _dispatch(self, jump):
        if jump.mnemonic != "br" or not jump.operands or jump.operands[0].type != ARM64_OP_REG:
            raise Unresolvable("dispatch operand")
        return self._register(jump, jump.operands[0].reg)

    def _boundCheck(self, way, taken, dispatch=True):
        for position in range(len(way) - 2, -1, -1):
            if way[position][2] not in _COMPARES:
                continue
            follow = way[position + 1]
            extra = (_BOUND_STAYS if position + 1 in taken else _BOUND_EXITS).get(follow[2])
            if extra is None:
                continue
            insn = self._decode(*way[position][:3])
            if insn is None:
                return None
            operands = insn.operands
            # `ccmp wn, #imm, #nzcv, cond` passes for the unsigned "in range" side only if its
            # condition held and wn compared so, as long as the flags it sets otherwise read
            # as out of range (C set, Z clear)
            if insn.mnemonic == "ccmp" and operands[2].imm & 6 != 2:
                continue
            compared = operands[:2]
            if len(compared) != 2 or compared[0].type != ARM64_OP_REG or compared[1].type != ARM64_OP_IMM:
                continue
            shift = compared[1].shift.value if compared[1].shift.type == ARM64_SFT_LSL else 0
            entries = (compared[1].imm << shift) + extra
            if not 0 < entries <= self.MAX_ENTRIES:
                return None
            return position, ("r", _family(insn.reg_name(compared[0].reg))), entries
        return None
