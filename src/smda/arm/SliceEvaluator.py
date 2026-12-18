"""A32 and T32 instruction semantics for the def-use switch evaluator (smda.common.slicing)."""

from math import inf

from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_SFT_INVALID, ARM_SFT_LSL, ARM_SFT_LSR

from smda.common.slicing import SliceEvaluator, Unresolvable, frameFloor, leaves, substitute

from .dataflow import norm_reg, written_registers
from .definitions import CALL_BASES, LOAD_MULTIPLE_BASES, pc_value, split_mnemonic

_MASK = 0xFFFFFFFF
# exits a bound check takes for an index past the last case, and the bound each one gives
# (unsigned only: a signed bound lets a negative index through)
_BOUND_EXITS = {"hi": 1, "hs": 0, "cs": 0}
# the same, for a path that reaches the dispatch through the taken side of the check, or a
# dispatch that is itself conditional (`ldrls pc, [pc, r0, lsl #2]`)
_BOUND_STAYS = {"ls": 1, "lo": 0, "cc": 0}
_BOUND_BRANCHES = ("bhi", "bhs", "bcs", "bls", "blo", "bcc")
_FLAG_ONLY = frozenset(("cmp", "cmn", "tst", "teq"))
_FLAG_WRITERS = CALL_BASES | {"svc", "msr", "vmrs"}
# a call may leave r0-r3, ip and lr changed (AAPCS32 6.1.1)
_CALL_CLOBBERED = frozenset(("r0", "r1", "r2", "r3", "ip", "lr"))
_CALLEE_SAVED = frozenset(("r4", "r5", "r6", "r7", "r8", "sb", "sl", "fp"))
# slots are followed under sp alone, and only where no other register is made to point into the frame
_FRAME = frozenset(("sp",))
_LOADS = {"ldr": (4, False), "ldrb": (1, False), "ldrh": (2, False), "ldrsb": (1, True), "ldrsh": (2, True)}
_STORES = {"str": 4, "strb": 1, "strh": 2, "strd": 8}
_EXTENDS = {"uxtb": ("and", 0xFF), "uxth": ("and", 0xFFFF), "sxtb": ("sx", 8), "sxth": ("sx", 16)}
# a mask of all ones up to here bounds an index; 0xff only zero-extends a byte
_MAX_MASK = 0x1000


class ArmSliceEvaluator(SliceEvaluator):
    def __init__(self, disassembler):
        super().__init__(disassembler, 32)
        self._state = None
        self._known = {}
        self._thumb = False
        self._condition = None
        self._interworking = False

    def useState(self, state):
        if state is not self._state:
            self._state = state
            self._known = {}
        self._frame_floor = None
        self._thumb = self._disassembler.capstone.is_thumb

    def _decode(self, address, size, mnemonic=None):
        known = self._known.get(address)
        if known is None:
            raw = self._disassembly.getBytes(address, size)
            insn = next(self._disassembler.capstone.disasm(bytes(raw), address), None) if raw else None
            if insn is None:
                return None
            # the analysis' spelling keeps the condition an instruction decoded on its own,
            # out of its IT block, has lost
            known = self._known[address] = (insn, split_mnemonic(mnemonic or insn.mnemonic))
        self._parts = known[1]
        return known[0]

    def _mayBound(self, way, jump_instruction):
        if split_mnemonic(jump_instruction[2])[1] in _BOUND_STAYS:
            return True
        previous = ""
        for instruction in way:
            mnemonic = instruction[2]
            if mnemonic.startswith(("and", "ubfx")) or (mnemonic[:3] in _BOUND_BRANCHES and previous.startswith("cmp")):
                return True
            previous = mnemonic
        return False

    @staticmethod
    def _branches(mnemonic, op_str):
        base, condition, _sets_flags = split_mnemonic(mnemonic)
        if base in ("cbz", "cbnz"):
            return True
        # a conditional return or load of pc leaves the way like a branch does
        return condition not in (None, "al") and (base in ("b", "bx") or "pc" in op_str)

    @staticmethod
    def _tests(mnemonic, op_str, key):
        base = split_mnemonic(mnemonic)[0]
        return (base in _FLAG_ONLY or base in ("cbz", "cbnz")) and key[1] in op_str.replace(",", " ").split()

    @staticmethod
    def _defines(mnemonic, op_str, key):
        base = split_mnemonic(mnemonic)[0]
        return op_str.split(",")[0] == key[1] and not (base in _FLAG_ONLY or base[:2] in ("st", "cb"))

    def _target(self, value):
        if not self._thumb:
            if value & 3:
                raise Unresolvable("entry not A32 code")
            return value
        if self._interworking and not value & 1:
            raise Unresolvable("entry leaves Thumb")
        return value & ~1

    def _register(self, insn, reg, aligned=False):
        name = norm_reg(insn.reg_name(reg))
        if name == "pc":
            return ("c", pc_value(insn.address, self._thumb, aligned=aligned))
        return ("r", name)

    def _operand(self, insn, operand, aligned=False):
        if operand.type == ARM_OP_IMM:
            return ("c", operand.imm & _MASK)
        if operand.type != ARM_OP_REG:
            raise Unresolvable("operand")
        value = self._register(insn, operand.reg, aligned)
        shift = operand.shift
        if shift.type == ARM_SFT_INVALID:
            return value
        if shift.type == ARM_SFT_LSL:
            return ("mul", value, 1 << shift.value)
        if shift.type == ARM_SFT_LSR:
            return ("shr", value, shift.value)
        raise Unresolvable("shift")

    def _memory(self, insn, operand):
        mem = operand.mem
        expr = ("add", self._register(insn, mem.base, aligned=True), ("c", mem.disp))
        if mem.index:
            index = self._register(insn, mem.index)
            if operand.shift.type == ARM_SFT_LSL:
                index = ("mul", index, 1 << operand.shift.value)
            elif operand.shift.type != ARM_SFT_INVALID:
                raise Unresolvable("shift")
            if operand.subtracted:
                index = ("mul", index, -1)
            expr = ("add", expr, index)
        return expr

    def _slot(self, insn, operand, size):
        """("m", base, displacement, size) for a frame slot (a spilled local), else None."""
        mem = operand.mem
        if mem.index:
            return None
        base = norm_reg(insn.reg_name(mem.base))
        return ("m", base, mem.disp, size) if base in _FRAME else None

    def _load(self, insn, operand, size, signed):
        slot = self._slot(insn, operand, size)
        if slot is not None:
            # a spilled local: tracked by its slot, not read from the image
            if self._frame_floor is None:
                self._frame_floor = frameFloor(self._state.instructions)
            # followed only where the function points nothing else into its frame: a frame
            # pointer is set before sp is lowered, so its offset says nothing
            if size != 4 or self._frame_floor != inf:
                raise Unresolvable("slot")
            return slot
        return ("ld", self._memory(insn, operand), size, signed)

    def _frameWrites(self, insn, base, conditional, expr, written):
        """`expr` past a write to the frame: a whole-slot `str` gives the slot its value, any
        other write to a live slot, or a move of the register it is based on, is not followed."""
        slots = leaves(expr, ("m",), set())
        if not slots:
            return expr
        if any(slot[1] in written for slot in slots):
            raise Unresolvable("frame register moves")
        operands = insn.operands
        operands = insn.operands
        if base not in _STORES:
            if base.startswith(("st", "vst", "push", "vpush")):
                # store multiple, exclusive and vector stores: not modelled
                raise Unresolvable(base)
            return expr
        destination = operands[-1]
        if destination.type != ARM_OP_MEM:
            raise Unresolvable(base)
        frame = norm_reg(insn.reg_name(destination.mem.base))
        if frame not in _FRAME:
            return expr
        if destination.mem.index:
            raise Unresolvable("indexed frame write")
        start, width = destination.mem.disp, _STORES[base]
        for live in slots:
            if live[1] != frame or not (start < live[2] + live[3] and live[2] < start + width):
                continue
            # `strd` stores two words, each a slot of its own
            if width < 4 or (live[2] - start) % 4 or conditional or insn.writeback:
                raise Unresolvable("slot overwritten")
            expr = substitute(expr, live, self._register(insn, operands[(live[2] - start) // 4].reg))
        return expr

    def _step(self, insn, expr):
        base, condition, _sets_flags = self._parts
        live = leaves(expr, ("r",), set())
        if base in CALL_BASES or base == "svc":
            if any(leaf[1] in _CALL_CLOBBERED for leaf in live):
                raise Unresolvable("call")
            return expr
        conditional = condition is not None and condition != "al"
        written = written_registers(insn, base)
        expr = self._frameWrites(insn, base, conditional, expr, written)
        live = leaves(expr, ("r",), set())
        hit = {name for name in written if ("r", name) in live}
        if not hit:
            return expr
        operands = insn.operands
        if conditional or insn.writeback or len(hit) > 1 or not operands or operands[0].type != ARM_OP_REG:
            raise Unresolvable(base)
        name = norm_reg(insn.reg_name(operands[0].reg))
        if name not in hit:
            raise Unresolvable(base)
        leaf = ("r", name)
        return substitute(expr, leaf, self._value(insn, base, operands, expr, leaf))

    def _value(self, insn, base, operands, expr, leaf):
        count = len(operands)
        if count >= 3 and operands[-1].type == ARM_OP_IMM and operands[-2].type == ARM_OP_IMM and base != "ubfx":
            # an A32 modified immediate written with an explicit rotation: not a table idiom
            raise Unresolvable("rotated immediate")
        second = operands[1] if count > 1 else None
        if base in ("mov", "movw") and count == 2:
            return self._operand(insn, second)
        if base in ("lsl", "lsr") and count == 2:
            # A32 `lsl r0, r1, #2` is a shifted `mov`; T32 `lsls r0, r1` shifts by a register
            if second.type != ARM_OP_REG or second.shift.type == ARM_SFT_INVALID:
                raise Unresolvable(base)
            return self._operand(insn, second)
        if base == "mvn" and count == 2 and second.type == ARM_OP_IMM:
            return ("c", ~second.imm & _MASK)
        if base == "movt" and count == 2 and second.type == ARM_OP_IMM:
            return ("add", ("and", leaf, 0xFFFF), ("c", (second.imm & 0xFFFF) << 16))
        if base == "adr" and count == 2 and second.type == ARM_OP_IMM:
            return ("c", (pc_value(insn.address, self._thumb, aligned=True) + second.imm) & _MASK)
        if base in ("add", "addw", "sub", "subw") and count in (2, 3):
            if count == 2:
                left, right = leaf, self._operand(insn, second)
            else:
                # T32 `add rd, pc, #imm` is `adr`: it reads the aligned pc
                aligned = self._thumb and operands[2].type == ARM_OP_IMM
                left, right = self._operand(insn, second, aligned), self._operand(insn, operands[2])
            if base.startswith("sub"):
                right = ("c", -right[1]) if right[0] == "c" else ("mul", right, -1)
            return ("add", left, right)
        if base in ("lsl", "lsr") and count == 3 and operands[2].type == ARM_OP_IMM:
            source = self._operand(insn, second)
            return ("mul", source, 1 << operands[2].imm) if base == "lsl" else ("shr", source, operands[2].imm)
        if base == "and" and count in (2, 3) and operands[-1].type == ARM_OP_IMM:
            mask = operands[-1].imm & _MASK
            if not mask & (mask + 1) and mask != 0xFF and mask < _MAX_MASK:
                index = self._maskBound(expr, leaf, mask + 1)
                if index is not None:
                    return index
            return ("and", leaf if count == 2 else self._operand(insn, second), mask)
        if base == "orr" and count in (2, 3) and operands[-1].type == ARM_OP_IMM and operands[-1].imm == 1:
            # the Thumb bit, set on an entry for the `bx` that takes it
            return ("add", ("and", leaf if count == 2 else self._operand(insn, second), _MASK - 1), ("c", 1))
        if base == "ubfx" and count == 4 and operands[2].type == operands[3].type == ARM_OP_IMM:
            low, width = operands[2].imm, operands[3].imm
            if (1 << width) <= _MAX_MASK and not (low == 0 and width == 8):
                index = self._maskBound(expr, leaf, 1 << width)
                if index is not None:
                    return index
            return ("and", ("shr", self._operand(insn, second), low), (1 << width) - 1)
        if base in _EXTENDS and count == 2 and second.type == ARM_OP_REG and second.shift.type == ARM_SFT_INVALID:
            kind, bits = _EXTENDS[base]
            return (kind, self._operand(insn, second), bits)
        if base in _LOADS and count == 2 and second.type == ARM_OP_MEM:
            return self._load(insn, second, *_LOADS[base])
        raise Unresolvable(base)

    def _dispatch(self, jump):
        base, condition, _sets_flags = self._parts
        self._condition = condition if condition != "al" else None
        if self._condition is not None and self._condition not in _BOUND_STAYS:
            raise Unresolvable("dispatch condition")
        operands = jump.operands
        self._interworking = False
        if base in ("tbb", "tbh") and operands and operands[0].type == ARM_OP_MEM and operands[0].mem.index:
            size = 1 if base == "tbb" else 2
            memory = operands[0]
            origin = jump.address + 4
            table = (
                ("c", origin)
                if norm_reg(jump.reg_name(memory.mem.base)) == "pc"
                else self._register(jump, memory.mem.base)
            )
            entry = ("ld", ("add", table, ("mul", self._register(jump, memory.mem.index), size)), size, False)
            return ("add", ("c", origin), ("mul", entry, 2))
        if not operands:
            raise Unresolvable("dispatch operand")
        if base == "bx" and operands[0].type == ARM_OP_REG:
            self._interworking = True
            return self._register(jump, operands[0].reg)
        if operands[0].type != ARM_OP_REG or norm_reg(jump.reg_name(operands[0].reg)) != "pc" or jump.writeback:
            raise Unresolvable("dispatch operand")
        count = len(operands)
        if base == "ldr" and count == 2 and operands[1].type == ARM_OP_MEM:
            self._interworking = True
            return ("ld", self._memory(jump, operands[1]), 4, False)
        if base == "mov" and count == 2:
            return self._operand(jump, operands[1])
        if base == "add" and count == 2:
            return ("add", ("c", pc_value(jump.address, self._thumb)), self._operand(jump, operands[1]))
        if base == "add" and count == 3:
            return ("add", self._operand(jump, operands[1]), self._operand(jump, operands[2]))
        raise Unresolvable("dispatch operand")

    def _boundCheck(self, way, taken, dispatch=True):
        own = _BOUND_STAYS.get(self._condition) if dispatch else None
        for position in range(len(way) - 1, -1, -1):
            base, condition, sets_flags = split_mnemonic(way[position][2])
            if base != "cmp" or condition not in (None, "al"):
                if own is not None and (sets_flags or base in _FLAG_ONLY or base in _FLAG_WRITERS):
                    # the flags the dispatch tests are not a compare's
                    own = None
                continue
            extra = own
            own = None
            if extra is None and position + 1 < len(way):
                follow, branch, _sets = split_mnemonic(way[position + 1][2])
                if follow == "b":
                    extra = (_BOUND_STAYS if position + 1 in taken else _BOUND_EXITS).get(branch)
            if extra is None:
                continue
            insn = self._decode(*way[position][:3])
            if insn is None:
                return None
            operands = insn.operands
            if len(operands) != 2 or operands[0].type != ARM_OP_REG or operands[1].type != ARM_OP_IMM:
                continue
            entries = operands[1].imm + extra
            if not 0 < entries <= self.MAX_ENTRIES:
                return None
            return position, ("r", norm_reg(insn.reg_name(operands[0].reg))), entries
        return None

    def _writers(self, state, leaf):
        writers = []
        name = leaf[1]
        if leaf[0] == "r" and name not in _CALLEE_SAVED:
            raise Unresolvable(f"unresolved {leaf}")
        moved = []
        for instruction in state.instructions:
            if name not in instruction[3]:
                continue
            insn = self._decode(*instruction[:3])
            if insn is None:
                raise Unresolvable("decode")
            base = self._parts[0]
            writes = name in written_registers(insn, base)
            if leaf[0] == "r":
                if writes:
                    writers.append(instruction[:2])
                continue
            if writes:
                # the epilogue's `add sp` and `pop` end the frame, they do not move it
                if base not in LOAD_MULTIPLE_BASES and (name != "sp" or base not in ("add", "addw")):
                    moved.append(instruction[0])
                continue
            memory = insn.operands[-1] if insn.operands else None
            if base not in _STORES or memory is None or memory.type != ARM_OP_MEM:
                continue
            if memory.mem.index or norm_reg(insn.reg_name(memory.mem.base)) != name:
                continue
            if memory.mem.disp < leaf[2] + leaf[3] and leaf[2] < memory.mem.disp + _STORES[base]:
                writers.append(instruction[:2])
        # a slot is the same memory only while the register it is based on stays put
        if not writers or (leaf[0] == "m" and (len(writers) != 1 or any(address > writers[0][0] for address in moved))):
            raise Unresolvable(f"unresolved {leaf}")
        return writers
