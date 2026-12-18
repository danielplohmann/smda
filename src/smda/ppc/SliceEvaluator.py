"""PowerPC instruction semantics for the def-use switch evaluator (smda.common.slicing).

Instructions are read off their word (definitions.py): capstone 5 reports no register
accesses for PowerPC. A dispatch is `mtctr rN; bctr`, so the walk starts at the count register.
"""

from math import inf

from smda.common.slicing import INDEX, SliceEvaluator, Unresolvable, leaves, mentions, reaches, substitute

from .definitions import (
    BCTR,
    CALL_CLOBBERED,
    CALLS,
    FLOW_COND,
    FLOW_COND_RETURN,
    INSTRUCTION_SIZE,
    NOT_BRANCHES,
    REG_CTR,
    REG_FP,
    REG_LR,
    REG_SP,
    REG_TOC,
    SC,
    UNCONDITIONAL_MNEMONICS,
    flowOf,
    getPcSkip,
    ra_field,
    rb_field,
    rt_field,
    signed16,
    writtenRegisters,
    xo_field,
)

_WORD = 0xFFFFFFFF
_QUAD = 0xFFFFFFFFFFFFFFFF
# a mask of all ones up to here bounds an index; 0xff only zero-extends a byte
_MAX_MASK = 0x1000
# opcode -> (size, signed) of the loads off a base register and a displacement
_LOADS = {32: (4, False), 34: (1, False), 40: (2, False), 42: (2, True)}
# extended opcode -> (size, signed) of the indexed loads
_INDEXED_LOADS = {23: (4, False), 87: (1, False), 279: (2, False), 343: (2, True), 21: (8, False), 341: (4, True)}
_EXTENSIONS = {986: 32, 922: 16, 954: 8}
# opcode -> bytes written, of the stores off a base register and a displacement
_STORES = {36: 4, 37: 4, 38: 1, 39: 1, 44: 2, 45: 2, 52: 4, 53: 4, 54: 8, 55: 8, 62: 8}
_INDEXED_STORES = frozenset((149, 151, 181, 183, 215, 247, 407, 439, 660, 662, 663, 695, 727, 759, 918, 983))
# how far in front of a conditional branch its compare is looked for
_COMPARE_REACH = 16
# instructions the walks of one function may look at, a few seconds of work: hostile code can
# make every register branch look through the whole function
_BUDGET = 1 << 24
_IMMEDIATE_COMPARES = frozenset(("cmpwi", "cmplwi", "cmpdi", "cmpldi", "cmpi", "cmpli"))
_MASK_MNEMONICS = ("rlwinm", "rldic", "clrl", "andi", "slwi", "sldi", "srwi", "srdi")


class ImportSlot(Exception):
    """A load from a slot the loader fills with an import's address."""

    def __init__(self, slot):
        super().__init__(slot)
        self.slot = slot


def _conditional(word):
    """(CR field, CR bit, leaves if set) of a `bc` or a conditional return that tests a
    condition bit alone, or None."""
    if word & 1 or word & 0x02800000 != 0x00800000:
        return None
    if word >> 26 != 16 and (word >> 26 != 19 or xo_field(word) != 16):
        return None
    return (word >> 18) & 7, (word >> 16) & 3, bool(word & 0x01000000)


def _recorded(word):
    """The register whose new value a record form (`or.`, `andi.`, `addic.`) compares with
    zero in cr0, or None."""
    opcode = word >> 26
    if opcode not in (13, 28, 29) and not (opcode in (20, 21, 23, 30, 31) and word & 1):
        return None
    written = [register for register in writtenRegisters(word) if isinstance(register, int)]
    return written[0] if len(written) == 1 else None


def _writesConditionField(word, field):
    opcode = word >> 26
    if opcode in (10, 11):
        return (word >> 23) & 7 == field
    if opcode in (13, 28, 29):
        return field == 0
    if opcode in (16, 17, 18, 19):
        # a call, or an operation on the condition register itself
        return bool(word & 1) or opcode in (17, 19)
    if opcode == 31:
        extended = xo_field(word)
        if extended in (0, 32):
            return (word >> 23) & 7 == field
        return extended == 144 or (field == 0 and bool(word & 1))
    if opcode in (20, 21, 23, 30):
        return field == 0 and bool(word & 1)
    if opcode in (59, 63):
        # a floating-point compare or test names its field; the rest records in cr1 at most
        if (word >> 1) & 0x1F in (0, 2, 4):
            return (word >> 23) & 7 == field
        return field == 1 and bool(word & 1)
    return opcode == 4


class PpcSliceEvaluator(SliceEvaluator):
    def __init__(self, disassembler):
        super().__init__(disassembler, disassembler.disassembly.binary_info.bitness)
        self.BYTEORDER = disassembler.byteorder
        self._state = None
        self._toc = None
        self._frame_floor = None
        self._reached_in = None
        self._reached = {}
        self._bounds = []
        self._signed_bounds = []
        self._floors = []
        # set while constant() asks for one value: a variable's initial value is not one
        self._single = False

    def useState(self, state):
        """Whether the function has walks left to spend."""
        # every walk looks its way up in the instructions decoded so far, which costs a
        # sixteenth of following them
        state.slice_cost += len(state.instructions) >> 4
        if state.slice_cost > _BUDGET:
            return False
        self._state = state
        self._toc = self._disassembler.fc_manager.module_toc
        self._frame_floor = None
        return True

    def constant(self, state, address, leaf):
        """Like the base class; ("api", slot) where the value is loaded from an import's slot."""
        if not self.useState(state):
            return None
        self._single = True
        try:
            return super().constant(state, address, leaf)
        except ImportSlot as found:
            return "api", found.slot
        finally:
            self._single = False

    def _read(self, address, size):
        d = self._disassembler
        if self._single:
            if d.backend.importAt(d, address) is not None:
                raise ImportSlot(address)
            if d.fc_manager.isVariable(address):
                raise Unresolvable("variable")
        raw = super()._read(address, size)
        if size == self._bitness // 8 and not any(raw):
            # a pointer the loader relocates can be zero on disk: the addend is its value
            target = d.fc_manager.relativeTarget(address)
            if target is not None:
                raw = target.to_bytes(size, self.BYTEORDER)
        return raw

    def _evaluate(self, expr, index):
        if expr[0] == "or":
            return self._evaluate(expr[1], index) | expr[2]
        return super()._evaluate(expr, index)

    # --- instructions ---------------------------------------------------------
    def _decode(self, address, size, mnemonic=None):
        del mnemonic
        raw = self._disassembly.getBytes(address, size)
        if not raw or len(raw) != INSTRUCTION_SIZE:
            return None
        return address, int.from_bytes(raw, self.BYTEORDER)

    def _word(self, instruction):
        return int.from_bytes(instruction[4], self.BYTEORDER)

    @staticmethod
    def _branches(mnemonic, op_str=None):
        return mnemonic[0] == "b" and mnemonic not in UNCONDITIONAL_MNEMONICS and mnemonic not in NOT_BRANCHES

    @staticmethod
    def _tests(mnemonic, op_str, key):
        # a compare with another register says nothing a table's length could follow from
        if mnemonic not in _IMMEDIATE_COMPARES and not mnemonic.endswith("."):
            return False
        return f"r{key[1]}" in op_str.replace(",", " ").split()

    @staticmethod
    def _defines(mnemonic, op_str, key):
        return op_str.split(",")[0] == f"r{key[1]}" and not mnemonic.startswith(("st", "cmp", "mt", "t"))

    @staticmethod
    def _mayBound(way, jump_instruction):
        return any(
            instruction[2].startswith("cmpl") or instruction[2].startswith(_MASK_MNEMONICS) for instruction in way
        )

    def _dispatch(self, jump):
        if jump[1] != BCTR:
            raise Unresolvable("dispatch")
        return ("r", REG_CTR)

    def _reg(self, number):
        if number == REG_TOC and self._toc is not None:
            return ("c", self._toc)
        return ("r", number)

    def _low(self, value):
        """The low 32 bits of a value, which a 32-bit register holds anyway."""
        return ("and", value, _WORD) if self._bitness == 64 else value

    def _frameRegisters(self):
        return (REG_SP, REG_FP) if self._state.frame_pointer else (REG_SP,)

    def _frameFloor(self):
        """The lowest frame offset the function takes the address of (see slicing.frameFloor):
        a store through such an address may hit any slot from there up."""
        frame = self._frameRegisters()
        floor = inf
        for instruction in self._state.instructions:
            word = self._word(instruction)
            opcode = word >> 26
            if opcode == 14 and ra_field(word) in frame and rt_field(word) not in frame:
                floor = min(floor, signed16(word))
            elif opcode == 15 and ra_field(word) in frame:
                return -inf
            elif opcode == 31 and xo_field(word) in (266, 444):
                target = rt_field(word) if xo_field(word) == 266 else ra_field(word)
                sources = (ra_field(word), rb_field(word)) if xo_field(word) == 266 else (rt_field(word),)
                if target not in frame and any(source in frame for source in sources):
                    if xo_field(word) == 266:
                        return -inf
                    floor = min(floor, 0)
        return floor

    def _followed(self, slot):
        """Whether nothing the function takes the address of can overlap the slot."""
        if self._frame_floor is None:
            self._frame_floor = self._frameFloor()
        return slot[2] + slot[3] <= self._frame_floor

    def _load(self, base, displacement, size, signed):
        if base in self._frameRegisters():
            slot = ("m", base, displacement, size)
            return ("sx", slot, 8 * size) if signed else slot
        address = ("add", self._reg(base) if base else ("c", 0), ("c", displacement))
        return ("ld", address, size, signed)

    def _frameWrites(self, word, expr):
        """`expr` past a write to the frame: a whole-slot store gives the slot its value, any
        other write to a live slot, or a move of the register it is based on, is not followed."""
        slots = leaves(expr, ("m",), set())
        if not slots:
            return expr
        written = writtenRegisters(word)
        if any(slot[1] in written for slot in slots):
            raise Unresolvable("frame register moves")
        opcode = word >> 26
        frame = self._frameRegisters()
        # a store through a pointer may hit a slot the function took the address of
        exposed = not all(self._followed(slot) for slot in slots)
        if opcode == 31 and xo_field(word) in _INDEXED_STORES:
            if exposed or ra_field(word) in frame or rb_field(word) in frame:
                raise Unresolvable("indexed frame write")
            return expr
        base = ra_field(word)
        if opcode == 47:
            width = INSTRUCTION_SIZE * (32 - rt_field(word))
        elif opcode in _STORES and (opcode != 62 or not word & 2):
            width = _STORES[opcode]
        else:
            return expr
        if base not in frame:
            if exposed:
                raise Unresolvable("store may hit the slot")
            return expr
        if any(live[1] != base for live in slots):
            # r1 and r31 name the same frame: a slot is followed under one of them only
            raise Unresolvable("frame write")
        start = signed16(word) & (~3 if opcode == 62 else ~0)
        for live in slots:
            if not (start < live[2] + live[3] and live[2] < start + width):
                continue
            if opcode not in (36, 62) or (start, width) != live[2:]:
                raise Unresolvable("slot overwritten")
            value = self._reg(rt_field(word))
            expr = substitute(expr, live, self._low(value) if width == 4 else value)
        return expr

    def _step(self, insn, expr):
        address, word = insn
        live = leaves(expr, ("r",), set())
        if flowOf(word) in CALLS or word == SC:
            if getPcSkip(word, self._disassembler.wordAt, address):
                # position-independent code reading its own address
                return substitute(expr, ("r", REG_LR), ("c", address + INSTRUCTION_SIZE))
            if any(leaf[1] in CALL_CLOBBERED for leaf in live):
                raise Unresolvable("call")
            if not all(self._followed(slot) for slot in leaves(expr, ("m",), set())):
                raise Unresolvable("call may write the slot")
            return expr
        behind = self._behind
        # gcc -O0 moves a doubleword through a float register: `lfd f0, D(r1); stfd f0, D(r1)`
        # stores back what it has just loaded. Only the `lfd` right in front counts, also where
        # a walk does not say what lies behind
        if (
            word >> 26 == 54
            and behind is not None
            and behind[0] + behind[1] == address
            and self._disassembler.wordAt(behind[0]) == word ^ (4 << 26)
        ):
            return expr
        expr = self._frameWrites(word, expr)
        hit = [register for register in writtenRegisters(word) if ("r", register) in live]
        if not hit:
            return expr
        if len(hit) > 1:
            raise Unresolvable("two registers written")
        leaf = ("r", hit[0])
        return substitute(expr, leaf, self._value(word, expr, leaf))

    def _indexMask(self, expr, leaf, low, shift):
        """The index, scaled, if a mask of `low` on the value shifted left by `shift` may bound it."""
        if low & (low + 1) or low == 0xFF or not 0 < low < _MAX_MASK:
            return None
        index = self._maskBound(expr, leaf, low + 1)
        if index is None:
            return None
        return ("mul", index, 1 << shift) if shift else index

    def _rotated(self, expr, leaf, source, shift, mask, width):
        """A rotate left by `shift` under `mask`, where that is a shift and a mask."""
        full = _QUAD if width == 64 else _WORD
        if not shift:
            return self._indexMask(expr, leaf, mask, 0) or ("and", source, mask)
        if not mask & ((1 << shift) - 1):
            index = self._indexMask(expr, leaf, mask >> shift, shift)
            if index is not None:
                return index
            if mask == (full << shift) & full and width == self._bitness:
                return ("mul", source, 1 << shift)
            # masked first, then scaled: the form _alias() gives a compared copy of the value
            return ("mul", ("and", source, mask >> shift), 1 << shift)
        right = width - shift
        if not mask & ~(full >> right):
            narrowed = ("and", source, _WORD) if width == 32 and self._bitness == 64 else source
            return ("and", ("shr", narrowed, right), mask)
        raise Unresolvable("rotate")

    def _value(self, word, expr, leaf):
        opcode = word >> 26
        rt, ra, rb = rt_field(word), ra_field(word), rb_field(word)
        if opcode in (14, 15):
            immediate = signed16(word) << (16 if opcode == 15 else 0)
            return ("add", self._reg(ra), ("c", immediate)) if ra else ("c", immediate)
        if opcode in (24, 25):
            immediate = (word & 0xFFFF) << (16 if opcode == 25 else 0)
            return ("or", self._reg(rt), immediate) if immediate else self._reg(rt)
        if opcode == 28:
            return self._rotated(expr, leaf, self._reg(rt), 0, word & 0xFFFF, self._bitness)
        if opcode in _LOADS:
            return self._load(ra, signed16(word), *_LOADS[opcode])
        if opcode == 58 and word & 3 != 1:
            return self._load(ra, signed16(word) & ~3, *((8, False) if not word & 3 else (4, True)))
        if opcode == 21:
            begin, end = (word >> 6) & 0x1F, (word >> 1) & 0x1F
            if begin > end:
                raise Unresolvable("wrapping mask")
            mask = (_WORD >> begin) & (_WORD << (31 - end)) & _WORD
            return self._rotated(expr, leaf, self._reg(rt), rb, mask, 32)
        if opcode == 30:
            shift = rb | ((word & 2) << 4)
            bound = ((word >> 6) & 0x1F) | (word & 0x20)
            variant = (word >> 2) & 7
            if variant == 0:
                mask = _QUAD >> bound
            elif variant == 1:
                mask = (_QUAD << (63 - bound)) & _QUAD
            elif variant == 2:
                mask = (_QUAD >> bound) & (_QUAD << shift) & _QUAD
            else:
                raise Unresolvable("rotate")
            return self._rotated(expr, leaf, self._reg(rt), shift, mask, 64)
        if opcode == 31:
            extended = xo_field(word)
            if extended == 444 and rt == rb:
                return self._reg(rt)
            if extended == 266:
                return ("add", self._reg(ra), self._reg(rb))
            if extended == 40:
                return ("add", self._reg(rb), ("mul", self._reg(ra), -1))
            if extended in _INDEXED_LOADS:
                size, signed = _INDEXED_LOADS[extended]
                return ("ld", ("add", self._reg(ra) if ra else ("c", 0), self._reg(rb)), size, signed)
            if extended in _EXTENSIONS:
                return ("sx", self._reg(rt), _EXTENSIONS[extended])
            if extended == 339:
                spr = ra | (rb << 5)
                if spr in (8, 9):
                    return ("r", REG_LR if spr == 8 else REG_CTR)
            if extended == 467:
                return self._reg(rt)
        raise Unresolvable(f"0x{word:08x}")

    # --- kept values ------------------------------------------------------------
    def _writers(self, state, leaf):
        instructions = state.instructions
        if state.slice_cost > _BUDGET:
            raise Unresolvable("budget")
        if leaf[0] == "r":
            writers = state.register_writers.get(leaf[1], [])
        else:
            if not self._followed(leaf):
                raise Unresolvable(f"unresolved {leaf}")
            _kind, base, offset, size = leaf
            moved = []
            writers = []
            state.slice_cost += len(instructions)
            for instruction in instructions:
                word = self._word(instruction)
                opcode = word >> 26
                if base in writtenRegisters(word):
                    # the epilogue's `addi r1` and the reload of r31 end the frame, they do not move it
                    if opcode not in (14, 32, 58) and word != 0x7D615B78:
                        moved.append(instruction[0])
                    continue
                width = INSTRUCTION_SIZE * (32 - rt_field(word)) if opcode == 47 else _STORES.get(opcode)
                if width is None or ra_field(word) != base or (opcode == 62 and word & 2):
                    continue
                start = signed16(word) & (~3 if opcode == 62 else ~0)
                if start < offset + size and offset < start + width:
                    writers.append(instruction[:2])
            # the slot is the same memory only while the register it is based on stays put
            if len(writers) != 1 or any(address > writers[0][0] for address in moved):
                raise Unresolvable(f"unresolved {leaf}")
        if not writers:
            raise Unresolvable(f"unresolved {leaf}")
        return writers

    def _reaches(self, state, source, address):
        # what a write reaches is asked for every use of the register: kept while the function
        # does not grow, which is all through the pass over the calls nothing resolved before
        version = (state, len(state.instructions))
        if version != self._reached_in:
            self._reached_in = version
            self._reached = {}
        known = self._reached.get(source)
        if known is None:
            looked_at = set()
            known = self._reached[source] = (looked_at, reaches(state, source, None, self.REACH, looked_at))
            state.slice_cost += len(looked_at)
            if state.slice_cost > _BUDGET:
                raise Unresolvable("budget")
        looked_at, verdict = known
        return True if address != source and address in looked_at else verdict

    # --- bounds -----------------------------------------------------------------
    def _bind(self, way, position, key, expr):
        if mentions(expr, key):
            return substitute(expr, key, INDEX), position
        alias = self._alias(way, position, key)
        if alias is not None and mentions(expr, alias):
            return substitute(expr, alias, INDEX), position
        # the index is a copy made in front of the compare (unoptimized code keeps it in the
        # frame): walk on until the value comes out of the compared register, unchanged since
        # but for the constant a 1-based index has taken off it (`addi rK, rK, -1`)
        bias = 0
        for current in range(position - 1, -1, -1):
            insn = self._decode(*way[current][:3])
            if insn is None:
                break
            word = insn[1]
            if key[1] in writtenRegisters(word):
                # `addi r0, 0, c` is `li r0, c`
                if word >> 26 != 14 or not key[1] or rt_field(word) != key[1] or ra_field(word) != key[1]:
                    break
                bias -= signed16(word)
                continue
            self._ahead = way[current + 1 :]
            self._behind = way[current - 1] if current else None
            expr = self._advance(insn, expr)
            if mentions(expr, key):
                return substitute(expr, key, ("add", INDEX, ("c", bias)) if bias else INDEX), current
        raise Unresolvable("index not the bounded value")

    def _alias(self, way, position, key):
        """The compare tests a zero-extended copy (`clrlwi rT, rS, n`), the table is indexed
        with the original, masked the same: the bounded value in terms of rS."""
        for number in range(position - 1, -1, -1):
            decoded = self._decode(*way[number][:3])
            if decoded is None:
                return None
            word = decoded[1]
            written = writtenRegisters(word)
            if key[1] not in written:
                continue
            opcode, source = word >> 26, rt_field(word)
            if opcode in _LOADS or (opcode == 58 and not word & 1):
                # the table is indexed with the same place loaded again
                source = ra_field(word)
                try:
                    value = self._value(word, key, key)
                except Unresolvable:
                    return None
            elif opcode == 21 and not rb_field(word) and (word >> 1) & 0x1F == 31:
                value = ("and", self._reg(source), _WORD >> ((word >> 6) & 0x1F))
            elif opcode == 30 and not (word >> 2) & 7 and not rb_field(word) and not word & 2:
                value = ("and", self._reg(source), _QUAD >> (((word >> 6) & 0x1F) | (word & 0x20)))
            else:
                return None
            if source == key[1]:
                return None
            for later in range(number + 1, position):
                insn = self._decode(*way[later][:3])
                if insn is None or source in writtenRegisters(insn[1]):
                    return None
                try:
                    # a slot loaded again holds the same only if nothing wrote it in between
                    self._step(insn, value)
                except Unresolvable:
                    return None
            return value
        return None

    def _compareFor(self, way, branch, field):
        """Position of the compare with a constant whose result the branch at `branch` tests, or
        None. The register may be written again in between: the bound is on what it held."""
        for position in range(branch - 1, max(branch - 1 - _COMPARE_REACH, -1), -1):
            decoded = self._decode(*way[position][:3])
            if decoded is None:
                return None
            word = decoded[1]
            if word >> 26 in (10, 11) and (word >> 23) & 7 == field:
                return position
            if not field and _recorded(word) is not None:
                return position
            if _writesConditionField(word, field):
                return None
        return None

    def _boundCheck(self, way, taken, dispatch=True):
        """The last unsigned compare against a constant that bounds a register on this way.

        A compare sets one of eight condition fields and the branch on it follows any number of
        instructions later, so the two are paired by field, not by standing next to each other.
        All such pairs of the way are kept for _onlyBound(): the bounds, and in `_floors` the
        tests that cannot make a table shorter (not below a value, not equal to one)."""
        del dispatch
        self._bounds = []
        self._signed_bounds = []
        self._floors = []
        for branch in range(len(way) - 1, 0, -1):
            decoded = self._decode(*way[branch][:3])
            condition = (
                _conditional(decoded[1])
                if decoded is not None and flowOf(decoded[1]) in (FLOW_COND, FLOW_COND_RETURN)
                else None
            )
            if condition is None:
                continue
            field, bit, if_set = condition
            if bit > 2:
                continue
            compare = self._compareFor(way, branch, field)
            if compare is None:
                continue
            word = self._decode(*way[compare][:3])[1]
            recorded = _recorded(word)
            if recorded is not None:
                # the result of an operation tested against zero: not negative, or not zero
                if bit == 2 or (bit == 0 and if_set != (branch in taken)):
                    self._floors.append((compare, branch, ("r", recorded)))
                continue
            if bit == 2:
                self._floors.append((compare, branch, ("r", ra_field(word))))
                continue
            # the way stays below the constant where a "greater" (or "not less") was not taken
            # or its opposite was: the branch leaves on the bit set, and was taken, or neither
            above = if_set == (branch in taken)
            if bit == 0:
                # the "less than" bit: set means below
                above = not above
            if above:
                self._floors.append((compare, branch, ("r", ra_field(word))))
                continue
            unsigned = word >> 26 == 10
            entries = (word & 0xFFFF if unsigned else signed16(word)) + (1 if bit == 1 else 0)
            if not 0 < entries <= self.MAX_ENTRIES:
                continue
            # a signed compare leaves the negative values in: it can only shorten a table
            (self._bounds if unsigned else self._signed_bounds).append(
                (compare, branch, ("r", ra_field(word)), entries)
            )
        if not self._bounds:
            return None
        compare, _branch, key, entries = self._bounds[0]
        return compare, key, entries

    def _testsAnother(self, way, branch, tested):
        """Whether the branch at `branch` goes by a compare of registers the bounded one is
        not among: a condition of its own, which says nothing about the index."""
        decoded = self._decode(*way[branch][:3])
        condition = _conditional(decoded[1]) if decoded is not None else None
        if condition is None:
            return False
        for position in range(branch - 1, max(branch - 1 - _COMPARE_REACH, -1), -1):
            decoded = self._decode(*way[position][:3])
            if decoded is None:
                return False
            word = decoded[1]
            if _writesConditionField(word, condition[0]):
                compares = word >> 26 in (10, 11) or (word >> 26 == 31 and xo_field(word) in (0, 32))
                registers = {ra_field(word)} | ({rb_field(word)} if word >> 26 == 31 else set())
                return compares and tested[1] not in registers
        return False

    def _onlyBound(self, way, taken, bound):
        # as in the base class, with a bound's compare and branch apart from each other
        del taken
        at, tested, entries = bound
        bounds = [bound for bound in self._bounds + self._signed_bounds if bound[2] == tested]
        compares = {compare: count for compare, _branch, _key, count in bounds}
        skipped = {branch for _compare, branch, _key, _count in bounds}
        # a check that keeps the index above some value or off one does not bound it
        skipped.update(number for *pair, key in self._floors if key == tested for number in pair)
        # nor does one on a value made from it (`addic. r9, r3, 1; bne`)
        skipped.update(compare for compare, _branch, _key in self._floors)
        # behind the compare the register may be given another value: tests of that one do not count
        reused = next((n for n in range(at + 1, len(way)) if self._defines(way[n][2], way[n][3], tested)), len(way))
        for number in range(len(way) - 1, -1, -1):
            if number in compares:
                entries = min(entries, compares[number])
                continue
            if number in skipped:
                continue
            _address, _size, mnemonic, op_str = way[number]
            if (number < reused and self._tests(mnemonic, op_str, tested)) or (
                number > at and self._branches(mnemonic, op_str) and not self._testsAnother(way, number, tested)
            ):
                raise Unresolvable("bound not the only test")
            if number < at and self._defines(mnemonic, op_str, tested):
                break
        return at, tested, entries


__all__ = ["INDEX", "ImportSlot", "PpcSliceEvaluator"]
