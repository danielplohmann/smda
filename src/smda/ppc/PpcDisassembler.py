from typing import Literal

from smda.common.RecursiveDisassembler import RecursiveDisassembler

from .definitions import CALLS, INSTRUCTION_SIZE, NOP, flowOf
from .PpcBackend import PpcBackend

DECODE_WINDOW = 32


class PpcDisassembler(RecursiveDisassembler):
    """PowerPC disassembler: the architecture-agnostic recursive engine driven by
    :class:`~smda.ppc.PpcBackend.PpcBackend`, for 32- and 64-bit code in either byte order.
    VLE and the prefixed instructions of ISA 3.1 are not decoded."""

    decode_window_size = DECODE_WINDOW

    def __init__(self, config, big_endian=True, forced_bitness=None):
        super().__init__(config, PpcBackend(big_endian), forced_bitness=forced_bitness)
        self.byteorder: Literal["little", "big"] = "big" if big_endian else "little"

    def resolveSymbol(self, address):
        # an ELFv1 symbol is at the function's descriptor
        return super().resolveSymbol(address) or super().resolveSymbol(
            self.fc_manager.descriptor_of.get(address, address)
        )

    def _deadCodeIslandEnd(self, addr):
        end = super()._deadCodeIslandEnd(addr)
        if end is not None or self.disassembly.code_refs_to.get(addr):
            return end
        # behind a call, or behind the nop the linker fills in for one that leaves the module
        call = addr - INSTRUCTION_SIZE
        if self.wordAt(call) == NOP:
            call -= INSTRUCTION_SIZE
        owner = self.disassembly.ins2fn.get(call)
        if owner is None or flowOf(self.wordAt(call) or 0) not in CALLS:
            return None
        return self.fc_manager.deadTailEnd(addr, owner)

    @property
    def pointer_size(self):
        return 8 if self.disassembly.binary_info.bitness == 64 else 4

    def valueAt(self, address, size, signed=False):
        """The `size`-byte value the image holds at `address`, or None outside it."""
        binary_info = self.disassembly.binary_info
        offset = address - binary_info.base_addr
        if offset < 0:
            return None
        raw = binary_info.binary[offset : offset + size]
        if len(raw) != size:
            return None
        return int.from_bytes(raw, self.byteorder, signed=signed)

    def wordAt(self, address):
        return self.valueAt(address, INSTRUCTION_SIZE)
