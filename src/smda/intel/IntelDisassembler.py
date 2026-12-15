#!/usr/bin/python

from smda.common.RecursiveDisassembler import RecursiveDisassembler

from .X86Backend import X86Backend


class IntelDisassembler(RecursiveDisassembler):
    """x86/x64 disassembler: the architecture-agnostic recursive engine driven by
    the x86 :class:`~smda.intel.X86Backend.X86Backend`. Kept as a named class for
    backwards compatibility with the ``"intel"`` backend selector and existing imports."""

    def __init__(self, config, forced_bitness=None):
        super().__init__(config, X86Backend(), forced_bitness=forced_bitness)

    def _resolveSyscallNumber(self, preceding_instructions, bitness):
        backend = getattr(self, "backend", None)
        if backend is None:
            backend = X86Backend()
        return backend._resolveSyscallNumber(preceding_instructions, bitness)
