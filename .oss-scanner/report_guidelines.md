# How we would like reports written

## Layout and length
- Under one page, with these sections in this order: Summary, Affected versions, Reproduction, Root cause,
  Suggested fix.
- One root cause per report. Title starts with the component, for example `intel/JumpTableAnalyzer: ...` or
  `utility/PeFileLoader: ...`.

## What every report should state
- The SMDA commit, and the capstone, LIEF and Python versions that produced it.
- The public entry point that reaches the faulty code (`disassembleFile`, `disassembleUnmappedBuffer`,
  `disassembleBuffer` with its architecture/bitness/base, or `SmdaReport.fromDict`).
- A reproducer that does not ship live malware: preferably a short Python script that builds the input bytes, or the
  input XOR-obfuscated as described in `tests/fuzz_regressions/README.md`. If a fuzz target reproduces it, give the
  `python fuzzing/replay.py <target> <file>` command.
- What the same input does on the current `master` if the report is about a recent change.
- Whether the fault is in SMDA's own code or inside capstone or LIEF.

## Style
- Plain, factual, no speculation about exploitability beyond what the reproducer shows.
