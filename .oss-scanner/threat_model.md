# Threat model

Scope, what counts as a vulnerability and how reports are handled are in `SECURITY.md`. Read that first; this file
adds where input enters, how to rate a finding, and how to exercise the code in this image.

## What SMDA does and where untrusted input enters

SMDA is a recursive disassembler for malware analysis. Its input is, by design, hostile: unpacked malware, memory
dumps of infected processes, and files whose headers were broken on purpose to confuse analysis tools. It runs as a
library inside other services (notably MCRIT), often in batch over large sample collections, so one bad input that
crashes, hangs or exhausts the process takes down more than its own result.

Entry points, all on `smda.Disassembler.Disassembler`:

- `disassembleFile()` and `disassembleUnmappedBuffer()`: a PE, ELF, Mach-O, DEX or .NET file, parsed with LIEF,
  `dnfile` and SMDA's own loaders in `src/smda/utility/`.
- `disassembleBuffer()`: a raw memory dump with a caller-chosen architecture, bitness and base address.
- `SmdaReport.fromDict()` / `fromFile()`: reports are exchanged between tools, so a report is untrusted too.

Everything after loading is reached with attacker-controlled bytes: candidate discovery and the recursive descent in
`src/smda/common/`, the backends (`intel/`, `aarch64/`, `arm/`, `cil/`, `dalvik/`), jump-table and noreturn
analysis, exception-table and unwind decoding (`.pdata`, `.eh_frame`, ARM EHABI, Mach-O compact unwind), symbol and
Delphi/Go/Rust metadata parsing, and string extraction. capstone and LIEF are large native libraries fed directly
with input bytes.

## Components that matter most / least

- Most: the loaders, unwind and exception-table decoders, jump-table resolution, and anything that recurses or
  loops over input-controlled structure (call graphs, chained records, tables).
- Still in scope: crashes inside capstone or LIEF reached through SMDA. Report them here; they are forwarded upstream.
- Least: `src/smda/synthesis/` is experimental and documented as not hardened. Findings there are low at most.

## How you rate severity

- Critical: code execution, or reading or writing files outside what the caller asked for, from an input binary or
  report.
- High: a native crash (segfault, abort) in SMDA, capstone or LIEF; a hang that defeats `SmdaConfig.TIMEOUT`; memory
  growth beyond 2 GiB from an input under 10 MiB.
- Medium: an exception escaping the public entry points instead of a report with `status="error"`; a small input
  that makes the whole report fail (for example a `RecursionError` that the top level turns into `status="error"`
  with no functions); work superlinear in input size that stays under the timeout but takes over 60 s for an input
  under 1 MiB.
- Low: other superlinear cost; nondeterministic output for the same input and configuration.

## How to exercise it

- `python -m pytest -m "not slow" tests/` runs the fast suite in a few minutes; drop `-m "not slow"` for the full
  fixture corpus.
- The fixtures under `tests/` are live malware, stored XOR-obfuscated (`byte ^ (index % 256)`). Never execute them.
  Load them as the tests do.
- `fuzzing/` has six atheris targets (`loaders`, `formats`, `disassembler`, `buffer`, `report`, `synthesis`). atheris
  is installed and seed corpora are prebuilt under `/opt/corpus/<profile>`; see `fuzzing/README.md` for which
  profile goes with which target. `python fuzzing/replay.py <target> <file>` reproduces a finding without atheris,
  and `fuzzing/minimize.py` shrinks it.
- The capstone sdist matching the installed wheel is in `/opt/sdist`. `fuzzing/README.md` ("Memory errors in
  capstone") has the commands to rebuild it with AddressSanitizer; add `--no-index --find-links /opt/sdist`.
- Known fixed cases are pinned under `tests/fuzz_regressions/`; a new finding that reproduces one of them is not new.

## Anything to leave alone

- Wrong or incomplete disassembly (a missed function, an extra function, a wrong edge) is a correctness issue, not a
  security one, unless it leads to one of the outcomes rated above.
- Resource use proportionate to a genuinely large input.
- Inputs that are trusted by contract: `SmdaConfig` values, ApiScout databases, and other configuration the operator
  supplies.
- The IDA, Binary Ninja and Ghidra scripts (`ida_analyze.py`, `binja_analyze.py`, `binja_export.py`,
  `ida_domain_export.py`, `export.py`, `src/smda/ida/`), `profiling/`, `docs/`, `.github/`, `tests/` and `fuzzing/`
  themselves: they run on a maintainer's or analyst's machine against a database they already trust, or only in CI.
