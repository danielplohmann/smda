# How we would like patches made

## Size and scope of a fix
- Narrow: fix the faulty function, no refactoring around it. Prefer a bound (depth cap, step budget, size check)
  that turns the bad input into a normal result or `status="error"` over restructuring the analysis.
- Fix only SMDA's code. For a fault inside capstone or LIEF, guard the call site here and describe the upstream
  issue in the report; do not vendor or patch those libraries.
- Do not change recovery output on ordinary binaries. If a fix must, say so and on which inputs.

## Code style
- Format and lint with `ruff format` and `ruff check` (configuration in `pyproject.toml`, line length 120).
- Comments only where the reason is not obvious from the code.

## Tests
- Add a regression test. A fuzz-shaped input goes under `tests/fuzz_regressions/` following its README (minimized,
  XOR-obfuscated, named `<target>_<slug>_xored`); anything else goes into the nearest `tests/test*.py`.
- `python -m pytest -m "not slow" tests/` must pass.

## Branch and commit message
- Against `master`. Conventional-commit subject with a scope from `.github/workflows/semantic-pr-title.yml`, for
  example `fix(intel): cap the anchor-spill backtrack depth`.
- Add a bullet under `## [Unreleased]` / `### Security` in `CHANGELOG.md`, following the rules at the top of that file.
