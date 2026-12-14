#!/usr/bin/env python3
"""
Runtime efficiency evaluation script for SMDA.

Compares SMDA reports generated on the base branch vs the PR branch over the
same set of samples, each disassembled several times (``base_0..N`` / ``pr_0..N``
folders under ``runtime_measurements/``). It then:

  * verifies each side is internally deterministic (function-address sets agree
    across repeated runs of the same code),
  * compares correctness between base and PR (function-address sets), and
  * compares performance with a PAIRED, per-file design using min-of-runs as a
    low-noise estimator, reporting a bootstrap confidence interval and a
    Wilcoxon signed-rank test.

Outputs (under ``runtime_measurements/cache/``): ``evaluation.{json,html,md}``.

Exit codes (gating can be disabled with ``--no-gate`` or ``SMDA_BENCH_GATE=0``):
  0  ok                       1  PR correctness regression vs base
  2  non-determinism          3  no comparable data (only with ``--require-data``)

All statistics are pure-Python (``statistics`` + ``random``); no third-party deps.
"""

import argparse
import bisect
import hashlib
import json
import math
import os
import random
import re
import statistics
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

BASE_PATH = Path(__file__).resolve().parent.parent.parent.parent
RUNTIME_PATH = BASE_PATH / "runtime_measurements"
CACHE_PATH = RUNTIME_PATH / "cache"

SCHEMA_VERSION = 4
# samples listed on their own in the report, by base time
HEAVIEST_FILES = 10


def compute_file_hash(filepath):
    """Compute SHA256 hash of a file."""
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def compute_five_num_summary(values):
    """Compute 5-number summary (min, Q1, median, Q3, max)."""
    if not values:
        return {"min": 0, "q1": 0, "median": 0, "q3": 0, "max": 0}
    sorted_vals = sorted(values)
    n = len(sorted_vals)
    return {
        "min": sorted_vals[0],
        "q1": statistics.median(sorted_vals[: n // 2]) if n > 1 else sorted_vals[0],
        "median": statistics.median(sorted_vals),
        "q3": statistics.median(sorted_vals[(n + 1) // 2 :]) if n > 1 else sorted_vals[0],
        "max": sorted_vals[-1],
    }


def parse_report(filepath):
    """Parse a single SMDA JSON report and extract precomputed values.

    Note: ``xcfg[addr]["blocks"]`` is serialized by ``SmdaFunction.toDict()`` as a
    dict ``{block_offset: [instructions]}``, so ``len(blocks)`` is the number of
    basic blocks. We keep that count for throughput context, but correctness is
    compared via the set of function addresses (the keys of ``block_counts``).
    """
    with open(filepath, encoding="utf-8") as f:
        data = json.load(f)

    xcfg = data.get("xcfg", {})
    total_blocks = 0
    block_counts = {}
    for addr, func_data in xcfg.items():
        blocks = func_data.get("blocks", [])
        num_blocks = len(blocks)
        block_counts[addr] = num_blocks
        total_blocks += num_blocks

    exec_time = data.get("execution_time", 0)

    return {
        "function_count": len(block_counts),
        "block_counts": block_counts,
        "total_blocks": total_blocks,
        "execution_time": exec_time,
        "file_hash": compute_file_hash(filepath),
    }


def get_cache_key(folder_name):
    """Generate cache file path for a folder."""
    return CACHE_PATH / folder_name / "cache.json"


def load_from_cache(folder_name):
    """Load precomputed data from cache if valid (local-iteration speedup; inert in CI)."""
    cache_file = get_cache_key(folder_name)
    if cache_file.exists():
        try:
            with open(cache_file, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            pass
    return None


_RUN_DIR_RE = re.compile(r"^(base|pr)_\d+$")


def discover_run_folders(runtime_path):
    """Find ``base_N`` / ``pr_N`` run folders under ``runtime_path``.

    Searches recursively (the shallowest match per name wins) so it is robust to
    however the CI artifact download nests the directories. The ``cache`` folder
    is skipped so our own evaluation cache is never mistaken for a run.
    """
    found = {}
    for path in runtime_path.rglob("*"):
        if not path.is_dir() or "cache" in path.parts:
            continue
        if _RUN_DIR_RE.match(path.name):
            current = found.get(path.name)
            if current is None or len(path.parts) < len(current.parts):
                found[path.name] = path
    return found


def cache_reports(folder_path):
    """Parse (and cache) all .smda reports for a folder.

    Returns ``{filename: parsed_report}``. The on-disk cache is keyed on file
    hashes; it speeds up local re-runs but is inert in ephemeral CI (fresh tree
    each run).
    """
    folder_name = folder_path.name
    cache_file = get_cache_key(folder_name)

    cached = load_from_cache(folder_name)
    if cached is not None:
        all_valid = True
        for filename, cached_info in cached.items():
            filepath = folder_path / filename
            if not filepath.exists() or compute_file_hash(filepath) != cached_info.get("file_hash", ""):
                all_valid = False
                break
        if all_valid:
            return cached

    cache_data = {}
    for json_file in folder_path.glob("*.smda"):
        cache_data[json_file.name] = parse_report(json_file)

    cache_file.parent.mkdir(parents=True, exist_ok=True)
    with open(cache_file, "w", encoding="utf-8") as f:
        json.dump(cache_data, f, indent=2)

    return cache_data


# --------------------------------------------------------------------------- #
# Aggregation, determinism, pairing and statistics
# --------------------------------------------------------------------------- #


def aggregate_runs(side_caches):
    """Collapse the repeated runs of one side into a single record per file.

    ``side_caches`` is ``{folder_name: {filename: parsed_report}}`` (e.g. the
    three ``base_*`` runs). Only files present in *every* run are kept (others are
    reported as ``dropped``). Timing uses min-of-runs (the minimum is the
    least-noise estimate of true compute cost; wall-time noise is positive-only).

    Returns ``(aggregated, meta)`` where ``aggregated`` is
    ``{filename: {time_min, time_median, times_all, function_addrs, function_count,
    addr_sets}}``.
    """
    folders = sorted(side_caches.keys())
    if not folders:
        return {}, {"folders": [], "dropped": [], "files": 0}

    file_sets = [set(side_caches[f].keys()) for f in folders]
    common = set.intersection(*file_sets) if file_sets else set()
    dropped = sorted(set.union(*file_sets) - common) if file_sets else []

    aggregated = {}
    for filename in sorted(common):
        reps = [side_caches[f][filename] for f in folders]
        times = [float(r.get("execution_time", 0) or 0) for r in reps]
        addr_sets = [frozenset(r.get("block_counts", {}).keys()) for r in reps]
        aggregated[filename] = {
            "time_min": min(times),
            "time_median": statistics.median(times),
            "times_all": times,
            "function_addrs": addr_sets[0],
            "function_count": reps[0].get("function_count", len(addr_sets[0])),
            "addr_sets": addr_sets,
            "block_counts": reps[0].get("block_counts", {}),
        }
    meta = {"folders": folders, "dropped": dropped, "files": len(aggregated)}
    return aggregated, meta


def check_determinism(aggregated):
    """Self-check: do repeated runs of the same code agree on the function set?

    Returns a dict with ``is_deterministic``, the list of disagreeing files, and
    an informational median timing coefficient of variation (timing is expected
    to vary and never marks the side non-deterministic).
    """
    disagreeing = []
    cvs = []
    for filename, agg in aggregated.items():
        addr_sets = agg["addr_sets"]
        if any(s != addr_sets[0] for s in addr_sets[1:]):
            disagreeing.append(
                {
                    "file": filename,
                    "function_counts": [len(s) for s in addr_sets],
                }
            )
        times = agg["times_all"]
        if len(times) > 1:
            mean_t = statistics.fmean(times)
            if mean_t > 0:
                cvs.append(statistics.pstdev(times) / mean_t)

    return {
        "files_checked": len(aggregated),
        "runs": len(next(iter(aggregated.values()))["addr_sets"]) if aggregated else 0,
        "is_deterministic": not disagreeing,
        "files_disagreeing": disagreeing,
        "median_timing_cv": statistics.median(cvs) if cvs else 0.0,
    }


# --------------------------------------------------------------------------- #
# Changed-address classification
# --------------------------------------------------------------------------- #

_ROUTINE_RETURN_MNEMONICS = frozenset({"ret", "retn", "retaa", "retab"})
_LANDING_PAD_MNEMONICS = frozenset({"endbr32", "endbr64"})
_FRAME_SETUP = {"rbp": "rbp, rsp", "ebp": "ebp, esp"}


def _is_register(operand):
    """A bare register name, as opposed to an immediate or a memory operand.

    Capstone prints an immediate below 10 without its `0x`, so a leading digit has to be
    rejected explicitly rather than by looking for the prefix.
    """
    return bool(operand) and operand.isalnum() and not operand[0].isdigit()


def _starts_like_a_function(instructions):
    """Whether the first instructions read as a function entry rather than as padding.

    Three shapes cover what compilers emit: a CET landing pad, the frame-pointer pair, and
    the run of callee-saved pushes a register-convention entry opens with. Padding decoded
    from the wrong offset reaches a branch or an immediate operand within an instruction or
    two, which is what separates it from these.
    """
    head = [(m.split(" ")[-1], o.strip()) for _, m, o in instructions[:2]]
    if not head:
        return False
    if head[0][0] in _LANDING_PAD_MNEMONICS:
        return True
    if len(head) < 2 or head[0][0] != "push" or not _is_register(head[0][1]):
        return False
    if head[1][0] == "push" and _is_register(head[1][1]):
        return True
    return head[1][0] == "mov" and head[1][1] == _FRAME_SETUP.get(head[0][1])


CLASSIFICATION_NOTE = (
    "The corpus carries no labelled function boundaries, so this gate can only see THAT the "
    "function set changed. These labels read structure out of the two reports the run already "
    "produced, to say which direction each change points. They are evidence for a human, not a "
    "verdict: `likely_false_positive` means the dropped address decodes like padding read at the "
    "wrong offset, and `likely_loss` means it decodes like a real function."
)


def _parse_address(raw):
    """Addresses reach us as strings, decimal in a real report and hex in some fixtures."""
    if isinstance(raw, int):
        return raw
    text = str(raw).strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def _index_report(path):
    """Return ``(xcfg, owner, sorted_addresses)`` for one .smda report.

    ``owner`` maps every decoded instruction address to the function that owns it, which is what
    lets the other side answer "is this address still code, and whose?".
    """
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    xcfg = data.get("xcfg", {})
    owner = {}
    for start, func in xcfg.items():
        start_int = _parse_address(start)
        if start_int is None:
            continue
        for instructions in func.get("blocks", {}).values():
            for instruction in instructions:
                owner[instruction[0]] = start_int
    return xcfg, owner, sorted(owner)


def describe_changed_address(addr, xcfg, other_owner, other_sorted):
    """Structural signals for one function that exists on this side and not on the other."""
    func = xcfg.get(str(addr))
    if func is None:
        func = next((f for k, f in xcfg.items() if _parse_address(k) == addr), None)
    if func is None:
        return None
    instructions = sorted((i[0], i[2], i[3]) for block in func.get("blocks", {}).values() for i in block)
    if not instructions:
        return None
    own_addresses = {a for a, _, _ in instructions}
    low, high = instructions[0][0], instructions[-1][0]
    targets = {t for ts in (func.get("outrefs") or {}).values() for t in ts}
    targets |= {t for ts in (func.get("blockrefs") or {}).values() for t in ts}
    window = other_sorted[bisect.bisect_left(other_sorted, low) : bisect.bisect_right(other_sorted, high)]
    return {
        "addr": addr,
        "inrefs": len(func.get("inrefs") or []),
        "instructions": len(instructions),
        "ends_in_return": instructions[-1][1].split(" ")[-1] in _ROUTINE_RETURN_MNEMONICS,
        "starts_like_a_function": _starts_like_a_function(instructions),
        "absorbed_by": other_owner.get(addr),
        "branches_into_survivor_interior": sum(1 for t in targets if t in other_owner and other_owner[t] != t),
        "misaligned_overlap": sum(1 for a in window if a not in own_addresses),
    }


def label_changed_address(signals, dropped):
    """Turn the structural signals into one label.

    The rules are ordered, and the order is the whole design:

    1. the address is still decoded on the other side, inside some other function - the boundary
       moved rather than the function vanishing;
    2. something references it - a called address is a function whatever its body looks like, and
       this is the rule that catches a real function whose body ends in a tail-call `jmp` rather
       than a `ret`;
    3. its body reads like a whole routine - it ends in the near return a compiled routine
       returns to its caller with, has more than that return, and the other side does not
       decode different instructions inside its extent (a lone unreferenced `ret` is the dead
       code compilers leave behind an unconditional `jmp`);
    4. it opens the way a compiler opens a function, which is the one reading that survives a
       body the other side decodes at different offsets - an entry reached only indirectly can
       have no inbound reference and can end in a tail-call, but it still starts like an entry;
    5. otherwise it reads like padding decoded from the wrong offset.
    """
    if signals["absorbed_by"] is not None:
        return "absorbed" if dropped else "split_out"
    if signals["inrefs"] > 0:
        return "likely_loss" if dropped else "likely_recovery"
    if signals["ends_in_return"] and signals["instructions"] > 1 and signals["misaligned_overlap"] == 0:
        return "likely_loss" if dropped else "likely_recovery"
    if signals["starts_like_a_function"]:
        return "likely_loss" if dropped else "likely_recovery"
    return "likely_false_positive" if dropped else "likely_new_false_positive"


def classify_regressions(regressions, base_folder, pr_folder):
    """Label every changed address in every differing file.

    Only the files that actually differ are re-read, and only one run per side, so the cost is
    bounded by the size of the difference rather than by the size of the corpus.
    """
    counts = Counter()
    files = []
    for entry in regressions:
        base_path = Path(base_folder) / entry["file"]
        pr_path = Path(pr_folder) / entry["file"]
        if not (base_path.exists() and pr_path.exists()):
            continue
        try:
            base_xcfg, base_owner, base_sorted = _index_report(base_path)
            pr_xcfg, pr_owner, pr_sorted = _index_report(pr_path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            # This section is evidence, never a gate, so an unreadable report costs the reading
            # and nothing else - failing the job over it would be strictly worse than the silence
            # this replaces.
            print(f"classification: skipping {entry['file']}: {exc}")
            continue
        rows = []
        for side, raws, source, owner, ordered, dropped in (
            ("only_in_base", entry.get("only_in_base", []), base_xcfg, pr_owner, pr_sorted, True),
            ("only_in_pr", entry.get("only_in_pr", []), pr_xcfg, base_owner, base_sorted, False),
        ):
            for raw in raws:
                addr = _parse_address(raw)
                if addr is None:
                    continue
                signals = describe_changed_address(addr, source, owner, ordered)
                if signals is None:
                    continue
                signals["side"] = side
                signals["label"] = label_changed_address(signals, dropped=dropped)
                counts[signals["label"]] += 1
                rows.append(signals)
        if rows:
            files.append({"file": entry["file"], "addresses": rows})
    return {"counts": dict(counts), "files": files, "note": CLASSIFICATION_NOTE}


def build_paired(base_agg, pr_agg):
    """Pair base vs PR on common files. Correctness uses function-address sets;
    timing uses per-file min-of-runs. Returns parallel lists + mismatch records."""
    common = sorted(set(base_agg) & set(pr_agg))
    only_in_base = sorted(set(base_agg) - set(pr_agg))
    only_in_pr = sorted(set(pr_agg) - set(base_agg))

    base_times, pr_times, speedups, timed_files = [], [], [], []
    regressions, degenerate, block_drift = [], [], []

    for filename in common:
        b = base_agg[filename]
        p = pr_agg[filename]

        if b["function_addrs"] != p["function_addrs"]:
            regressions.append(
                {
                    "file": filename,
                    "base_count": b["function_count"],
                    "pr_count": p["function_count"],
                    "only_in_base": sorted(b["function_addrs"] - p["function_addrs"]),
                    "only_in_pr": sorted(p["function_addrs"] - b["function_addrs"]),
                }
            )

        # Informational only (not gated): for functions present on both sides, flag
        # per-function block-count differences. Function-set changes are already in
        # `regressions`, so only shared addresses are compared here.
        base_blocks = b.get("block_counts", {})
        pr_blocks = p.get("block_counts", {})
        for addr in base_blocks.keys() & pr_blocks.keys():
            if base_blocks[addr] != pr_blocks[addr]:
                block_drift.append(
                    {
                        "file": filename,
                        "addr": addr,
                        "base_blocks": base_blocks[addr],
                        "pr_blocks": pr_blocks[addr],
                    }
                )

        bt, pt = b["time_min"], p["time_min"]
        if bt > 0 and pt >= 0:
            base_times.append(bt)
            pr_times.append(pt)
            speedups.append((bt - pt) / bt * 100.0)
            timed_files.append(filename)
        else:
            degenerate.append(filename)

    return {
        "common_files": common,
        "only_in_base": only_in_base,
        "only_in_pr": only_in_pr,
        "timed_files": timed_files,
        "base_times": base_times,
        "pr_times": pr_times,
        "speedups": speedups,
        "regressions": regressions,
        "degenerate": degenerate,
        "block_drift": block_drift,
    }


def heaviest_files(paired, base_agg, count=HEAVIEST_FILES):
    """The `count` files that take longest on the base side, with their paired change.

    The headline statistic is a median over every file, and most samples finish in a
    fraction of a second, so a change whose cost grows with input size moves it very
    little even when it doubles the time of the largest samples. Those samples are
    listed on their own so such a change is visible. Informational, not gated.
    """
    rows = [
        {
            "file": filename,
            "base_time": base_time,
            "pr_time": pr_time,
            "speedup": speedup,
            "function_count": base_agg[filename]["function_count"],
        }
        for filename, base_time, pr_time, speedup in zip(
            paired["timed_files"], paired["base_times"], paired["pr_times"], paired["speedups"], strict=True
        )
    ]
    rows.sort(key=lambda row: row["base_time"], reverse=True)
    return rows[:count]


def build_pairwise_matrix(base_caches, pr_caches):
    """Compare every PR run against every base run for reviewer-visible context.

    This does not drive the gate. It shows whether the headline min-of-runs
    result is representative across the individual run combinations.
    """
    rows = []
    for pr_name in sorted(pr_caches):
        pr_reports = pr_caches[pr_name]
        for base_name in sorted(base_caches):
            base_reports = base_caches[base_name]
            common = sorted(set(pr_reports) & set(base_reports))
            pr_times = [float(pr_reports[f].get("execution_time", 0) or 0) for f in common]
            base_times = [float(base_reports[f].get("execution_time", 0) or 0) for f in common]
            function_set_matches = sum(
                set(pr_reports[f].get("block_counts", {})) == set(base_reports[f].get("block_counts", {}))
                for f in common
            )
            median_pr = statistics.median(pr_times) if pr_times else 0.0
            median_base = statistics.median(base_times) if base_times else 0.0
            median_diff = median_pr - median_base
            speedup_pct = ((median_base - median_pr) / median_base * 100.0) if median_base > 0 else 0.0
            rows.append(
                {
                    "comparison": f"{pr_name} vs {base_name}",
                    "pr_files": len(pr_reports),
                    "base_files": len(base_reports),
                    "common_files": len(common),
                    "function_set_matches": function_set_matches,
                    "median_pr_time": median_pr,
                    "median_base_time": median_base,
                    "median_diff": median_diff,
                    "speedup_pct": speedup_pct,
                    "only_in_pr": len(set(pr_reports) - set(base_reports)),
                    "only_in_base": len(set(base_reports) - set(pr_reports)),
                }
            )
    return rows


def bootstrap_ci(values, statistic, n_resamples=10000, confidence=0.95, seed=12345):
    """Percentile bootstrap CI for ``statistic`` over ``values``.

    Deterministic via a fixed seed so the report is reproducible. Returns
    ``(lo, hi)``; degenerate inputs return ``(point, point)`` or ``(0, 0)``.
    """
    n = len(values)
    if n == 0:
        return (0.0, 0.0)
    if n == 1:
        return (float(values[0]), float(values[0]))

    rng = random.Random(seed)
    stats = []
    for _ in range(n_resamples):
        sample = [values[rng.randrange(n)] for _ in range(n)]
        stats.append(statistic(sample))
    stats.sort()
    alpha = 1.0 - confidence
    lo_idx = int((alpha / 2.0) * n_resamples)
    hi_idx = min(int((1.0 - alpha / 2.0) * n_resamples), n_resamples - 1)
    return (stats[lo_idx], stats[hi_idx])


def _normal_cdf(x):
    """Standard normal CDF via the error function."""
    return 0.5 * (1.0 + math.erf(x / math.sqrt(2.0)))


def wilcoxon_signed_rank(base_times, pr_times, min_n=10):
    """Paired Wilcoxon signed-rank test on per-file differences (base - pr).

    Pure-Python normal approximation with average-rank tie handling, zero-diff
    dropping, and continuity + tie correction. Returns ``p_value=None`` (with a
    note) when fewer than ``min_n`` non-zero differences exist, where the
    approximation is unreliable.
    """
    diffs = [b - p for b, p in zip(base_times, pr_times, strict=False)]
    nonzero = [d for d in diffs if d != 0]
    n = len(nonzero)
    n_zero = len(diffs) - n
    if n < min_n:
        return {
            "statistic": None,
            "z": None,
            "p_value": None,
            "n_nonzero": n,
            "n_zero": n_zero,
            "note": f"insufficient samples (n={n} < {min_n}) for normal approximation",
        }

    order = sorted(range(n), key=lambda i: abs(nonzero[i]))
    abs_sorted = [abs(nonzero[i]) for i in order]

    # Average ranks, tracking tie-group sizes for the variance correction.
    ranks = [0.0] * n
    tie_term = 0.0
    i = 0
    while i < n:
        j = i
        while j < n and abs_sorted[j] == abs_sorted[i]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[k] = avg_rank
        t = j - i
        tie_term += t**3 - t
        i = j

    w_plus = sum(ranks[k] for k in range(n) if nonzero[order[k]] > 0)
    mu = n * (n + 1) / 4.0
    var = n * (n + 1) * (2 * n + 1) / 24.0 - tie_term / 48.0
    if var <= 0:
        return {
            "statistic": w_plus,
            "z": None,
            "p_value": None,
            "n_nonzero": n,
            "n_zero": n_zero,
            "note": "degenerate variance (all differences tied)",
        }

    sigma = math.sqrt(var)
    # Continuity correction toward the mean.
    cc = 0.5 if w_plus > mu else (-0.5 if w_plus < mu else 0.0)
    z = (w_plus - mu - cc) / sigma
    p_value = 2.0 * (1.0 - _normal_cdf(abs(z)))
    return {
        "statistic": w_plus,
        "z": z,
        "p_value": max(0.0, min(1.0, p_value)),
        "n_nonzero": n,
        "n_zero": n_zero,
        "note": "",
    }


def compute_paired_stats(paired, noise_floor_pct=0.0):
    """Headline timing statistics for the paired comparison.

    ``noise_floor_pct`` is the run-to-run timing noise band, derived from the
    variation across each side's own repeated passes. It only describes the
    comparison when both sides were measured together: repeated passes on one
    machine cannot price a second one, so a band computed this way is meaningful
    exactly because the workflow now times base and PR in one job. A median speedup
    whose magnitude is within it is reported as inconclusive regardless of the
    CI/p-value, since a paired test over this many files reaches significance on an
    offset far smaller than the band.
    """
    speedups = paired["speedups"]
    m = len(speedups)
    if m == 0:
        return {
            "n": 0,
            "median_speedup": 0.0,
            "mean_speedup": 0.0,
            "stdev_speedup": 0.0,
            "iqr_speedup": 0.0,
            "ci_median": (0.0, 0.0),
            "ci_mean": (0.0, 0.0),
            "noise_floor_pct": noise_floor_pct,
            "wilcoxon": {"p_value": None, "n_nonzero": 0, "note": "no paired samples"},
            "verdict": "no comparable timing data",
        }

    median_speedup = statistics.median(speedups)
    mean_speedup = statistics.fmean(speedups)
    stdev_speedup = statistics.pstdev(speedups) if m > 1 else 0.0
    five = compute_five_num_summary(speedups)
    iqr = five["q3"] - five["q1"]
    ci_median = bootstrap_ci(speedups, statistics.median)
    ci_mean = bootstrap_ci(speedups, statistics.fmean)
    wilcoxon = wilcoxon_signed_rank(paired["base_times"], paired["pr_times"])

    lo, hi = ci_median
    if abs(median_speedup) <= noise_floor_pct:
        verdict = f"inconclusive — within run-to-run noise (±{noise_floor_pct:.1f}%)"
    elif lo > 0:
        verdict = "PR is faster"
    elif hi < 0:
        verdict = "PR is slower"
    else:
        verdict = "indistinguishable from base"

    return {
        "n": m,
        "median_speedup": median_speedup,
        "mean_speedup": mean_speedup,
        "stdev_speedup": stdev_speedup,
        "iqr_speedup": iqr,
        "ci_median": ci_median,
        "ci_mean": ci_mean,
        "noise_floor_pct": noise_floor_pct,
        "wilcoxon": wilcoxon,
        "verdict": verdict,
    }


def side_summary(aggregated):
    """Per-side aggregate timing/throughput summary (uses each file's best run)."""
    times = [v["time_min"] for v in aggregated.values()]
    total_funcs = sum(v["function_count"] for v in aggregated.values())
    total_time = sum(times)
    return {
        "files": len(aggregated),
        "median_time": statistics.median(times) if times else 0.0,
        "total_functions": total_funcs,
        "total_time": total_time,
        "functions_per_sec": (total_funcs / total_time) if total_time > 0 else 0.0,
    }


# --------------------------------------------------------------------------- #
# Report rendering
# --------------------------------------------------------------------------- #


def _fmt_p(wilcoxon):
    p = wilcoxon.get("p_value")
    if p is None:
        return f"n/a ({wilcoxon.get('note', 'insufficient data')})"
    return f"{p:.4f} (n={wilcoxon.get('n_nonzero', 0)})"


_LABEL_HEADINGS = (
    (
        "likely_false_positive",
        "Likely false positives removed",
        "an address that decodes like padding read at the wrong offset",
    ),
    (
        "likely_loss",
        "Likely real functions lost",
        "an address that decodes like a whole routine, or that something references",
    ),
    ("absorbed", "Absorbed into a neighbour", "still decoded, now inside another function - a boundary moved"),
    ("split_out", "Split out of a neighbour", "new on the PR side, and the base side had it inside another function"),
    ("likely_recovery", "Likely real functions recovered", "new on the PR side and it reads like a whole routine"),
    ("likely_new_false_positive", "Likely new false positives", "new on the PR side and it reads like padding"),
)


def _classification_lines(classification):
    """Markdown for the changed-address classification (informational, never gating)."""
    counts = classification.get("counts") or {}
    if not counts:
        return []
    lines = ["#### 🔍 What the changed addresses look like (informational — not gated)", ""]
    lines.append(f"> {classification.get('note', '')}")
    lines.append("")
    lines.append("| Reading | Count | What it means |")
    lines.append("| --- | --- | --- |")
    for key, heading, meaning in _LABEL_HEADINGS:
        if counts.get(key):
            lines.append(f"| {heading} | **{counts[key]}** | {meaning} |")
    lines.append("")
    loss_rows = [
        (entry["file"], row)
        for entry in classification.get("files", [])
        for row in entry["addresses"]
        if row["label"] == "likely_loss"
    ]
    if loss_rows:
        lines.append(f"<details>\n<summary>{len(loss_rows)} address(es) read as a lost function</summary>")
        lines.append("")
        lines.append("| File | Address | Inbound refs | Instructions | Ends in return |")
        lines.append("| --- | --- | --- | --- | --- |")
        for filename, row in loss_rows[:50]:
            lines.append(
                f"| `{filename}` | `0x{row['addr']:x}` | {row['inrefs']} | {row['instructions']} | "
                f"{'yes' if row['ends_in_return'] else 'no'} |"
            )
        if len(loss_rows) > 50:
            lines.append(f"| ... and {len(loss_rows) - 50} more | | | | |")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    return lines


def generate_markdown_report(model, output_path):
    """Render the PR-comment Markdown. Tables are kept contiguous; long lists go
    into collapsible <details> blocks."""
    perf = model["performance"]
    paired = perf["paired"]
    corr = model["correctness"]
    det = model["determinism"]
    base_s = perf["base_summary"]
    pr_s = perf["pr_summary"]
    pairwise = perf.get("pairwise_runs", [])
    block_drift = perf.get("block_drift", [])
    wil = paired["wilcoxon"]

    lines = [
        "### 📊 SMDA Performance Evaluation Benchmark Results",
        f"*Generated on: {model['generated']}*",
        "",
    ]

    nondet_sides = [s for s in ("base", "pr") if not det[s]["is_deterministic"]]
    if nondet_sides:
        lines += [
            f"> ⚠️ **Non-determinism detected** on: {', '.join(nondet_sides)}. "
            "Repeated runs of the same code disagree on the recovered function set, "
            "so the comparison below may be unreliable. See the Determinism section.",
            "",
        ]

    corr_icon = "✅ PASS" if corr["pass"] else "❌ FAIL"
    det_icon = "✅ PASS" if det["base"]["is_deterministic"] and det["pr"]["is_deterministic"] else "❌ FAIL"
    lines += [
        "#### Summary",
        "| Metric | Result |",
        "| --- | --- |",
        f"| Correctness | **{corr_icon}** — {len(corr['regressions'])} / {corr['n_common']} common file(s) differ |",
        f"| Determinism | **{det_icon}** — base {det['base']['runs']} run(s), PR {det['pr']['runs']} run(s) |",
        f"| Verdict | **{paired['verdict']}** |",
        f"| Median paired speedup | {paired['median_speedup']:+.2f}% "
        f"(95% CI [{paired['ci_median'][0]:+.2f}%, {paired['ci_median'][1]:+.2f}%]) |",
        f"| Timing noise band | ±{paired.get('noise_floor_pct', 0.0):.1f}% |",
        "",
    ]

    lines += [
        f"#### Per-side Timing Context (best of {model['runs']['base']}/{model['runs']['pr']} runs per file)",
        "| Side | Files | Functions | Median best time/file (s) | Sum of best times (s) | Throughput estimate (func/s) |",
        "| --- | --- | --- | --- | --- | --- |",
        f"| base | {base_s['files']} | {base_s['total_functions']} | {base_s['median_time']:.4f} | "
        f"{base_s['total_time']:.2f} | ~{base_s['functions_per_sec']:.0f} |",
        f"| pr | {pr_s['files']} | {pr_s['total_functions']} | {pr_s['median_time']:.4f} | "
        f"{pr_s['total_time']:.2f} | ~{pr_s['functions_per_sec']:.0f} |",
        "",
        "> These context rows sum each file's best observed time across repeated runs; "
        "they are normalized comparison estimates, not single-run CI wall-clock times.",
        "",
        "**Paired per-file timing (positive speedup = PR faster):**",
        "| Statistic | Value |",
        "| --- | --- |",
        f"| Files compared | {paired['n']} |",
        f"| Median paired speedup | {paired['median_speedup']:+.2f}% "
        f"(95% CI [{paired['ci_median'][0]:+.2f}%, {paired['ci_median'][1]:+.2f}%]) |",
        f"| Mean speedup | {paired['mean_speedup']:+.2f}% "
        f"(95% CI [{paired['ci_mean'][0]:+.2f}%, {paired['ci_mean'][1]:+.2f}%]) |",
        f"| Std dev / IQR | {paired['stdev_speedup']:.2f}% / {paired['iqr_speedup']:.2f}% |",
        f"| Wilcoxon signed-rank p | {_fmt_p(wil)} |",
        "",
        "> ℹ️ base and PR are timed in the **same job on the same runner**, with their passes "
        "interleaved base/PR/PR/base/base/PR so that drift over the job cancels rather than "
        "landing on whichever side ran last. The noise band above is therefore run-to-run "
        "variation on one machine, which is what it is able to measure; a difference inside it "
        "is reported as inconclusive. Correctness and determinism are not timing-based and are "
        "unaffected either way.",
        "",
    ]

    heaviest = perf.get("heaviest_files", [])
    if heaviest:
        heavy_median = statistics.median(row["speedup"] for row in heaviest)
        lines += [
            f"**Heaviest {len(heaviest)} samples by base time** (median paired speedup {heavy_median:+.2f}%; "
            "a change whose cost grows with input size shows here first):",
            "",
            "| File | Functions | Base (s) | PR (s) | Speedup |",
            "| --- | --- | --- | --- | --- |",
        ]
        lines += [
            f"| {row['file']} | {row['function_count']} | {row['base_time']:.3f} | {row['pr_time']:.3f} | "
            f"{row['speedup']:+.2f}% |"
            for row in heaviest
        ]
        lines.append("")

    lines += [
        "#### Determinism (self-check across repeated runs)",
        "| Side | Runs | Files | Deterministic | Median timing CV |",
        "| --- | --- | --- | --- | --- |",
        f"| base | {det['base']['runs']} | {det['base']['files_checked']} | "
        f"{'✅' if det['base']['is_deterministic'] else '❌'} | {det['base']['median_timing_cv'] * 100:.1f}% |",
        f"| pr | {det['pr']['runs']} | {det['pr']['files_checked']} | "
        f"{'✅' if det['pr']['is_deterministic'] else '❌'} | {det['pr']['median_timing_cv'] * 100:.1f}% |",
        "",
    ]

    if pairwise:
        lines += [
            "<details>",
            "<summary>Pairwise run matrix (individual run medians, diagnostic)</summary>",
            "",
            "Diagnostic only: each row compares one raw PR run against one raw base run. "
            "The headline verdict above uses paired per-file best-of-runs timings.",
            "",
            "| Comparison Run | PR Files | Base Files | Common | Function Set Matches | Med PR (s) | Med Base (s) | Med Diff (s) | Speedup % |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for row in pairwise:
            lines.append(
                f"| {row['comparison']} | {row['pr_files']} | {row['base_files']} | {row['common_files']} | "
                f"{row['function_set_matches']}/{row['common_files']} | {row['median_pr_time']:.4f}s | "
                f"{row['median_base_time']:.4f}s | {row['median_diff']:+.4f}s | {row['speedup_pct']:+.2f}% |"
            )
        lines += [
            "",
            "</details>",
            "",
        ]

    if corr["regressions"]:
        lines.append("#### ⚠️ Correctness Regressions (PR vs base)")
        lines.append("")
        lines.append(f"<details>\n<summary>{len(corr['regressions'])} file(s) with differing function sets</summary>")
        lines.append("")
        for m in corr["regressions"][:25]:
            lines.append(
                f"- `{m['file']}`: base {m['base_count']} funcs, PR {m['pr_count']} funcs "
                f"(+{len(m['only_in_pr'])} only in PR, -{len(m['only_in_base'])} only in base)"
            )
        if len(corr["regressions"]) > 25:
            lines.append(f"- ... and {len(corr['regressions']) - 25} more")
        lines.append("")
        lines.append("</details>")
        lines.append("")
        lines.extend(_classification_lines(corr.get("classification") or {}))

    if block_drift:
        lines.append("#### ℹ️ Block-count Drift (informational — not gated)")
        lines.append("")
        lines.append(
            "Functions present on both sides whose basic-block count changed. This is reported "
            "for visibility only and does not affect the correctness gate (which compares the "
            "function-address set)."
        )
        lines.append("")
        lines.append(f"<details>\n<summary>{len(block_drift)} function(s) with differing block counts</summary>")
        lines.append("")
        for d in block_drift[:25]:
            lines.append(f"- `{d['file']}` @ `{d['addr']}`: base {d['base_blocks']} → PR {d['pr_blocks']} blocks")
        if len(block_drift) > 25:
            lines.append(f"- ... and {len(block_drift) - 25} more")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    for side in ("base", "pr"):
        disagreeing = det[side]["files_disagreeing"]
        if disagreeing:
            lines.append(f"<details>\n<summary>{side}: {len(disagreeing)} non-deterministic file(s)</summary>")
            lines.append("")
            for d in disagreeing[:25]:
                lines.append(f"- `{d['file']}`: function counts across runs = {d['function_counts']}")
            if len(disagreeing) > 25:
                lines.append(f"- ... and {len(disagreeing) - 25} more")
            lines.append("")
            lines.append("</details>")
            lines.append("")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return output_path


def generate_html_report(model, output_path):
    """Render a styled standalone HTML report (uploaded as an artifact)."""
    perf = model["performance"]
    paired = perf["paired"]
    corr = model["correctness"]
    det = model["determinism"]
    base_s = perf["base_summary"]
    pr_s = perf["pr_summary"]
    wil = paired["wilcoxon"]

    def card(title, value):
        return (
            f'            <div class="stat-card">\n'
            f"                <h4>{title}</h4>\n"
            f'                <div class="stat-value">{value}</div>\n'
            f"            </div>\n"
        )

    corr_ok = corr["pass"]
    p_text = "n/a" if wil.get("p_value") is None else f"{wil['p_value']:.4f}"

    html = (
        """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SMDA Runtime Efficiency Evaluation</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 40px; background: #f5f5f5; }
        h1 { color: #333; border-bottom: 2px solid #4CAF50; padding-bottom: 10px; }
        h2 { color: #555; margin-top: 30px; }
        .summary { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }
        .summary h3 { margin-top: 0; color: #4CAF50; }
        .stats { display: flex; gap: 20px; flex-wrap: wrap; margin-top: 20px; }
        .stat-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); min-width: 200px; }
        .stat-card h4 { margin: 0 0 10px 0; color: #666; font-size: 14px; text-transform: uppercase; }
        .stat-value { font-size: 24px; font-weight: bold; color: #333; }
        .pass { color: #2e7d32; } .fail { color: #d32f2f; }
        .footer { margin-top: 40px; color: #888; font-size: 14px; text-align: center; }
    </style>
</head>
<body>
    <h1>SMDA Runtime Efficiency Evaluation</h1>
    <p>Generated: """
        + model["generated"]
        + """</p>
"""
    )

    if not corr_ok or not det["base"]["is_deterministic"] or not det["pr"]["is_deterministic"]:
        issues = []
        if not corr_ok:
            issues.append(f"{len(corr['regressions'])} correctness regression(s)")
        for side in ("base", "pr"):
            if not det[side]["is_deterministic"]:
                issues.append(f"{side} non-determinism ({len(det[side]['files_disagreeing'])} files)")
        html += f'    <div class="summary"><h3 class="fail">⚠️ Issues: {"; ".join(issues)}</h3></div>\n'

    html += '    <div class="summary">\n        <h3>Correctness & Performance</h3>\n        <div class="stats">\n'
    html += card("Correctness", '<span class="pass">PASS</span>' if corr_ok else '<span class="fail">FAIL</span>')
    html += card("Common Files", corr["n_common"])
    html += card("Regressions", len(corr["regressions"]))
    html += card("Median Paired Speedup", f"{paired['median_speedup']:+.2f}%")
    html += card("Median Paired Speedup 95% CI", f"[{paired['ci_median'][0]:+.2f}%, {paired['ci_median'][1]:+.2f}%]")
    html += card("Wilcoxon p", p_text)
    html += card("Timing Noise Band", f"±{paired.get('noise_floor_pct', 0.0):.1f}%")
    html += card("Block-count Drift (info)", len(perf.get("block_drift", [])))
    html += card("Verdict", paired["verdict"])
    html += "        </div>\n    </div>\n"

    html += '    <div class="summary">\n        <h3>Per-side Timing Context (best run per file)</h3>\n        <div class="stats">\n'
    html += card("base Files", base_s["files"])
    html += card("pr Files", pr_s["files"])
    html += card("Median base best time/file", f"{base_s['median_time']:.4f}s")
    html += card("Median pr best time/file", f"{pr_s['median_time']:.4f}s")
    html += card("base Func/s estimate", f"~{base_s['functions_per_sec']:.0f}")
    html += card("pr Func/s estimate", f"~{pr_s['functions_per_sec']:.0f}")
    html += "        </div>\n    </div>\n"

    html += '    <div class="summary">\n        <h3>Determinism</h3>\n        <div class="stats">\n'
    for side in ("base", "pr"):
        d = det[side]
        ok = "✅" if d["is_deterministic"] else "❌"
        html += card(f"{side} ({d['runs']} runs)", f"{ok} CV {d['median_timing_cv'] * 100:.1f}%")
    html += "        </div>\n    </div>\n"

    html += (
        '    <p class="footer">Evaluation script: evaluate_runtime.py | Runtime measurements: '
        + str(RUNTIME_PATH)
        + "</p>\n</body>\n</html>\n"
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    return output_path


def write_json_report(model, output_path):
    """Machine-readable report (schema-versioned)."""
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(model, f, indent=2, default=lambda o: sorted(o) if isinstance(o, (set, frozenset)) else str(o))
    return output_path


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #


def evaluate(runtime_path):
    """Parse folders under ``runtime_path`` and build the full report model.

    Returns ``(model, status)`` where ``status`` is one of ``"ok"``,
    ``"no_data"``. Does not decide exit codes (see ``main``).
    """
    global RUNTIME_PATH, CACHE_PATH
    RUNTIME_PATH = runtime_path
    CACHE_PATH = runtime_path / "cache"

    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if not runtime_path.exists():
        return {"generated": generated, "status": "no_data", "reason": f"{runtime_path} does not exist"}, "no_data"

    run_folders = discover_run_folders(runtime_path)
    base_folders = sorted(n for n in run_folders if n.startswith("base_"))
    pr_folders = sorted(n for n in run_folders if n.startswith("pr_"))
    print(f"Found base runs: {base_folders or '(none)'}")
    print(f"Found pr runs:   {pr_folders or '(none)'}")

    if not base_folders or not pr_folders:
        return (
            {
                "generated": generated,
                "status": "no_data",
                "reason": "missing base_* or pr_* run folders",
                "runs": {"base": len(base_folders), "pr": len(pr_folders)},
            },
            "no_data",
        )

    base_caches = {n: cache_reports(run_folders[n]) for n in base_folders}
    pr_caches = {n: cache_reports(run_folders[n]) for n in pr_folders}

    base_agg, base_meta = aggregate_runs(base_caches)
    pr_agg, pr_meta = aggregate_runs(pr_caches)

    base_det = check_determinism(base_agg)
    pr_det = check_determinism(pr_agg)

    paired = build_paired(base_agg, pr_agg)
    # Read the direction of each changed address out of the reports the run already produced.
    # Informational: it does not touch the gate, which still fails on any function-set difference.
    classification = classify_regressions(
        paired["regressions"], run_folders[base_folders[0]], run_folders[pr_folders[0]]
    )
    # Run-to-run noise band: both sides are timed in one job on one machine, so the
    # variation across a side's own repeated passes is the right scale to judge the
    # difference between them, and a median speedup within it is noise.
    noise_floor_pct = max(base_det["median_timing_cv"], pr_det["median_timing_cv"]) * 100.0
    paired_stats = compute_paired_stats(paired, noise_floor_pct=noise_floor_pct)

    model = {
        "schema_version": SCHEMA_VERSION,
        "generated": generated,
        "status": "ok",
        "runs": {"base": len(base_folders), "pr": len(pr_folders)},
        "determinism": {"base": base_det, "pr": pr_det},
        "correctness": {
            "pass": len(paired["regressions"]) == 0,
            "n_common": len(paired["common_files"]),
            "regressions": paired["regressions"],
            "only_in_base": paired["only_in_base"],
            "only_in_pr": paired["only_in_pr"],
            "classification": classification,
        },
        "performance": {
            "base_summary": side_summary(base_agg),
            "pr_summary": side_summary(pr_agg),
            "paired": paired_stats,
            "pairwise_runs": build_pairwise_matrix(base_caches, pr_caches),
            "heaviest_files": heaviest_files(paired, base_agg),
            "degenerate_files": paired["degenerate"],
            "block_drift": paired["block_drift"],
        },
        "meta": {"base": base_meta, "pr": pr_meta},
    }
    return model, "ok"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate SMDA base-vs-PR benchmark runs")
    parser.add_argument("--runtime-path", type=Path, default=RUNTIME_PATH, help="Folder containing base_*/pr_* runs")
    parser.add_argument("--no-gate", action="store_true", help="Report only; never exit non-zero")
    parser.add_argument(
        "--no-fail-on-nondeterminism",
        action="store_true",
        help="Do not fail CI when a side's repeated runs disagree (still reported)",
    )
    parser.add_argument("--require-data", action="store_true", help="Exit non-zero when there is no comparable data")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    gate = not (args.no_gate or os.environ.get("SMDA_BENCH_GATE") == "0")

    print("=" * 80)
    print("SMDA Runtime Efficiency Evaluation")
    print("=" * 80)

    model, status = evaluate(args.runtime_path)

    cache_path = args.runtime_path / "cache"
    cache_path.mkdir(parents=True, exist_ok=True)

    reasons = []
    exit_code = 0

    if status == "no_data":
        print(f"No comparable data: {model.get('reason')}")
        model.setdefault("gate", {"enabled": gate, "failed": False, "exit_code": 0, "reasons": ["no comparable data"]})
        # Still emit minimal reports so artifacts exist.
        with open(cache_path / "evaluation.json", "w", encoding="utf-8") as f:
            json.dump(model, f, indent=2)
        with open(cache_path / "evaluation.md", "w", encoding="utf-8") as f:
            f.write(
                "### 📊 SMDA Performance Evaluation Benchmark Results\n\n"
                f"_No comparable data: {model.get('reason')}._\n"
            )
        with open(cache_path / "evaluation.html", "w", encoding="utf-8") as f:
            f.write(
                f"<html><body><h1>SMDA Evaluation</h1><p>No comparable data: {model.get('reason')}</p></body></html>"
            )
        if gate and args.require_data:
            print("FAIL: no comparable data (--require-data)")
            return 3
        return 0

    nondet_sides = [s for s in ("base", "pr") if not model["determinism"][s]["is_deterministic"]]
    correctness_failed = not model["correctness"]["pass"]

    if nondet_sides:
        reasons.append(f"non-determinism on: {', '.join(nondet_sides)}")
    if correctness_failed:
        n = len(model["correctness"]["regressions"])
        reasons.append(f"{n} correctness regression(s) vs base")

    if gate:
        if nondet_sides and not args.no_fail_on_nondeterminism:
            exit_code = 2
        elif correctness_failed:
            exit_code = 1

    model["gate"] = {"enabled": gate, "failed": exit_code != 0, "exit_code": exit_code, "reasons": reasons}

    write_json_report(model, cache_path / "evaluation.json")
    generate_html_report(model, cache_path / "evaluation.html")
    generate_markdown_report(model, cache_path / "evaluation.md")
    print(f"Reports written to {cache_path}")

    paired = model["performance"]["paired"]
    print(
        f"Correctness: {'PASS' if model['correctness']['pass'] else 'FAIL'} "
        f"({len(model['correctness']['regressions'])} regressions); "
        f"median speedup {paired['median_speedup']:+.2f}% "
        f"CI[{paired['ci_median'][0]:+.2f}%,{paired['ci_median'][1]:+.2f}%]; verdict: {paired['verdict']}"
    )
    if reasons:
        print("Gate reasons: " + "; ".join(reasons))
    print(f"Exit code: {exit_code}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
