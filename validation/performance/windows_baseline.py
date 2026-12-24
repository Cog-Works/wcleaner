#!/usr/bin/env python3
"""Measure shipping Windows entry points against generated data only."""

import argparse
import ctypes as c
from ctypes import wintypes as w
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path, PureWindowsPath
import platform
import re
import statistics
import subprocess
import tempfile
import time

POLL_SECONDS = 0.010
MAX_SECONDS = 30
ROW_COUNTS = (1_000, 10_000)
FILE_COUNTS = (1_024, 8_192)
CATALOG_REPEATS = 64
MAX_CARDS = 8


class MemoryCounters(c.Structure):
    _fields_ = [
        ("size", w.DWORD),
        ("faults", w.DWORD),
        ("peak_working_set", c.c_size_t),
        ("working_set", c.c_size_t),
        ("peak_paged_pool", c.c_size_t),
        ("paged_pool", c.c_size_t),
        ("peak_nonpaged_pool", c.c_size_t),
        ("nonpaged_pool", c.c_size_t),
        ("page_file", c.c_size_t),
        ("peak_page_file", c.c_size_t),
    ]


class ProcessMetrics:
    def __init__(self):
        psapi = c.WinDLL("psapi", use_last_error=True)
        kernel = c.WinDLL("kernel32", use_last_error=True)
        self.memory = psapi.GetProcessMemoryInfo
        self.memory.argtypes = [w.HANDLE, c.POINTER(MemoryCounters), w.DWORD]
        self.memory.restype = w.BOOL
        self.times = kernel.GetProcessTimes
        self.times.argtypes = [w.HANDLE, *([c.POINTER(w.FILETIME)] * 4)]
        self.times.restype = w.BOOL

    def peak(self, handle):
        counters = MemoryCounters(size=c.sizeof(MemoryCounters))
        if self.memory(handle, c.byref(counters), counters.size):
            return counters.peak_working_set or None
        return None

    def cpu_ms(self, handle):
        stamps = [w.FILETIME() for _ in range(4)]
        if not self.times(handle, *(c.byref(stamp) for stamp in stamps)):
            return None
        return sum(stamp.dwLowDateTime | stamp.dwHighDateTime << 32 for stamp in stamps[2:]) / 10_000


def measure(api, argv, temporary, env):
    stdout, stderr = temporary / "child.stdout", temporary / "child.stderr"
    peak = None
    timeout = False
    with stdout.open("wb") as output, stderr.open("wb") as errors:
        started = time.perf_counter()
        with subprocess.Popen(
            [str(arg) for arg in argv],
            cwd=temporary,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=errors,
        ) as proc:
            # CPython on Windows owns this kernel handle until Popen is disposed.
            # Reopening by PID can race the exit of a short-lived CLI process.
            handle = w.HANDLE(int(proc._handle))
            while True:
                sample = api.peak(handle)
                if sample is not None:
                    peak = sample if peak is None else max(peak, sample)
                delay = time.perf_counter() - started
                if proc.poll() is not None:
                    break
                if delay > MAX_SECONDS:
                    timeout = True
                    proc.kill()
                    proc.wait()
                    break
                time.sleep(POLL_SECONDS)
            wall_ms = (time.perf_counter() - started) * 1_000
            cpu_ms = api.cpu_ms(handle)
            exit_code = proc.returncode
    return {
        "wall_ms": round(wall_ms, 3),
        "cpu_ms": None if cpu_ms is None else round(cpu_ms, 3),
        "peak_working_set_bytes": peak,
        "exit_code": exit_code,
        "timed_out": timeout,
        "stdout_bytes": stdout.stat().st_size,
    }, stdout.read_text(encoding="utf-8", errors="replace"), stderr.read_text(
        encoding="utf-8", errors="replace"
    )


def summarize(samples, metric):
    values = sorted(sample[metric] for sample in samples if sample.get(metric) is not None)
    if not values:
        return None
    return {
        "count": len(values),
        "median": statistics.median(values),
        # Twenty warm repeats permit a nontrivial nearest-rank p95; show n.
        "p95": values[math.ceil(len(values) * 0.95) - 1],
        "min": values[0],
        "max": values[-1],
    }


def phase_summary(samples):
    metrics = (
        "wall_ms", "cpu_ms", "peak_working_set_bytes", "frame_fps",
        "max_frame_gap_ms", "app_peak_working_set_bytes",
    )
    return {key: summary for key in metrics if (summary := summarize(samples, key)) is not None}


def make_scan_tree(root, count):
    payload = b"wcleaner synthetic scan fixture\n" * 4
    before = {}
    for i in range(count):
        folder = root / f"set-{i // 64:04}"
        folder.mkdir(parents=True, exist_ok=True)
        suffix = "tmp" if i % 4 == 0 else "keep"
        path = folder / f"entry-{i:05}.{suffix}"
        path.write_bytes(payload)
        before[path.relative_to(root)] = payload
    return before


def scan_validation(stdout, root, count):
    report = json.loads(stdout)
    if report["read_only"] is not True or report["cancelled"] or report["truncated"]:
        raise RuntimeError("junk scan did not complete read-only with the expected coverage")
    candidates = report["candidates"]
    if report["candidate_count"] != count or len(candidates) != count:
        raise RuntimeError(f"expected {count} synthetic candidates, got {len(candidates)}")
    if any(not PureWindowsPath(item["path"]).is_relative_to(root) for item in candidates):
        raise RuntimeError("unexpected candidate outside the generated fixture")
    return {"candidates": count, "issues": len(report["issues"]), "read_only": True}


def catalog_validation(output, expected):
    report = json.loads(output.read_text(encoding="utf-8"))["benchmark"]
    output.unlink()  # require fresh evidence on every subprocess run
    actual = report["total_cases"]
    correct = report["correct_cases"]
    if actual != expected or correct != actual:
        raise RuntimeError(f"expected {expected} correct fixture matches; got {correct}/{actual}")
    return {"correct_cases": correct, "total_cases": actual}


def desktop_validation(stdout, rows):
    frames = re.search(r"SMOKE frames=(\d+) fps=([\d.]+) max_frame_gap_ms=([\d.]+)", stdout)
    memory = re.search(r"SMOKE memory_before_bytes=(\d+) memory_after_bytes=(\d+) peak_bytes=(\d+)", stdout)
    count = re.search(r"size_of_set: Some\((\d+)\)", stdout)
    if not frames or not memory or not count:
        raise RuntimeError("native window did not report frame, memory, and inventory evidence")
    # The list shows a few program cards side by side, as many as fit, so it has
    # one row for every few programs. Any other count must not silently pass.
    set_size = int(count[1])
    cards = next((n for n in range(1, MAX_CARDS + 1) if -(-rows // n) == set_size), None)
    if cards is None or int(frames[1]) < 1:
        raise RuntimeError(f"expected rows for {rows} programs; set contained {set_size}")
    return {
        "frames": int(frames[1]),
        "frame_fps": float(frames[2]),
        "max_frame_gap_ms": float(frames[3]),
        "app_working_set_before_scroll_bytes": int(memory[1]),
        "app_working_set_after_scroll_bytes": int(memory[2]),
        "app_peak_working_set_bytes": int(memory[3]),
        "fixture_program_rows": rows,
        "cards_per_row": cards,
        "virtual_accessibility_set_size": set_size,
    }


def repeat(report, name, argv, root, env, repeats, validate, api, optional=False):
    samples = []
    case = {"status": "running", "samples": samples}
    report["workloads"][name] = case
    for index in range(repeats + 1):
        sample, stdout, stderr = measure(api, argv, root, env)
        sample["phase"] = "first_process" if index == 0 else "warm_process"
        try:
            if sample["timed_out"] or sample["exit_code"] != 0:
                raise RuntimeError(f"process failed: {sample['exit_code']}, timeout={sample['timed_out']}")
            sample.update(validate(stdout))
        except (RuntimeError, OSError, ValueError, KeyError) as error:
            case.update(status="incomplete", reason=str(error), stderr_tail=stderr[-1000:])
            if optional:
                print(f"{name}: incomplete ({error}); no successful baseline reported")
                return
            raise
        samples.append(sample)
    case["status"] = "passed"
    case["first_process"] = samples[0]
    case["warm_summary"] = phase_summary(samples[1:])
    print(f"{name}: first-process measurements {json.dumps(case['first_process'], sort_keys=True)}", flush=True)
    print(f"{name}: warm measurements {json.dumps(case['warm_summary'], sort_keys=True)}", flush=True)


def run(args, report):
    api = ProcessMetrics()
    bin_dir = args.bin_dir.resolve()
    with tempfile.TemporaryDirectory(prefix="wcleaner-windows-perf-") as directory:
        root = Path(directory)
        home = root / "localappdata"
        home.mkdir()
        env = dict(os.environ, LOCALAPPDATA=str(home), ZGX_RENDERER="gpu")

        for count in FILE_COUNTS:
            fixture = root / f"scan-{count}"
            generated = make_scan_tree(fixture, count)
            name = f"junk-scan-{count}-files"
            repeat(
                report, name,
                [bin_dir / "wcleaner-cli.exe", "junk", "scan", "--root", fixture,
                 "--pattern", "*.tmp", "--max-depth", "3", "--max-entries", str(count * 2)],
                root, env, args.warm_repeats, lambda stdout: scan_validation(stdout, fixture, count // 4),
                api,
            )
            after = {path.relative_to(fixture): path.read_bytes() for path in fixture.rglob("*") if path.is_file()}
            report["workloads"][name]["fixture_unchanged"] = generated == after
            if generated != after:
                raise RuntimeError("read-only scan modified its generated fixture")
            print(f"{name}: all generated files unchanged", flush=True)

        cache = root / "catalog-cache"
        cache.mkdir()
        keys, output, cases = root / "fixture-keys.json", root / "matches.json", root / "cases.json"
        original = json.loads(args.catalog_cases.read_text(encoding="utf-8"))
        multiplied = [
            dict(case, case_id=f"{case['case_id']}-replay-{stamp:03}")
            for stamp in range(CATALOG_REPEATS)
            for case in original["cases"]
        ]
        cases.write_text(json.dumps(dict(original, cases=multiplied)), encoding="utf-8")
        subprocess.run(
            [str(bin_dir / "wcleaner-catalog-benchmark-fixture.exe"),
             "--cache-dir", str(cache), "--trust-store", str(keys)],
            cwd=root, env=env, check=True, timeout=MAX_SECONDS,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        repeat(
            report, "catalog-fixture-match-replay",
            [bin_dir / "wcleaner-catalog-benchmark.exe", "evaluate-matches",
             "--cache-dir", cache, "--cases", cases, "--trusted-key-store", keys,
             "--output", output, "--now-epoch-seconds", "1800000000"],
            root, env, args.warm_repeats, lambda _: catalog_validation(output, len(multiplied)), api,
        )
        for count in ROW_COUNTS:
            repeat(
                report, f"desktop-scroll-{count}-rows",
                [bin_dir / "wcleaner-desktop.exe", "--smoke-test", f"--fixture-rows={count}"],
                root, env, args.warm_repeats, lambda stdout: desktop_validation(stdout, count), api,
                optional=True,
            )


def commit(value):
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise argparse.ArgumentTypeError("expected a full commit SHA")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--catalog-cases", type=Path, required=True)
    parser.add_argument("--baseline-sha", required=True, type=commit,
                        help="the commit that --bin-dir was built from")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--warm-repeats", type=int, default=20, choices=range(20, 41))
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("this baseline measures native Windows process counters")
    args.catalog_cases = args.catalog_cases.resolve()
    report = {
        "schema": 1,
        "baseline_sha": args.baseline_sha,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "logical_processors": os.cpu_count(),
            "runner_image": os.getenv("ImageOS"),
            "runner_image_version": os.getenv("ImageVersion"),
        },
        "method": {
            "first_process": "first run after creating the corpus, not an OS-cold cache measurement",
            "warm_process": "fresh processes on the same fixture and Windows runner",
            "warm_repeats": args.warm_repeats,
            "p95": "nearest rank across warm process repetitions",
            "endpoint_wall_clock": "process launch through exit including output/fixture overhead",
            "peak_working_set": "maximum process-reported peak available while polling at 10 ms",
            "desktop_frames": "fixture FrameClock and accessibility evidence, not screenshot verification",
        },
        "workloads": {},
    }
    print(f"Windows measurement host {json.dumps(report['host'], sort_keys=True)}", flush=True)
    try:
        run(args, report)
    finally:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
