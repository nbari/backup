"""Render successful measurements and refusals without conflating the two."""

from __future__ import annotations

import json
import math
from pathlib import Path
from itertools import groupby

from measure_tree import MeasurementError


def growth(n1: int, t1: float | None, n2: int, t2: float | None) -> float | None:
    if n2 <= n1 or t1 is None or t2 is None or min(t1, t2) <= 1:
        return None
    return math.log(t2 / t1) / math.log(n2 / n1)


def linear(first: tuple[int, float], second: tuple[int, float], size: int) -> float:
    """The time of `size` had each item gone on costing what it did between
    the two sizes before. A fixed cost does not change it."""
    (n1, t1), (n2, t2) = first, second
    return t2 + max(0.0, t2 - t1) * (size - n2) / (n2 - n1)


def beyond(expected: float, before: float, elapsed: float) -> bool:
    return elapsed - before > 1.5 * (expected - before) and elapsed - expected > 0.5


def series(row: dict) -> tuple[str, str, str]:
    return row["set"], row["destination"], row["operation"]


def memory_marks(rows: list[dict]) -> set[int]:
    grouped: dict[tuple[str, str, str], list[tuple[int, dict]]] = {}
    for i, row in enumerate(rows):
        if row["operation"] != "fill":
            grouped.setdefault(series(row), []).append((i, row))
    marks = set()
    for group in grouped.values():
        for success, entries in groupby(group, key=lambda entry: entry[1]["status"] == "ok"):
            if not success:
                continue
            points = [(row["size"], index, row.get("peak_rss_bytes")) for index, row in entries]
            low, high = min(points), max(points)
            if high[0] > low[0] and low[2] and high[2] and high[2] > 1.5 * low[2]:
                marks.add(high[1])
    return marks


def cell(value: object) -> str:
    return str(value).replace("|", r"\|").replace("\n", " ").replace("\r", " ")


def number(value: int | float | None, divisor: int = 1) -> str:
    return "—" if value is None else f"{value / divisor:.3f}"


def table(paths: list[Path]) -> None:
    print("Caches were not dropped. RSS and peak space are sampled. "
          "`Linear s` is the time expected from the two sizes before. `?` marks an exponent above "
          "1.2, or a step more than 1.5 times and 0.5 s beyond the linear one. "
          "`memory grows` marks more than 1.5× RSS from the smallest to the largest size. "
          "Marks call for a repeat; no mark is not proof of flat or linear growth.")
    for path in paths:
        with path.open(encoding="utf-8") as stream:
            try:
                header = json.loads(next(stream, "null"))
                rows = [json.loads(line) for line in stream]
            except ValueError:
                raise MeasurementError("invalid results JSON lines") from None
        if not isinstance(header, dict) or header.get("type") != "header" or header.get("schema") != 1:
            raise MeasurementError("missing or unsupported results header")
        print(f"\n### {cell(path.name)}\n")
        print(f"Binary: {cell(header['version'])} (`{cell(header['sha256'])}`). "
              f"Seed: {header['seed']}. Interval: {header['sample_interval_seconds']} s. "
              f"Machine: {cell(header['machine'])}.\n")
        print("| Set | Size | Target | Operation | Prior versions | Wall s | Latest run s | "
              "RSS MiB | Temp MiB | Peak state MiB | State MiB | Catalog MiB | Store MiB | Objects | "
              "Exponent | Linear s | Result |")
        print("|---|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|")
        previous: dict[tuple[str, str, str], list[tuple[int, float]]] = {}
        memory = memory_marks(rows)
        fills = 0
        for i, row in enumerate(rows):
            if row["operation"] == "fill" and row["status"] == "ok":
                fills += 1
                continue
            key = series(row)
            size, elapsed = row["size"], row.get("wall_seconds") if row["status"] == "ok" else None
            points = previous.setdefault(key, [])
            old_size, old_time = points[-1] if points else (size, None)
            exp = growth(old_size, old_time, size, elapsed)
            expected, over = None, False
            if elapsed is None:
                points.clear()
            else:
                point = (size, elapsed)
                if len(points) == 2:
                    expected = linear(*points, size)
                    over = beyond(expected, points[-1][1], elapsed)
                    points.pop(0)
                points.append(point)
            mark = " ?" if exp is not None and exp > 1.2 else ""
            result = row["status"]
            if result != "ok":
                result += ": " + row["reason"]
            elif i in memory:
                result += "; memory grows"
            values = (key[0], size, *key[1:], row["versions_before"], number(elapsed),
                      number(row.get("latest_run_seconds")),
                      *(number(row.get(metric), 1 << 20) for metric in (
                          "peak_rss_bytes", "peak_temp_bytes", "peak_state_bytes", "state_bytes",
                          "catalog_bytes", "destination_bytes",
                      )), row.get("destination_objects", "—"), number(exp) + mark,
                      number(expected) + (" ?" if over else ""), result)
            print("| " + " | ".join(map(cell, values)) + " |")
        if fills:
            print(f"\n{fills} successful history buildup commands are in the raw results only.")
        print("\nPrune leaves catalog objects younger than 24 hours for a later prune; "
              "the row excludes that part of the sweep.")
