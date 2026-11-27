#!/usr/bin/env python3
"""Validate experimental JSONL and compare ten ordered baseline/observation pairs."""
import argparse
import json
from pathlib import Path
import statistics

EVENT = {"version", "type", "kind", "monotonicNs", "sequence"}
COUNTS = {"expected", "attempted", "submitted", "reservationFailed", "consumed"}
METRICS = {"workloadElapsedNs", "collectorMaxRssKiB", "collectorCpuUs", "workloadCpuUs"}
FLAGS = {"workloadCompleted", "collectionComplete", "detached"}
SUMMARY = {"version", "type", "mode", "stimulus", "workloadCount", "intervalUs"} | COUNTS | METRICS | FLAGS


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def integer(value, lower, upper):
    return type(value) is int and lower <= value <= upper


def read_report(path):
    summary = None
    seen = set()
    with Path(path).open("rb") as stream:
        total = 0
        for raw in iter(lambda: stream.readline(2049), b""):
            total += len(raw)
            if len(raw) > 2048 or total > 160 * 1024 * 1024 or summary is not None:
                raise ValueError("Oversized report or data after summary")
            if not raw.endswith(b"\n"):
                raise ValueError("Truncated record")
            row = json.loads(raw, object_pairs_hook=unique)
            if not isinstance(row, dict) or type(row.get("version")) is not int or row["version"] != 1:
                raise ValueError("Unsupported record")
            if row.get("type") == "event":
                if (set(row) != EVENT or row["kind"] != "getpid" or
                        not integer(row["monotonicNs"], 1, 2**64 - 1) or
                        not integer(row["sequence"], 1, 1000000) or row["sequence"] in seen):
                    raise ValueError("Invalid or duplicate event")
                seen.add(row["sequence"])
            elif row.get("type") == "summary":
                if (set(row) != SUMMARY or row["mode"] not in
                        ("observe", "baseline", "outside", "saturation") or
                        row["stimulus"] != "synthetic" or
                        not integer(row["workloadCount"], 1, 1000000) or
                        not integer(row["intervalUs"], 0, 100000) or
                        any(not integer(row[k], 0, 1000000) for k in COUNTS) or
                        any(not integer(row[k], 0, 2**63 - 1) for k in METRICS) or
                        any(type(row[k]) is not bool for k in FLAGS)):
                    raise ValueError("Invalid summary")
                summary = row
            else:
                raise ValueError("Unknown record type")
    if summary is None:
        raise ValueError("Missing summary: collection is incomplete")
    s = summary
    if len(seen) != s["consumed"] or (seen and max(seen) > s["attempted"]):
        raise ValueError("Event/count mismatch")
    if s["submitted"] > s["attempted"] or s["attempted"] - s["submitted"] != s["reservationFailed"]:
        raise ValueError("Counter mismatch")
    if s["expected"] != (0 if s["mode"] == "outside" else s["workloadCount"]):
        raise ValueError("Expected count does not match workload/mode")
    reconciled = (s["mode"] != "baseline" and s["workloadCompleted"] and s["detached"] and
                  s["workloadElapsedNs"] > 0 and s["attempted"] == s["expected"] and
                  s["submitted"] == s["consumed"] and s["reservationFailed"] == 0)
    if s["collectionComplete"] and not reconciled:
        raise ValueError("Unsupported completeness claim")
    if s["mode"] == "baseline" and (seen or any(s[k] for k in COUNTS - {"expected"})):
        raise ValueError("Baseline cannot contain sensor observations")
    return s


def compare(paths):
    if len(paths) != 20:
        raise ValueError("Exactly ten ordered baseline/observe pairs are required")
    pairs = [(read_report(paths[i]), read_report(paths[i + 1])) for i in range(0, 20, 2)]
    ratios = []
    for baseline, observed in pairs:
        if (baseline["mode"] != "baseline" or not baseline["workloadCompleted"] or
                baseline["workloadElapsedNs"] == 0 or observed["mode"] != "observe" or
                not observed["collectionComplete"] or observed["collectorMaxRssKiB"] == 0 or
                baseline["expected"] != observed["expected"] or
                baseline["intervalUs"] != observed["intervalUs"] or
                baseline["workloadCount"] != pairs[0][0]["workloadCount"] or
                baseline["intervalUs"] != pairs[0][0]["intervalUs"]):
            raise ValueError("Unusable performance pair")
        ratios.append(observed["workloadElapsedNs"] / baseline["workloadElapsedNs"] - 1)
    rss = max(s["collectorMaxRssKiB"] for _, s in pairs)
    median = statistics.median(ratios)
    return {"pairs": 10, "medianSlowdown": median, "minSlowdown": min(ratios),
            "maxSlowdown": max(ratios), "slowdownStddev": statistics.stdev(ratios),
            "maxCollectorRssKiB": rss,
            "provisionalGatePassed": median <= 0.10 and rss <= 65536}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", action="store_true")
    parser.add_argument("reports", nargs="+")
    args = parser.parse_args()
    try:
        if args.compare:
            result = compare(args.reports)
            ok = result["provisionalGatePassed"]
        else:
            if len(args.reports) != 1:
                parser.error("Single-report mode expects exactly one report")
            result = read_report(args.reports[0])
            ok = result["collectionComplete"]
            if result["mode"] == "baseline":
                ok = result["workloadCompleted"] and result["workloadElapsedNs"] > 0
        print(json.dumps(result, sort_keys=True))
        return 0 if ok else 1
    except (ValueError, OSError, UnicodeError) as error:
        print(f"Invalid experimental report: {error}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
