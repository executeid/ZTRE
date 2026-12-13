#!/usr/bin/env python3
"""Summarise a lateral-movement matrix run (tests/cluster/lateral_movement_matrix.sh).

Usage: analyze_lateral.py evidence/lateral/<run>

Writes into the run directory:
  probes.csv    one row per probe, times in ms relative to the attack request (t0)
  summary.json  per arm and path (below)
and prints a table.

Per trial and path:
  reachable    at least one probe got through (ok, or refused: the host answered)
  open_at_end  a probe started in the last END_WINDOW_MS of the window got through
  cut_ms       start of the first failing probe after the last successful one,
               when the path was reachable and is closed at the end
  ok_after_label  successful probes that started after the quarantine label appeared
For est_redis (the connection opened at t0), "reachable" means it was
established and cut_ms is when its PONG replies stopped.

Proportions come with a Wilson 95% interval, because with 10-30 trials per arm
a bare percentage overstates certainty (0/10 still allows up to 28%).
Standard library only.
"""
import csv
import json
import math
import statistics
import sys
from pathlib import Path

PASS = {"ok", "refused"}
# Paths that end at a Boutique pod: invalid in trials where ZTRE had quarantined
# Boutique pods (the target, not the foothold, was isolated).
BOUTIQUE_PATHS = {"redis_svc", "redis_pod", "cart_svc", "catalog_svc", "frontend_svc", "est_redis"}
END_WINDOW_MS = 3000


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h) * 100, 1), round(min(1.0, c + h) * 100, 1)]


def load_probes(run, trial):
    rows = []
    path = run / trial["log"]
    if not path.exists():
        return rows
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        s_cs, e_cs, name, result = parts
        try:
            s = int(s_cs) * 10 + trial["clock_offset_ms"] - trial["t0_ms"]
            e = int(e_cs) * 10 + trial["clock_offset_ms"] - trial["t0_ms"]
        except ValueError:
            continue
        rows.append({"start_ms": s, "end_ms": e, "path": name, "result": result})
    return rows


def path_outcome(probes, label_ms, window_end):
    probes = sorted(probes, key=lambda p: p["start_ms"])
    oks = [p for p in probes if p["result"] in PASS]
    reachable = bool(oks)
    last_ok = oks[-1] if oks else None
    if probes and probes[0]["path"].startswith("est_"):
        # Established connection: replies only; "closed" marks the end.
        open_at_end = bool(last_ok) and last_ok["end_ms"] >= window_end - END_WINDOW_MS
        cut = last_ok["end_ms"] if (last_ok and not open_at_end) else None
    else:
        open_at_end = any(p["result"] in PASS for p in probes
                          if p["start_ms"] >= window_end - END_WINDOW_MS)
        cut = None
        if reachable and not open_at_end:
            after = [p for p in probes if p["start_ms"] > last_ok["start_ms"] and p["result"] not in PASS]
            cut = after[0]["start_ms"] if after else None
    return {
        "reachable": reachable,
        "open_at_end": open_at_end,
        "cut_ms": cut,
        "last_ok_ms": last_ok["end_ms"] if last_ok else None,
        "ok_after_label": (sum(1 for p in oks if p["start_ms"] > label_ms)
                           if label_ms is not None else None),
        "probes": len(probes),
        "results": {r: sum(1 for p in probes if p["result"] == r)
                    for r in sorted({p["result"] for p in probes})},
    }


def med(v):
    return statistics.median(v) if v else None


def main():
    run = Path(sys.argv[1])
    meta = json.loads((run / "meta.json").read_text()) if (run / "meta.json").exists() else {}
    window_end = int(meta.get("duration_s", 40)) * 1000
    trials = [json.loads(l) for l in (run / "trials.jsonl").read_text().splitlines() if l.strip()]

    per = {}  # (arm, path) -> [outcome]
    excluded = []  # trials whose Boutique paths were dropped
    with open(run / "probes.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["arm", "trial", "path", "start_ms", "end_ms", "result",
                                          "quarantine_label_ms"])
        w.writeheader()
        for t in trials:
            probes = load_probes(run, t)
            for p in probes:
                if p["path"] in ("start", "end"):
                    continue
                w.writerow({"arm": t["arm"], "trial": t["trial"], **p,
                            "quarantine_label_ms": t.get("quarantine_label_ms")})
            paths = sorted({p["path"] for p in probes} - {"start", "end"})
            if t.get("boutique_quarantined", 0) > 0:
                excluded.append(f'{t["arm"]}#{t["trial"]}')
                paths = [p for p in paths if p not in BOUTIQUE_PATHS]
            for name in paths:
                o = path_outcome([p for p in probes if p["path"] == name],
                                 t.get("quarantine_label_ms"), window_end)
                per.setdefault((t["arm"], name), []).append(o)

    summary = {}
    for (arm, name), outs in sorted(per.items()):
        n = len(outs)
        reach = [o for o in outs if o["reachable"]]
        open_end = sum(o["open_at_end"] for o in outs)
        cuts = [o["cut_ms"] for o in reach if o["cut_ms"] is not None]
        oal = [o["ok_after_label"] for o in outs if o["ok_after_label"] is not None]
        summary.setdefault(arm, {})[name] = {
            "trials": n,
            "reachable": len(reach),
            "reachable_pct_ci95": wilson(len(reach), n),
            "open_at_end": open_end,
            "open_at_end_pct": round(100 * open_end / n, 1),
            "open_at_end_pct_ci95": wilson(open_end, n),
            "cut_ms_median": med(cuts),
            "cut_ms_range": [min(cuts), max(cuts)] if cuts else None,
            "cut_trials": len(cuts),
            "ok_after_label_median": med(oal),
            "results_total": {r: sum(o["results"].get(r, 0) for o in outs)
                              for r in sorted({r for o in outs for r in o["results"]})},
        }
    labels = {}
    for t in trials:
        if t.get("quarantine_label_ms") is not None:
            labels.setdefault(t["arm"], []).append(t["quarantine_label_ms"])
    out = {"meta": meta,
           "quarantine_label_ms_median": {a: med(v) for a, v in labels.items()},
           "restarts_nonzero": {a: sum(1 for t in trials if t["arm"] == a and t.get("restarts", 0) != 0)
                                for a in dict.fromkeys(t["arm"] for t in trials)},
           "trials_boutique_paths_excluded": excluded,
           "paths": summary}
    (run / "summary.json").write_text(json.dumps(out, indent=2))

    if excluded:
        print(f"Boutique paths excluded (Boutique pods quarantined): {', '.join(excluded)}")
    fmt = "{:<9} {:<15} {:>9} {:>17} {:>12} {:>16}"
    print(fmt.format("arm", "path", "reachable", "open at end", "cut median", "cut range"))
    for arm, paths in summary.items():
        for name, s in paths.items():
            ci = s["open_at_end_pct_ci95"]
            cut = "-" if s["cut_ms_median"] is None else f"{s['cut_ms_median'] / 1000:.2f}s"
            rng = "-" if not s["cut_ms_range"] else \
                f"{s['cut_ms_range'][0] / 1000:.2f}-{s['cut_ms_range'][1] / 1000:.2f}s"
            print(fmt.format(arm, name, f"{s['reachable']}/{s['trials']}",
                             f"{s['open_at_end']}/{s['trials']} [{ci[0]:.0f}-{ci[1]:.0f}%]",
                             cut, rng))


if __name__ == "__main__":
    main()
