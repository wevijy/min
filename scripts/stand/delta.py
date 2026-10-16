#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Difference of two snap.sh snapshots per emulator (TASK-342, TASK-368).

usage: delta.py <out-dir> <label0> <label1> [serial ...]

Prints the window, CPU as % of one core, threads, PSS / Java / Native heap,
per-uid rx/tx bytes and packets (netstats `mAppUidStatsMap`), wlan0 IPv6
counters and the service-notification post count. A changed pid is flagged:
the counters of a restarted process do not subtract.
"""
import re, sys
sp = sys.argv[1]
def rd(s, l, f): return open(f"{sp}/snap-{s}-{l}/{f}").read()
def meta(s, l, k): return int(re.search(k + r"=(\d+)", rd(s, l, "meta.txt")).group(1))
def stat(s, l):
    f = rd(s, l, "stat.txt").split(")")[1].split()
    return int(f[11]), int(f[12]), int(f[17])
def uidmap(s, l):
    uid = meta(s, l, "uid")
    m = re.search(r"mAppUidStatsMap:.*?\n\s*%d (\d+) (\d+) (\d+) (\d+)" % uid, rd(s, l, "netstats.txt"), re.S)
    return tuple(map(int, m.groups()))
def status(s, l, k): return re.search(k + r":\s+(\d+)", rd(s, l, "status.txt")).group(1)
def pss(s, l):
    t = rd(s, l, "meminfo.txt")
    return tuple(re.search(k + r":\s+(\d+)", t).group(1) for k in ("TOTAL PSS", "Java Heap", "Native Heap"))
def snmp(s, l):
    return {p[0]: int(p[1]) for p in (x.split() for x in rd(s, l, "snmp6.txt").splitlines()) if len(p) == 2}
def journal(s, l):
    try:
        return sum(int(p[0]) for p in (x.split() for x in rd(s, l, "journal.txt").splitlines()) if p and p[0].isdigit())
    except FileNotFoundError:
        return None
def posts(s, l): return rd(s, l, "power.txt").count("ACQ NotificationManagerService:post:org.min.android")
a, b = sys.argv[2], sys.argv[3]
for s in sys.argv[4:] or ["emulator-5554", "emulator-5556"]:
    dt = meta(s, b, "date") - meta(s, a, "date")
    if meta(s, a, "pid") != meta(s, b, "pid"): print(f"!! {s} pid changed")
    u0, s0, _ = stat(s, a); u1, s1, th = stat(s, b)
    t = (u1 - u0) + (s1 - s0)
    print(f"== {s} window {dt}s")
    print(f"cpu {t/100:.2f} cpu-s, {t/dt:.3f}% of one core; threads {stat(s,a)[2]} -> {th}")
    print(f"PSS/Java/Native kB {pss(s,a)} -> {pss(s,b)}")
    d = [y - x for x, y in zip(uidmap(s, a), uidmap(s, b))]
    print(f"uid rxB {d[0]} rxP {d[1]} txB {d[2]} txP {d[3]} => rx {d[0]/dt:.0f} B/s {d[1]/dt:.2f} p/s, tx {d[2]/dt:.0f} B/s {d[3]/dt:.2f} p/s")
    x, y = snmp(s, a), snmp(s, b)
    print("  " + " ".join(f"{k} +{y[k]-x[k]}" for k in ["Ip6InMcastPkts", "Ip6OutMcastPkts", "Ip6InOctets", "Ip6OutOctets"] if k in x))
    print(f"  notification posts in power history: {posts(s,a)} -> {posts(s,b)}")
    j0, j1 = journal(s, a), journal(s, b)
    if j0 is not None and j1 is not None:
        print(f"  diag journal bytes {j0} -> {j1}: {(j1-j0)/dt*60:.0f} B/min")
