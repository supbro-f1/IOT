"""Summarise the Smart Home IoT OMNeT++ results.

Usage: python analyze_sim.py [results_dir] [out_dir]
Reads the .sca files written by run_all.sh / run_all.ps1 and writes
summary.md (tables) and, if matplotlib is installed, PNG charts.

REMINDER: CPU service times in the simulation are ASSUMED modelled
values (simulation/Common.h), scaled by cpuSlowdown. Delay/CPU numbers
below are therefore model predictions under those assumptions, not
measurements of real RSA/ECDH/AES code. Byte counts and accept/reject
decisions are exact consequences of the modelled protocol.
"""
import collections
import glob
import os
import shlex
import statistics
import sys


def read_sca(path):
    """Returns (attrs, itervars, scalars); scalars = [(module, name, value)]."""
    attrs, itervars, scalars = {}, {}, []
    with open(path) as f:
        for line in f:
            if not line.strip():
                continue
            parts = shlex.split(line)
            if parts[0] == "attr":
                attrs[parts[1]] = parts[2]
            elif parts[0] == "itervar":
                itervars[parts[1]] = parts[2]
            elif parts[0] == "scalar":
                scalars.append((parts[1], parts[2], float(parts[3])))
    return attrs, itervars, scalars


def runs(results_dir, config):
    for path in sorted(glob.glob(os.path.join(results_dir, f"{config}-*.sca"))):
        yield read_sca(path)


def is_honest_device(module):
    return ".device[" in module


RESULT_ORDER = ["ok", "badCredential", "badSignature", "replay", "revoked",
                "expired", "unknownSession", "badTag", "noSession"]
TRUTH_ORDER = ["honest", "forged", "replayed", "modified", "misbehaving", "revoked"]


def attacks(results_dir, out):
    counts = collections.defaultdict(lambda: collections.Counter())
    ta = collections.defaultdict(list)
    n_runs = 0
    for _, _, scalars in runs(results_dir, "Attacks"):
        n_runs += 1
        for module, name, value in scalars:
            if name.startswith("rx:") and module.endswith(".gateway"):
                _, truth, result = name.split(":", 2)
                counts[truth][result] += value
            if module.endswith(".authority") and name in (
                    "traces", "tracesCorrect", "revokedDevices",
                    "credentialsIssued", "credentialsRefusedRevoked"):
                ta[name].append(value)
    if not n_runs:
        return None
    lines = [f"### Attacks: what the gateway decided ({n_runs} runs, summed)", "",
             "Each row is the true kind of packet (known to the simulation only); the columns are "
             "the decisions of the modelled verifier at the gateway. Data packets (honest / "
             "modified / misbehaving) and authentication packets share the same table.", "",
             "| Packet kind | received | " + " | ".join(RESULT_ORDER) + " | accepted % |",
             "|" + "---|" * (len(RESULT_ORDER) + 2)]
    for truth in TRUTH_ORDER:
        c = counts.get(truth)
        if not c:
            continue
        total = sum(c.values())
        cells = [f"{int(c.get(r, 0))}" for r in RESULT_ORDER]
        lines.append(f"| {truth} | {int(total)} | " + " | ".join(cells) +
                     f" | {100 * c.get('ok', 0) / total:.2f}% |")
    lines += ["", "TA (sum over runs): " +
              ", ".join(f"{k} = {int(sum(v))}" for k, v in sorted(ta.items())), ""]
    out["attacks"] = counts
    return "\n".join(lines)


def focused_attacks(results_dir):
    """Report dedicated RogueGateway and DoS counters when result files exist."""
    specs = [
        ("RogueGateway", [
            ("rogueGateway", "rogueGatewayChallengesSent"),
            ("device", "rogueGatewayRejects"),
            ("device", "sessionsCompleted"),
            ("gateway", "sessionsAccepted"),
            ("gateway", "challengesIssued"),
        ]),
        ("DoS", [
            ("flooder", "floodRequestsSent"),
            ("gateway", "rateLimitedRequests"),
            ("gateway", "challengesIssued"),
            ("gateway", "cpuUtilization"),
        ]),
    ]
    sections = []
    for config, counters in specs:
        files = sorted(glob.glob(os.path.join(results_dir, f"{config}-*.sca")))
        if not files:
            continue
        totals = collections.Counter()
        for path in files:
            _, _, scalars = read_sca(path)
            for module, name, value in scalars:
                for module_hint, scalar_name in counters:
                    if name == scalar_name and (
                        (module_hint == "rogueGateway" and ".rogueGateway[" in module) or\n                        (module_hint == "flooder" and ".flooder[" in module) or
                        (module_hint == "device" and ".device[" in module) or
                        (module_hint == "gateway" and module.endswith(".gateway"))
                    ):
                        totals[scalar_name] += value
        sections += [f"### {config} (summed across {len(files)} result file(s))", ""]
        sections += ["| Metric | Value |", "|---|---:|"]
        for _, name in counters:
            if name in totals:
                value = totals[name]
                rendered = f"{value / len(files):.4f}" if name == "cpuUtilization" else str(int(value))
                sections.append(f"| {name} | {rendered} |")
        if config == "RogueGateway":
            sections.append("")
            sections.append("Expected: rogue challenges are rejected by devices; they must not create accepted sessions.")
        else:
            sections.append("")
            sections.append("The flooder request count and gateway rate-limited count are reported separately; they need not be equal because radio delivery and challenge processing are modelled.")
        sections.append("")
    return sections


def aggregate(results_dir, config, keyfn, keyfmt):
    """Mean per-run device/gateway aggregates grouped by keyfn(itervars)."""
    rows = collections.defaultdict(lambda: collections.defaultdict(list))
    for _, itervars, scalars in runs(results_dir, config):
        key = keyfn(itervars)
        per = collections.defaultdict(list)
        gw = {}
        sessions = bytes_sent = credentials = reuses = cached_pres = timeouts = 0
        for module, name, value in scalars:
            if is_honest_device(module):
                if name in ("authDelay:mean", "cpuUtilization", "authDelay:max"):
                    per[name].append(value)
                elif name == "sessionsCompleted":
                    sessions += value
                elif name == "bytesSent":
                    bytes_sent += value
                elif name == "credentialsObtained":
                    credentials += value
                elif name == "credentialReuses":
                    reuses += value
                elif name == "cachedPresentations":
                    cached_pres += value
                elif name == "authTimeouts":
                    timeouts += value
            if module.endswith(".gateway"):
                gw[name] = value
        if not sessions and not per:
            continue
        r = rows[key]
        r["auth_delay_ms"].append(1000 * statistics.mean(per["authDelay:mean"]))
        r["auth_delay_max_ms"].append(1000 * max(per["authDelay:max"]))
        r["device_cpu"].append(statistics.mean(per["cpuUtilization"]))
        r["bytes_per_session"].append(bytes_sent / sessions if sessions else 0)
        r["sessions_per_device_run"].append(sessions)
        r["credentials_per_session"].append(credentials / sessions if sessions else 0)
        r["reuses_per_session"].append(reuses / sessions if sessions else 0)
        r["cached_share"].append(cached_pres / sessions if sessions else 0)
        r["timeouts"].append(timeouts)
        r["gateway_cpu"].append(gw.get("cpuUtilization", 0))
        r["gateway_proc_ms"].append(1000 * gw.get("procDelay:mean", 0))
        hits, misses = gw.get("cacheHits", 0), gw.get("cacheMisses", 0)
        r["cache_hit_rate"].append(hits / (hits + misses) if hits + misses else 0)
    if not rows:
        return None, {}
    lines = [f"### {config} (mean over repetitions)", "",
             "| " + " | ".join(keyfmt.split("|")[1:-1]) + " | auth delay mean (ms) | "
             "auth delay max (ms) | bytes/session | gateway CPU % | device CPU % | "
             "gateway proc. (ms) | cache hit % | cached pres./session | timeouts |",
             "|" + "---|" * (len(keyfmt.split("|")[1:-1]) + 9)]
    table = {}
    for key in sorted(rows, key=lambda k: tuple((0, x) if isinstance(x, (int, float)) else (1, str(x)) for x in k)):
        r = {k: statistics.mean(v) for k, v in rows[key].items()}
        table[key] = r
        label = " | ".join(str(x) for x in key)
        lines.append(f"| {label} | {r['auth_delay_ms']:.2f} | {r['auth_delay_max_ms']:.2f} | "
                     f"{r['bytes_per_session']:.0f} | {100 * r['gateway_cpu']:.2f} | "
                     f"{100 * r['device_cpu']:.2f} | {r['gateway_proc_ms']:.3f} | "
                     f"{100 * r['cache_hit_rate']:.1f} | {r['cached_share']:.2f} | "
                     f"{r['timeouts']:.0f} |")
    lines.append("")
    return "\n".join(lines), table


def charts(out, out_dir):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return ["(matplotlib not installed: no charts)"]
    made = []
    if "attacks" in out:
        counts = out["attacks"]
        truths = [t for t in TRUTH_ORDER if t in counts]
        fig, ax = plt.subplots(figsize=(10, 4.5))
        bottom = [0.0] * len(truths)
        for res in RESULT_ORDER:
            vals = []
            for t in truths:
                tot = sum(counts[t].values())
                vals.append(100 * counts[t].get(res, 0) / tot)
            if any(vals):
                ax.bar(truths, vals, bottom=bottom, label=res)
                bottom = [b + v for b, v in zip(bottom, vals)]
        ax.set_ylabel("% of received packets")
        ax.set_title("Gateway decision by packet kind (modelled verifier)")
        ax.legend(fontsize=8, loc="upper left", bbox_to_anchor=(1.01, 1), title="decision")
        fig.tight_layout()
        p = os.path.join(out_dir, "attacks.png")
        fig.savefig(p, dpi=150)
        plt.close(fig)
        made.append(p)
    scale = out.get("Scale")
    if scale:
        fig, axes = plt.subplots(1, 2, figsize=(10, 4))
        for policy in ("perSession", "shortLived"):
            ns = sorted(n for (n, pol) in scale if pol == policy)
            if not ns:
                continue
            axes[0].plot(ns, [scale[(n, policy)]["auth_delay_ms"] for n in ns],
                         marker="o", label=policy)
            axes[1].plot(ns, [scale[(n, policy)]["bytes_per_session"] for n in ns],
                         marker="o", label=policy)
        axes[0].set_xlabel("number of devices")
        axes[0].set_ylabel("mean authentication delay (ms)")
        axes[1].set_xlabel("number of devices")
        axes[1].set_ylabel("bytes per session (device side, modelled sizes)")
        for a in axes:
            a.legend()
            a.grid(alpha=0.3)
        fig.suptitle("Scale: per-session vs short-lived credentials (RSA-3072, assumed CPU times)")
        fig.tight_layout()
        p = os.path.join(out_dir, "scale.png")
        fig.savefig(p, dpi=150)
        plt.close(fig)
        made.append(p)
    rsa = out.get("RsaCompare")
    if rsa:
        fig, axes = plt.subplots(1, 2, figsize=(9, 4))
        bits = sorted(k[0] for k in rsa)
        axes[0].bar([str(b) for b in bits], [rsa[(b,)]["auth_delay_ms"] for b in bits])
        axes[0].set_xlabel("RSA key size (bits)")
        axes[0].set_ylabel("mean authentication delay (ms)")
        axes[1].bar([str(b) for b in bits], [rsa[(b,)]["bytes_per_session"] for b in bits])
        axes[1].set_xlabel("RSA key size (bits)")
        axes[1].set_ylabel("bytes per session (device side)")
        for a in axes:
            a.grid(alpha=0.3)
        fig.suptitle("RsaCompare: RSA-2048 vs RSA-3072 (assumed CPU times)")
        fig.tight_layout()
        p = os.path.join(out_dir, "rsacompare.png")
        fig.savefig(p, dpi=150)
        plt.close(fig)
        made.append(p)
    return made


def main():
    results_dir = sys.argv[1] if len(sys.argv) > 1 else "results"
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "../results/simulation"
    os.makedirs(out_dir, exist_ok=True)
    out = {}
    parts = ["# Simulation results", "",
             "Generated by `simulation/analyze_sim.py` from the OMNeT++ result files.",
             "**Modelled CPU times are assumptions** (see `simulation/Common.h`), not measurements; "
             "accept/reject decisions and byte counts are exact for the modelled protocol.", ""]
    sections = [attacks(results_dir, out)]\n    sections.extend(focused_attacks(results_dir))
    scale_text, scale_table = aggregate(
        results_dir, "Scale", lambda iv: (int(iv["n"]), iv["policy"].strip('"')),
        "| devices | policy |")
    if scale_text:
        sections.append(scale_text)
        out["Scale"] = scale_table
    cache_text, _ = aggregate(
        results_dir, "CacheCompare", lambda iv: (int(iv["n"]), iv["cache"].strip('"')),
        "| devices | cache |")
    if cache_text:
        sections.append(cache_text)
    rsa_text, rsa_table = aggregate(
        results_dir, "RsaCompare", lambda iv: (int(iv["bits"]),), "| bits |")
    if rsa_text:
        sections.append(rsa_text)
        out["RsaCompare"] = rsa_table
    for section in sections:
        if section:
            parts.append(section)
    made = charts(out, out_dir)
    parts += ["", "Charts: " + ", ".join(os.path.basename(m) for m in made)]
    with open(os.path.join(out_dir, "summary.md"), "w") as f:
        f.write("\n".join(parts) + "\n")
    print("\n".join(parts))


if __name__ == "__main__":
    main()