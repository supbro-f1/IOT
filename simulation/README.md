# OMNeT++ simulation — Smart Home IoT authentication

This directory implements the simulation designed in
[`../README.md`](../README.md) §10 (modules §10.2–10.6, experiments §10.10,
metrics §10.11) for the hybrid protocol of §5: **RSA-PSS + ECDH P-256 +
HKDF-SHA-256 + AES-128-GCM**, rotating pseudonyms, gateway credential
caching, TA tracing and revocation.

> **Honesty note — modelled, not measured, cryptography.**
> This is a *first working version* in the sense of README §10.9: the
> message flow, state machines, queues, cache and attack decisions are
> simulated with **modelled** cryptographic outcomes (`sigValid`,
> `credValid`, `tagValid` — whether the sender held the key a real
> verification would need) and **assumed** CPU service times
> (`Common.h`: RSA-3072 sign 1900 µs / verify 140 µs, RSA-2048 sign
> 650 µs / verify 45 µs, ECDH 85 µs, AES-GCM 2 µs — desktop-class
> order-of-magnitude guesses, **not measurements**), scaled by
> `cpuSlowdown` (default 8× for constrained devices, 1× for the gateway).
> Accept/reject decisions and byte counts are exact for the modelled
> protocol; every delay/CPU number inherits the timing assumptions.
> Before quoting a number, replace the timings with a benchmark of the
> real implementation (future work, below) and re-run.

## Modules

| Module | File | Role (README §10) |
|---|---|---|
| `Medium` | `Medium.h/.cc` | Broadcast home radio: 30 m range, 6 Mbit/s, distance-dependent loss, **per-sender transmission serialization** (a small packet sent back-to-back cannot overtake a large one ahead of it). No MAC collisions — same simplification as CL-CPPA. |
| `TrustedAuthority` | `TrustedAuthority.h/.cc` | Registration, pseudonym-credential issuance (§5.2), protected pseudonym→identity mapping used only for tracing (§5.5), revocation (§5.6). Wired backhaul to the gateway; never on the radio, never contacted per session. |
| `HomeGateway` | `HomeGateway.cc` | §10.3 verifier: single CPU queue for challenge signing / M2 verification / data decryption; **cheap checks first** (pending challenge, nonce, revocation list, expiry, used pseudonym, cache lookup) before any RSA verification; credential cache keyed by a 4-byte tag; re-broadcasts the revocation list; reports implausible data to the TA. Also acts as the §10.6 *NetworkMonitor*: it records per-kind decisions (`rx:<kind>:<result>` scalars), cache hits/misses, queue length and CPU utilisation. |
| `IoTDevice` | `IoTDevice.cc` | §10.2 constrained device: full M1–M4 state machine on its own slowed CPU queue, session timeouts/retries, AES-GCM protected telemetry, and the two credential policies of §9.6/§11.1 (`perSession` vs `shortLived`). One device may take the `misbehaving` insider role. |
| `Attacker` | `Attacker.cc` | §10.5 roles that map to §7.1: `forger` (impersonation with invented credentials), `replayer` (re-sends an overheard M2), `modifier` (alters an AES-GCM data packet after encryption). Ground-truth labels are used **only** for counting, never for decisions. |

The §10.7 layout is kept, with two deliberate deviations: statistics are
collected where they are produced (gateway/devices/TA) and aggregated by
`analyze_sim.py` — the monitor *function* of §10.6 without a separate
pass-through module — and attackers are one module type parameterised by
`role`, as in CL-CPPA.

## What was taken from CL-CPPA-VANETs — and what was not

Adopted (structure and method, from
<https://github.com/ZGxED/CL-CPPA-VANETs>): standalone broadcast medium
(no INET/Veins dependency), separate authority module, per-node CPU
queue with service times, attacker modules with statistics-only ground
truth, cheap-checks-before-expensive-crypto ordering, periodic
revocation-list broadcast (their RSU/CRL pattern, here at the gateway),
the cached-mode *tag* idea (see below), `omnetpp.ini` experiment
configs, and `analyze_sim.py` + `run_all.sh`.

Deliberately **not** copied, because they do not fit this model: the
certificateless Schnorr-like signature and batch verification (this
scheme is RSA-PSS signatures + ECDH by design, §5–6; RSA does not batch
that way), vehicle mobility/highway geometry, and the Sybil role (the
IoT attacker model of §7.1 has no per-epoch pseudonym cap).

Two improvements came out of the adaptation:

1. **Cached mode needs a tag.** README §9.6 drops the whole
   808-byte credential + TA signature for a 1390-byte session — but then
   the gateway cannot look the credential up. The simulation instead
   sends a **4-byte cache tag** in place of credential+signature
   (RSA-3072 M2: 469 B instead of 1273 B full, or 465 B as implied by
   §9.6), issued by the gateway in M3 after a full presentation. This
   keeps the §9.6 saving (804 B on M2) without the lookup problem, at
   the cost of sessions under one short-lived credential being linkable
   by the tag — exactly the §11 trade-off, now measurable.
2. **Cheap-first verification order.** §5.3 lists TA-credential
   verification first; the gateway here checks pending challenge, nonce,
   revocation, expiry, used-pseudonym and cache *before* any RSA
   operation (CL-CPPA Phase C order), so forged/replayed/revoked traffic
   costs ~0.5 µs instead of an RSA verification. The `Attacks` results
   show the effect directly.

## Protocol flow as simulated

```
Device                     Gateway                      TA (off-radio)
  |--- REQ (request challenge, 32 B) --->|                |
  |<-- M1 {N_G, Q_G, SID, sigma_G} ------|                |
  |    verify sigma_G (device CPU)       |                |
  |--- M2 {credential|tag, N_D, Q_D, sigma_D} ----------->|  (full: TA cred
  |<-- M3 {SID, sigma_G2 [, cache tag]} -|   verify + device verify, ECDH,
  |<-- M4 AES-GCM confirmation ----------|   HKDF, AES-GCM; then data)
  |--- DATA (AES-GCM telemetry, periodic) ->|            |
  |                                        |--- report implausible data --->|
  |                                        |<-- trace pseudonym, revoke ---|
  |<-- REVLIST (revoked pseudonyms) ------|   (gateway re-broadcasts)
```

Credential issuance (§5.2) and tracing (§5.5) run over protected
channels modelled as direct calls, not radio traffic — issuance is
offline per session policy, tracing only after a report. Plausibility
(reading = 999) is an *external* sensor-consistency check at the
gateway, not a cryptographic decision; cryptography correctly accepts
the misbehaving packet (`misbehaving:ok = 1`), and tracing/revocation
is what stops the device afterwards.

## Build and run

Needs OMNeT++ 6 (developed and run with **6.5.0**). No other library:
unlike CL-CPPA there is no OpenSSL-linked crypto library in this model
yet, so `opp_makemake` needs no extra include/link flags.

Linux / macOS / MSYS2:

```bash
OMNETPP_ROOT=~/tools/omnetpp-6.5.0 ./run_all.sh all    # build, run all experiments, summarise
OMNETPP_ROOT=~/tools/omnetpp-6.5.0 ./run_all.sh demo   # GUI (Qtenv) Demo scenario
```

Windows (OMNeT++ installer layout, tested with 6.5.0 at
`C:\omnetpp-6.5.0`): use the PowerShell wrapper, which runs the same
script inside the OMNeT++ MinGW/MSYS2 shell:

```powershell
.\run_all.ps1 all
.\run_all.ps1 demo     # opens Qtenv (needs a desktop session)
```

`run_all.sh` targets are `build|demo|attacks|scale|rsa|slow|all`.
Raw results land in `results/`; the analyser writes
[`../results/simulation/summary.md`](../results/simulation/summary.md)
and PNG charts next to it.

## Experiments (`omnetpp.ini`, README §10.10)

| Config | Question | Settings |
|---|---|---|
| `Demo` | GUI walkthrough | 8 devices, 1 attacker of each kind, 1 misbehaving device, short-lived credentials |
| `Attacks` | §10.10 replay / modification / impersonation (+ insider tracing) | 20 devices, per-session pseudonyms, 3 repetitions, 60 s |
| `Scale` | §10.10 device count + credential caching (§9.6 Modes A/B) | 5/10/20/40/80 devices × `perSession`/`shortLived`, RSA-3072, 2 reps |
| `CacheCompare` | Cache benefit isolated | 10/40 devices, short-lived reuse, cache on vs off |
| `RsaCompare` | §10.10 RSA-2048 vs RSA-3072 | 20 devices, both key sizes, 2 reps |
| `SlowDevices` | What-if: constrained CPUs | `Scale` grid with device `cpuSlowdown = 30` (assumption) |

Metrics (§10.11): authentication delay (`IoTDevice.authDelay`),
communication overhead (packet byte lengths from §9; the analyser
reports device-side bytes/session — REQ + M2 + data — so compare
*between* configs, not as a total-session figure), success rate and
attack rejection rate (gateway `rx:` matrix), gateway/device CPU
utilisation and queueing delay (`procDelay`, `queueLength`).

## Limitations and next steps

- Modelled crypto timings (see the honesty note). Next step per
  README §10.9: a small OpenSSL benchmark program (RSA-PSS sign/verify
  for 2048/3072, ECDH P-256, AES-128-GCM on this machine and, ideally, a
  constrained board), then replace the constants in `Common.h` — the
  simulation structure does not change. Implementing the *real*
  protocol in the modules (as CL-CPPA does with its library) is the
  step after that.
- No MAC contention/collisions and no IP/MAC identifiers: the
  network-level unlinkability limits of §7.7 are therefore *not*
  modelled (pseudonym/tag linkability at the application layer is).
- Medium loss is a simple distance-based probability; the house is one
  broadcast domain (no walls/rooms, no multi-hop mesh).
- Revocation propagation has a trace delay (default 1 s) plus the
  gateway list; a revoked device keeps trying and is rejected cheaply —
  see `rx:revoked:*` and `credentialsRefusedRevoked` in the results.