// Presentation notes — group use only (not part of the report)
//
// The report itself follows the assignment's 11 required sections
// (plus a bonus simulation Appendix A). This file preserves the group
// work plan and pre-submission checks that used to be report §§14–15,
// so that every member can present the whole project (assignment §6/§9).

## Suggested group work distribution (for a group of three)

| Member | Main responsibility | Deliverables |
|--------|--------|--------|
| Member 1 | Cryptographic protocol | RSA, ECDH, AES-GCM, registration and authentication (§§5–6) |
| Member 2 | Security and privacy analysis | Attack scenarios, requirements, threat model, references (§§4, 7) |
| Member 3 | OMNeT++ simulation and performance | Network modules, experiments, metrics, graphs (§§8–9, Appendix A) |

All members should understand the entire protocol: the professor
expects everyone to participate in the presentation.

## Suggested presentation flow

1. **Scenario and problem** (§§1–2): smart home devices, why password
   authentication is not enough, what an attacker gains.
2. **Entities and requirements** (§§3–4): device, gateway, TA — and the
   eight security/privacy requirements in the assignment's words.
3. **Protocol walk-through** (§5): registration, then M1–M4 on one
   diagram; where the session key comes from (ECDH + HKDF).
4. **Security analysis** (§7): attacker capabilities and assumptions,
   then replay / impersonation / modification resistance, then the
   honest limitations (traffic analysis, TA trust point).
5. **Performance** (§§8–9 + Appendix A): operation counts, 2,198-byte
   full session (1,394 bytes cached-mode), then the simulation
   findings — attacks not accepted, caching trade-off, RSA-2048 vs 3072.
6. **Conclusion** (§10): the contribution (configurable pseudonym
   rotation + gateway caching, quantified) and future work.

## Points to settle before presenting

1. **RSA + ECC together.** The scheme uses RSA-PSS for signatures and
   ECDH (ECC) only for session-key agreement — different jobs, one
   protocol (§5.1). Be ready to justify both, and why RSA-OAEP/HMAC are
   discussed but deliberately not used in the main protocol (§§6.5–6.6).
2. **Which cost numbers are which.** §9 communication sizes are
   analytical calculations under stated assumptions; Appendix A delay
   numbers are *modelled* (assumed CPU times), not measurements of real
   crypto code. Say so explicitly — the assignment requires clearly
   stated assumptions.
3. **Unlinkability is protocol-level.** Pseudonym rotation hides
   identity in authentication messages, but IP/MAC addresses, timing
   and traffic patterns can still link sessions (§7.7).
4. **Non-repudiation is conditional.** It rests on signatures plus
   secure key storage, reliable credential issuance and audit records —
   not on AES-GCM/HMAC (shared-key mechanisms) alone (§7.8).
5. **Informal claims only.** The security analysis is informal
   reasoning, not a formal proof; the TA is a central trust point and a
   compromised device is only stopped after tracing/revocation (§7.9).