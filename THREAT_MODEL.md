# Threat model: command uplink of a notional CubeSat

Author: Diamond  |  Status: v1 draft  |  Related code: `space_sim.py`, `space_attack_v2.py`, `space_defense_v3.py`, `space_events_gen.py`, `space_soc.py`

## 1. Scope

This document models threats to the **command and telemetry link** between a ground station and a small satellite (CubeSat class). The satellite is notional: it is the simulated spacecraft in this repository, not a real mission.

**In scope:** the radio link, the satellite's command handler, the ground station's logging, and detection of misuse.
**Out of scope (for now):** launch vehicle, payload data, supply chain, physical access to the ground station, RF-level jamming, and the orbital mechanics side.

## 2. What we are protecting (assets)

| Asset | Why it matters |
|---|---|
| Command authority | Whoever can command the satellite controls it. |
| Satellite state (mode, battery, reboot count) | Wrong commands can waste power or interrupt the mission. |
| Telemetry integrity | Operators make decisions from it. |
| Secret signing key | One key protects every command. If it leaks, the command authentication fails. |
| Ground station logs | They are the evidence used to detect attacks. |

## 3. System and trust boundaries

```
 Ground station  <----- radio link (UNTRUSTED) ----->  Satellite
 (trusted, holds key)                                  (trusted, holds key)
        |
        v
   event log  --->  SOC engine  --->  alerts
```

- The **radio link is the trust boundary.** Anyone with an antenna can listen to it and transmit on it.
- The attacker is assumed to know the packet format, since protocol formats are usually public or can be reverse engineered. The attacker is not assumed to know the secret key, except in scenario T5.

## 4. Threats (STRIDE)

| ID | STRIDE | Threat | Attacker needs | Demonstrated in | Mitigation | Detection |
|---|---|---|---|---|---|---|
| T1 | Spoofing | Attacker sends forged commands pretending to be the ground station. | Packet format only | `space_attack_v2.py` (works) | HMAC signature on every command (`space_defense_v3.py`) | `BAD_SIGNATURE_BURST` |
| T2 | Tampering / Repudiation | Attacker records a valid command and re-sends it later (replay). | A radio receiver | `space_attack_v2.py` (works) | Sequence counter; reject seq <= last accepted | `REPLAY_ATTEMPT` |
| T3 | Tampering | Attacker modifies a command in flight. | Radio capable of overpowering the signal | Not simulated | Signature covers header and body, so a change breaks it | `BAD_SIGNATURE_BURST` |
| T4 | Information disclosure | Attacker reads commands and telemetry. | A radio receiver | Visible in `Link.captured` | Not mitigated in v3 (signed, not encrypted). Needs encryption. | None (passive) |
| T5 | Elevation of privilege | Attacker uses a stolen key to send valid commands. | The secret key | `space_events_gen.py` | Key storage, rotation, hardware security modules | `UNMATCHED_COMMAND` (ground never sent it) |
| T6 | Denial of service | Attacker floods the link with junk packets or advances the sequence counter (needs key). | Radio, or the key | Partly (seq jump) | Rate limiting, window-based sequence check | `SEQUENCE_JUMP` |
| T7 | Spoofing | Attacker forges telemetry or ACKs to the ground station. | Packet format only | Not mitigated (downlink is unsigned) | Authenticate the downlink | None yet |

## 5. Findings from the simulator

1. **The baseline satellite (v1) trusts any packet shaped like a command.** Replay (T2) and forgery (T1) both succeeded, and the ground station's log showed 2 commands while the satellite had obeyed 5.
2. **Signature plus sequence counter stops both** (v3). Neither check is enough alone: a signature does not stop replay, and a counter does not stop forgery.
3. **Authentication does not solve key compromise.** With a stolen key (T5), the command is valid in every cryptographic sense and was accepted. Only a cross-check between what the ground sent and what the satellite obeyed caught it.

## 6. Residual risks

- No encryption: an eavesdropper still learns what is commanded (T4).
- Unauthenticated downlink (T7).
- A single shared key for everything, hardcoded for the demo.
- The SOC rules are fixed thresholds and can be evaded by an attacker who stays under them.
- All events come from a simulation, not real RF hardware.

## 7. Detection rules

| Rule | Severity | Trigger |
|---|---|---|
| `REPLAY_ATTEMPT` | High | Satellite rejects an old sequence number |
| `BAD_SIGNATURE_BURST` | High | 3 or more bad signatures within 60 seconds |
| `SEQUENCE_JUMP` | Medium | Packet sequence number far ahead of the last accepted one |
| `UNMATCHED_COMMAND` | Critical | Satellite obeys a command the ground station never sent |

## 8. SPARTA mapping (to complete)

SPARTA (Space Attack Research and Tactic Analysis, Aerospace Corporation) is a matrix of tactics and techniques for attacks on space systems. I have not mapped the threats above to specific SPARTA technique IDs yet. For each of T1 to T7, look up the matching tactic and technique on https://sparta.aerospace.org and fill in this table.

| Threat | SPARTA tactic | SPARTA technique ID |
|---|---|---|
| T1 | _to do_ | _to do_ |
| T2 | _to do_ | _to do_ |
| T3 | _to do_ | _to do_ |
| T4 | _to do_ | _to do_ |
| T5 | _to do_ | _to do_ |
| T6 | _to do_ | _to do_ |
| T7 | _to do_ | _to do_ |

## 9. References

- Aerospace Corporation, SPARTA: https://sparta.aerospace.org
- CCSDS Space Data Link Security (SDLS) standards: https://public.ccsds.org
- Microsoft STRIDE threat modelling method
