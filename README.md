# Space Link Security Lab

A small, pure-Python lab that shows how a satellite command link can be attacked, defended, and monitored. It covers the three sides of space cybersecurity in one project: **attack**, **defense**, and **detection**.

Everything runs on a normal laptop. There is no hardware and nothing to install except Python 3.

> This is a learning project. The satellite, the radio link, and the attacks are all simulated.

## What it demonstrates

| Step | File | What happens |
|---|---|---|
| 1. Baseline | `space_sim.py` | A fake satellite and ground station exchange CCSDS-style packets. The satellite trusts any command it receives. |
| 2. Attack | `space_attack_v2.py` | A **replay attack** and a **forged command** both succeed. The ground station logs 2 commands, but the satellite obeyed 5. |
| 3. Defense | `space_defense_v3.py` | Every command gets an **HMAC-SHA256 signature** and a **sequence number**. Replay and forgery are rejected. |
| 4. Detection | `space_events_gen.py` + `space_soc.py` | A small SOC engine reads the event log and raises alerts, including one for an attack that crypto alone cannot stop (a stolen key). |
| 5. Analysis | `THREAT_MODEL.md` | A STRIDE threat model of the command link, tied to the code above. |

## How to run it

You need Python 3. Nothing else.

```bash
# 1. the baseline simulator
python space_sim.py

# 2. the attacks working against the insecure satellite
python space_attack_v2.py

# 3. the same attacks failing against the defended satellite
python space_defense_v3.py

# 4. the SOC: generate a 10-minute event log, then analyse it
python space_events_gen.py
python space_soc.py
```

On Windows, use `py` instead of `python` if `python` is not recognised.

## Example SOC output

```
[03:20] HIGH     REPLAY_ATTEMPT
        Old packet (seq 1) re-sent to the satellite - possible replay attack.

[05:00] MEDIUM   SEQUENCE_JUMP
        Packet seq 9999 is far ahead of last accepted seq 2.

[05:20] HIGH     BAD_SIGNATURE_BURST
        3 forged commands within 60s - someone is probing the uplink.

[08:20] CRITICAL UNMATCHED_COMMAND
        Satellite obeyed REBOOT (seq 3) that the ground station never sent.
        A valid signature was used - the key may be compromised.
```

## Key lessons

1. **A signature alone does not stop replay.** A recorded packet still has a valid signature.
2. **A sequence counter alone does not stop forgery.** An attacker can just pick a new number.
3. **Authentication does not stop a stolen key.** The final alert only fires because the SOC compares what the ground station sent with what the satellite obeyed.

## Detection rules

| Rule | Severity | Trigger |
|---|---|---|
| `REPLAY_ATTEMPT` | High | Satellite rejects an old sequence number |
| `BAD_SIGNATURE_BURST` | High | 3+ bad signatures within 60 seconds |
| `SEQUENCE_JUMP` | Medium | Packet sequence far ahead of the last accepted one |
| `UNMATCHED_COMMAND` | Critical | Satellite obeys a command the ground never sent |

Thresholds are constants at the top of `space_soc.py`.

## Limitations

- Commands are signed but **not encrypted**. An eavesdropper can still read them.
- The downlink (telemetry and ACKs) is **not authenticated**.
- The secret key is hardcoded for the demo. Real missions store and rotate keys securely.
- Detection uses fixed thresholds, not machine learning.
- All data is simulated. No real RF or hardware is involved.

## Roadmap

- [ ] Complete the SPARTA mapping in `THREAT_MODEL.md`
- [ ] Authenticate the downlink
- [ ] Add encryption (inspired by CCSDS SDLS)
- [ ] Orbit and ground-pass prediction with Skyfield
- [ ] Link budget calculator
- [ ] Run the flight logic on a Raspberry Pi or ESP32
- [ ] Add the `UNMATCHED_COMMAND` style cross-check to a real log pipeline

## References

- [SPARTA, Aerospace Corporation](https://sparta.aerospace.org)
- [CCSDS standards](https://public.ccsds.org)

## Author

Diamond. Cybersecurity student building toward space systems security and engineering.
