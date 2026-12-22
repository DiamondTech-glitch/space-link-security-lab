"""
Space SOC engine - v1
Reads space_events.jsonl (made by space_events_gen.py) and applies detection rules.

Rules
  R1  BAD_SIGNATURE_BURST   3+ bad signatures within 60 s            -> HIGH
  R2  REPLAY_ATTEMPT        satellite rejected an old sequence number -> HIGH
  R3  SEQUENCE_JUMP         packet seq far ahead of last accepted     -> MEDIUM
  R4  UNMATCHED_COMMAND     satellite OBEYED a command the ground
                            station never sent                        -> CRITICAL

Run it:   python space_soc.py
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
WINDOW = 60          # seconds, for burst detection
BURST_LIMIT = 3      # bad signatures inside WINDOW that trigger R1
JUMP_LIMIT = 100     # sequence gap that triggers R3
COOLDOWN = 60        # seconds before the same rule can fire again

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}


def load_events(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def analyse(events):
    alerts = []
    last_fired = {}            # rule name -> time it last fired (for cooldown)
    bad_sig_times = []         # times of recent bad signatures
    last_accepted_seq = -1
    ground_sent = set()        # (seq, cmd) the ground station really sent

    def fire(rule, severity, t, message):
        if rule in last_fired and t - last_fired[rule] < COOLDOWN and rule != "UNMATCHED_COMMAND":
            return
        last_fired[rule] = t
        alerts.append({"t": t, "rule": rule, "severity": severity, "message": message})

    for e in sorted(events, key=lambda x: x["t"]):
        t, kind = e["t"], e["event"]

        if kind == "ground_sent":
            ground_sent.add((e["seq"], e["cmd"]))

        elif kind == "sat_accepted":
            if (e["seq"], e["cmd"]) not in ground_sent:                     # R4
                fire("UNMATCHED_COMMAND", "CRITICAL", t,
                     f"Satellite obeyed {e['cmd']} (seq {e['seq']}) that the ground station never sent. "
                     "A valid signature was used - the key may be compromised.")
            last_accepted_seq = e["seq"]

        elif kind == "sat_rejected":
            if e["code"] == "BAD_SIGNATURE":                                # R1
                bad_sig_times.append(t)
                bad_sig_times = [x for x in bad_sig_times if t - x <= WINDOW]
                if len(bad_sig_times) >= BURST_LIMIT:
                    fire("BAD_SIGNATURE_BURST", "HIGH", t,
                         f"{len(bad_sig_times)} forged commands within {WINDOW}s - someone is probing the uplink.")
            if e["code"] == "REPLAY":                                       # R2
                fire("REPLAY_ATTEMPT", "HIGH", t,
                     f"Old packet (seq {e['seq']}) re-sent to the satellite - possible replay attack.")
            seq = e.get("seq")
            if seq is not None and seq - last_accepted_seq > JUMP_LIMIT:    # R3
                fire("SEQUENCE_JUMP", "MEDIUM", t,
                     f"Packet seq {seq} is far ahead of last accepted seq {last_accepted_seq}.")
    return alerts


def mmss(t):
    return f"{int(t)//60:02d}:{int(t)%60:02d}"


def main():
    path = os.path.join(HERE, "space_events.jsonl")
    if not os.path.exists(path):
        print("space_events.jsonl not found. Run space_events_gen.py first.")
        return
    events = load_events(path)
    alerts = analyse(events)

    print(f"Read {len(events)} events from {os.path.basename(path)}\n")
    print("=" * 70)
    print("SPACE SOC ALERTS")
    print("=" * 70)
    for a in sorted(alerts, key=lambda x: x["t"]):
        print(f"[{mmss(a['t'])}] {a['severity']:<8} {a['rule']}")
        print(f"        {a['message']}\n")

    counts = {}
    for a in alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1
    summary = ", ".join(f"{n} {s}" for s, n in sorted(counts.items(), key=lambda x: SEVERITY_ORDER[x[0]]))
    print("-" * 70)
    print(f"{len(alerts)} alerts: {summary}")

    with open(os.path.join(HERE, "soc_alerts.json"), "w") as f:
        json.dump(alerts, f, indent=2)
    print("Saved to soc_alerts.json")


if __name__ == "__main__":
    main()
