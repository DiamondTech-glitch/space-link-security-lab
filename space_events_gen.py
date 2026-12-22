"""
Space Link Simulator - v4 EVENT GENERATOR (writes space_events.jsonl for the SOC)

A tiny fake satellite + ground station that talk through a simulated radio link
using CCSDS-style binary packets. Pure Python, no installs needed.

Later versions will attack this (replay, spoofing) and then fix it (HMAC, sequence counters).
Run it:   python space_events_gen.py   (then run space_soc.py)
"""

import hashlib
import hmac
import json
import os
import random
import struct
import time

# ---------------------------------------------------------------------------
# 1. PACKET FORMAT (simplified, inspired by CCSDS space packets)
#    Header = version(1 byte) + apid(2) + sequence(2) + type(1) + length(2)
# ---------------------------------------------------------------------------
HEADER_FMT = ">BHHBH"  # ">" = big-endian, like real space protocols
HEADER_SIZE = struct.calcsize(HEADER_FMT)

TYPE_TELEMETRY = 0  # satellite -> ground
TYPE_COMMAND = 1    # ground -> satellite
TYPE_ACK = 2        # satellite -> ground (reply to a command)

APID_SAT = 100      # "address" of our satellite
APID_GROUND = 200   # "address" of the ground station


# ---------------------------------------------------------------------------
# EVENT LOG: everything security-relevant is written here with a SIMULATED
# clock "t" (seconds), so the demo covers 10 minutes in a blink.
# ---------------------------------------------------------------------------
HERE = os.path.dirname(os.path.abspath(__file__))
EVENTS = []
CLOCK = [0.0]


def emit(event, **details):
    EVENTS.append({"t": CLOCK[0], "event": event, **details})

# SECRET KEY shared by ground station and satellite ONLY.
# In real missions this is loaded in a secure facility before launch,
# never sent over the radio. The attacker does NOT have it.
SECRET_KEY = b"change-me-this-is-a-demo-key-32b"
TAG_LEN = 8  # bytes of signature appended to each command


def make_tag(data):
    """HMAC-SHA256 signature, shortened to 8 bytes (real systems do this too)."""
    return hmac.new(SECRET_KEY, data, hashlib.sha256).digest()[:TAG_LEN]


CMD_PING = 1
CMD_SET_MODE = 2
CMD_REBOOT = 3
CMD_NAMES = {CMD_PING: "PING", CMD_SET_MODE: "SET_MODE", CMD_REBOOT: "REBOOT"}

MODE_NOMINAL = 0
MODE_SAFE = 1
MODE_NAMES = {MODE_NOMINAL: "NOMINAL", MODE_SAFE: "SAFE"}


def build_packet(apid, seq, ptype, payload):
    """Turn fields into raw bytes (what actually travels over the radio)."""
    header = struct.pack(HEADER_FMT, 1, apid, seq & 0xFFFF, ptype, len(payload))
    return header + payload


def sign_command(apid, seq, cmd, arg):
    """Build a command packet with an HMAC signature appended (needs the key)."""
    body = bytes([cmd, arg])
    header = struct.pack(HEADER_FMT, 1, apid, seq & 0xFFFF, TYPE_COMMAND, len(body) + TAG_LEN)
    return header + body + make_tag(header + body)


def parse_packet(raw):
    """Turn raw bytes back into fields. Raises ValueError if malformed."""
    if len(raw) < HEADER_SIZE:
        raise ValueError("packet too short")
    version, apid, seq, ptype, length = struct.unpack(HEADER_FMT, raw[:HEADER_SIZE])
    payload = raw[HEADER_SIZE:HEADER_SIZE + length]
    if len(payload) != length:
        raise ValueError("length field does not match payload")
    return {"version": version, "apid": apid, "seq": seq, "ptype": ptype, "payload": payload}


# ---------------------------------------------------------------------------
# 2. THE RADIO LINK
#    Everything between ground and satellite passes through here. It keeps a
#    copy of every packet in `captured`, which is exactly what an eavesdropper
#    with a radio could record. Our attacks will use this later.
# ---------------------------------------------------------------------------
class Link:
    def __init__(self):
        self.captured = []  # list of (direction, raw_bytes)

    def transmit(self, direction, raw):
        self.captured.append((direction, raw))
        return raw  # perfect, noise-free channel for now


# ---------------------------------------------------------------------------
# 3. THE SATELLITE
# ---------------------------------------------------------------------------
class Satellite:
    def __init__(self):
        self.mode = MODE_NOMINAL
        self.battery = 95.0   # percent
        self.temp = 20.0      # degrees C
        self.reboots = 0
        self.tm_seq = 0       # telemetry sequence counter
        self.last_seq = -1    # newest command sequence number accepted so far
        self.security_log = []  # rejected commands are recorded here

    def tick(self):
        """Advance one time step: battery drains, temperature wobbles."""
        drain = 0.3 if self.mode == MODE_NOMINAL else 0.05  # SAFE mode saves power
        self.battery = max(0.0, self.battery - drain)
        self.temp = 20.0 + random.uniform(-2.0, 2.0)

    def telemetry_packet(self):
        """Build a status report to send to the ground."""
        payload = struct.pack(">BffH", self.mode, self.battery, self.temp, self.reboots)
        pkt = build_packet(APID_SAT, self.tm_seq, TYPE_TELEMETRY, payload)
        self.tm_seq += 1
        return pkt

    def handle_command(self, raw):
        """Receive a command. v3 checks THREE things before obeying:
           1. Is the packet well-formed and addressed from the ground station?
           2. Is the HMAC signature valid?  (proves sender knows the secret key)
           3. Is the sequence number NEWER than the last accepted one? (stops replay)
        Anything that fails is rejected AND recorded as a security event.
        """
        try:
            pkt = parse_packet(raw)
        except ValueError:
            return self.reject("malformed packet")
        if pkt["ptype"] != TYPE_COMMAND or pkt["apid"] != APID_GROUND:
            return self.reject("wrong packet type or source address")
        if len(pkt["payload"]) != 2 + TAG_LEN:
            return self.reject("missing signature")

        # CHECK 2: signature
        header = raw[:HEADER_SIZE]
        body = pkt["payload"][:2]
        tag = pkt["payload"][2:]
        if not hmac.compare_digest(tag, make_tag(header + body)):
            return self.reject("BAD SIGNATURE (forged or tampered)", seq=pkt["seq"])

        # CHECK 3: freshness
        if pkt["seq"] <= self.last_seq:
            return self.reject(f"REPLAY (seq {pkt['seq']} <= last accepted {self.last_seq})", seq=pkt["seq"])
        self.last_seq = pkt["seq"]
        emit("sat_accepted", seq=pkt["seq"], cmd=CMD_NAMES.get(body[0], body[0]))

        cmd, arg = body[0], body[1]
        status = 0
        if cmd == CMD_PING:
            pass
        elif cmd == CMD_SET_MODE and arg in MODE_NAMES:
            self.mode = arg
        elif cmd == CMD_REBOOT:
            self.reboots += 1
            self.battery = max(0.0, self.battery - 1.0)
        else:
            status = 1
        return build_packet(APID_SAT, pkt["seq"], TYPE_ACK, bytes([cmd, status]))

    def reject(self, reason, seq=None):
        event = {"event": "command_rejected", "reason": reason, "seq": seq}
        self.security_log.append(event)
        code = "BAD_SIGNATURE" if "BAD SIGNATURE" in reason else "REPLAY" if "REPLAY" in reason else "MALFORMED"
        emit("sat_rejected", code=code, seq=seq)
        print(f"   [SAT-SECURITY] REJECTED: {reason}")
        return None


# ---------------------------------------------------------------------------
# 4. THE GROUND STATION
#    Logs everything to ground_log.jsonl (one JSON object per line). That file
#    is what your SOC engine will analyse later.
# ---------------------------------------------------------------------------
class GroundStation:
    def __init__(self, log_path="ground_log.jsonl"):
        self.cmd_seq = 0
        self.log_path = log_path
        open(self.log_path, "w").close()  # start with an empty log

    def log(self, event, **details):
        entry = {"time": round(time.time(), 3), "event": event, **details}
        with open(self.log_path, "a") as f:
            f.write(json.dumps(entry) + "\n")

    def make_command(self, cmd, arg=0):
        pkt = sign_command(APID_GROUND, self.cmd_seq, cmd, arg)
        self.log("command_sent", cmd=CMD_NAMES.get(cmd, cmd), arg=arg, seq=self.cmd_seq)
        self.cmd_seq += 1
        return pkt

    def handle_incoming(self, raw):
        """Decode telemetry or ACKs from the satellite and print/log them."""
        pkt = parse_packet(raw)
        if pkt["ptype"] == TYPE_TELEMETRY:
            mode, battery, temp, reboots = struct.unpack(">BffH", pkt["payload"])
            self.log("telemetry", seq=pkt["seq"], mode=MODE_NAMES[mode],
                     battery=round(battery, 2), temp=round(temp, 2), reboots=reboots)
            print(f"  [TM  #{pkt['seq']:>2}] mode={MODE_NAMES[mode]:<7} "
                  f"battery={battery:5.1f}%  temp={temp:5.1f}C  reboots={reboots}")
        elif pkt["ptype"] == TYPE_ACK:
            cmd, status = pkt["payload"][0], pkt["payload"][1]
            self.log("ack", cmd=CMD_NAMES.get(cmd, cmd), status="OK" if status == 0 else "REJECTED")
            print(f"  [ACK   ] {CMD_NAMES.get(cmd, cmd)} -> {'OK' if status == 0 else 'REJECTED'}")


# ---------------------------------------------------------------------------
# 5. SCENARIO: a quiet 10 minutes with several attacks hidden inside
# ---------------------------------------------------------------------------
def ground_send(ground, link, sat, cmd, arg=0):
    raw = ground.make_command(cmd, arg)
    emit("ground_sent", seq=ground.cmd_seq - 1, cmd=CMD_NAMES[cmd])
    ack = sat.handle_command(link.transmit("up", raw))
    return raw


def attacker_send(link, sat, raw):
    return sat.handle_command(link.transmit("up", raw))


def forged_packet(seq, cmd=CMD_REBOOT, arg=0, key_known=False):
    if key_known:
        return sign_command(APID_GROUND, seq, cmd, arg)      # signed with a STOLEN key
    body = bytes([cmd, arg])
    header = struct.pack(HEADER_FMT, 1, APID_GROUND, seq & 0xFFFF, TYPE_COMMAND, len(body) + TAG_LEN)
    return header + body + bytes(TAG_LEN)                    # guessed signature


def main():
    random.seed(1)
    link, sat, ground = Link(), Satellite(), GroundStation(os.devnull)
    quiet = lambda *a, **k: None

    import builtins
    real_print, builtins.print = builtins.print, quiet   # silence prints; the SOC does the talking
    try:
        CLOCK[0] = 10;  ground_send(ground, link, sat, CMD_PING)
        CLOCK[0] = 70;  first = ground_send(ground, link, sat, CMD_SET_MODE, MODE_SAFE)
        CLOCK[0] = 130; ground_send(ground, link, sat, CMD_SET_MODE, MODE_NOMINAL)

        CLOCK[0] = 200; attacker_send(link, sat, first)                      # ATTACK: replay

        for i, t in enumerate((300, 310, 320, 330)):                          # ATTACK: forging burst
            CLOCK[0] = t
            attacker_send(link, sat, forged_packet(9999 + i))

        CLOCK[0] = 500                                                        # ATTACK: stolen key
        attacker_send(link, sat, forged_packet(3, key_known=True))
    finally:
        builtins.print = real_print

    path = os.path.join(HERE, "space_events.jsonl")
    with open(path, "w") as f:
        for e in EVENTS:
            f.write(json.dumps(e) + "\n")
    print(f"Wrote {len(EVENTS)} events to {path}")
    print("Now run:  python space_soc.py")


if __name__ == "__main__":
    main()
