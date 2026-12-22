"""
Space Link Simulator - v2 (ATTACK DEMO: replay + forged commands)

A tiny fake satellite + ground station that talk through a simulated radio link
using CCSDS-style binary packets. Pure Python, no installs needed.

Later versions will attack this (replay, spoofing) and then fix it (HMAC, sequence counters).
Run it:   python space_attack_v2.py
"""

import json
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
        """Receive a command from the ground, act on it, return an ACK packet.

        SECURITY NOTE: v1 does NOT check who sent this or whether it is fresh.
        Any bytes shaped like a command are obeyed. That is the weakness we
        will attack in v2.
        """
        try:
            pkt = parse_packet(raw)
        except ValueError:
            return None  # garbage in, ignore
        if pkt["ptype"] != TYPE_COMMAND or pkt["apid"] != APID_GROUND:
            return None
        if len(pkt["payload"]) < 2:
            return None

        cmd, arg = pkt["payload"][0], pkt["payload"][1]
        status = 0  # 0 = OK, 1 = rejected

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
        pkt = build_packet(APID_GROUND, self.cmd_seq, TYPE_COMMAND, bytes([cmd, arg]))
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
# 5. HELPERS
# ---------------------------------------------------------------------------
def send_command(ground, link, sat, cmd, arg=0):
    """Normal, legitimate round trip: ground -> radio -> satellite -> radio -> ground."""
    raw_cmd = ground.make_command(cmd, arg)
    print(f"[GROUND] sending {CMD_NAMES[cmd]}({arg})")
    raw_ack = sat.handle_command(link.transmit("up", raw_cmd))
    if raw_ack is not None:
        ground.handle_incoming(link.transmit("down", raw_ack))


def show_sat(sat, label):
    print(f"   >> SATELLITE STATE {label}: mode={MODE_NAMES[sat.mode]}, "
          f"reboots={sat.reboots}, battery={sat.battery:.1f}%")


# ---------------------------------------------------------------------------
# 6. THE ATTACKER
#    The attacker has a radio. They can LISTEN to the link and TRANSMIT.
#    They do NOT know any secret key - because v1 has no keys at all.
# ---------------------------------------------------------------------------
class Attacker:
    def __init__(self, link):
        self.link = link

    def find_captured_command(self, cmd, arg):
        """Search recorded uplink packets for a specific command."""
        for direction, raw in self.link.captured:
            if direction != "up":
                continue
            pkt = parse_packet(raw)
            if pkt["payload"][0] == cmd and pkt["payload"][1] == arg:
                return raw
        return None

    def replay(self, raw):
        """ATTACK 1: send an old, recorded packet again, byte for byte."""
        return self.link.transmit("up", raw)

    def forge(self, cmd, arg, seq=9999):
        """ATTACK 2: build a brand-new command from scratch.
        We only needed to know the packet FORMAT (public in real life too)."""
        raw = build_packet(APID_GROUND, seq, TYPE_COMMAND, bytes([cmd, arg]))
        return self.link.transmit("up", raw)


def main():
    random.seed(42)
    link, sat, ground = Link(), Satellite(), GroundStation("ground_log_v2.jsonl")
    attacker = Attacker(link)

    print("=" * 60)
    print("PHASE 1: NORMAL OPERATION (attacker is just listening)")
    print("=" * 60)
    sat.tick()
    send_command(ground, link, sat, CMD_SET_MODE, MODE_SAFE)
    show_sat(sat, "after legit SET_MODE(SAFE)")
    sat.tick()
    send_command(ground, link, sat, CMD_SET_MODE, MODE_NOMINAL)
    show_sat(sat, "after legit SET_MODE(NOMINAL)")

    print()
    print("=" * 60)
    print("PHASE 2: REPLAY ATTACK")
    print("  Attacker recorded the old SET_MODE(SAFE) packet earlier.")
    print("  Now they re-send the exact same bytes.")
    print("=" * 60)
    old = attacker.find_captured_command(CMD_SET_MODE, MODE_SAFE)
    print(f"[ATTACKER] replaying recorded packet: {old.hex()}")
    ack = sat.handle_command(attacker.replay(old))
    print(f"[SATELLITE] replied: {'ACK OK (it obeyed!)' if ack else 'ignored'}")
    show_sat(sat, "after REPLAY")
    print("  -> The ground station NEVER sent this. Satellite is now in SAFE mode.")
    print("  -> Why it worked: the satellite cannot tell a fresh command from an old copy.")

    print()
    print("=" * 60)
    print("PHASE 3: FORGED COMMAND ATTACK")
    print("  Attacker builds a REBOOT command from scratch. No recording needed.")
    print("=" * 60)
    ack = sat.handle_command(attacker.forge(CMD_REBOOT, 0))
    print(f"[SATELLITE] replied: {'ACK OK (it obeyed!)' if ack else 'ignored'}")
    show_sat(sat, "after FORGED REBOOT")
    ack = sat.handle_command(attacker.forge(CMD_REBOOT, 0, seq=10000))
    show_sat(sat, "after 2nd FORGED REBOOT")
    print("  -> The satellite never checked WHO sent the command.")

    print()
    print("=" * 60)
    print("WHAT THE GROUND STATION LOG SAYS")
    print("=" * 60)
    sent = sum(1 for l in open("ground_log_v2.jsonl") if '"command_sent"' in l)
    print(f"  Ground station believes it sent {sent} commands.")
    print(f"  Satellite actually obeyed {2 + 1 + 2} commands (2 legit + 1 replay + 2 forged).")
    print("  The ground station has NO IDEA about the 3 attacker commands.")
    print("  => This mismatch is exactly what a space SOC must detect.")
    print()
    print("FIX (v3): add a secret key + HMAC signature + sequence counter check.")


if __name__ == "__main__":
    main()
