# Runs the production adapter under RNS/LXMF stubs with a virtual clock.
# Attacker: forged SOURCE_UNKNOWN messages from fresh sources at RATE per second
# (phase PHASE). Honest new sender: first message at 100 s, then retries at the
# DtnSyncer poke backoff (30 s doubling, capped 1800 s). Reports when the honest
# source first gets a request_path, within HORIZON seconds.
import os, runpy, sys, time, types, heapq
ADAPTER, RATE, PHASE, HORIZON, CFG = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4]), sys.argv[5]
clock = [0.0]
time.monotonic = lambda: clock[0]
calls = []
HONEST = b"\x77" * 16
RNS = types.ModuleType("RNS")
class Reticulum:
    TRUNCATED_HASHLENGTH = 128
    def __init__(self, *a, **k): pass
class Identity:
    def to_file(self, path): open(path, "wb").close()
    @staticmethod
    def from_file(path): return Identity()
    @staticmethod
    def recall(h): return None
class Transport:
    @staticmethod
    def has_path(h): return False
    @staticmethod
    def request_path(h): calls.append((clock[0], h))
class Destination:
    OUT = 1; SINGLE = 2
    def __init__(self, *a): pass
RNS.Reticulum, RNS.Identity, RNS.Transport, RNS.Destination = Reticulum, Identity, Transport, Destination
LXMF = types.ModuleType("LXMF")
class LXMessage:
    SOURCE_UNKNOWN = 0x01; SIGNATURE_INVALID = 0x02; DIRECT = 0x02
result = {}
class LXMRouter:
    def __init__(self, storagepath): pass
    def register_delivery_identity(self, ident, display_name): return types.SimpleNamespace(hash=bytes(16))
    def announce(self, h): pass
    def register_delivery_callback(self, cb):
        m = types.SimpleNamespace
        ev = []
        if RATE > 0:
            k = 0
            while True:
                t = PHASE + k / RATE
                if t > HORIZON: break
                ev.append((t, 1, k)); k += 1
        t, d = 100.0, 30.0
        while t <= HORIZON:
            ev.append((t, 0, -1)); t += d; d = min(d * 2, 1800.0)
        ev.sort()
        honest_msgs = 0
        for t, kind, k in ev:
            clock[0] = t
            if kind == 0:
                honest_msgs += 1
                cb(m(source_hash=HONEST, content=b"h", signature_validated=False, unverified_reason=LXMessage.SOURCE_UNKNOWN))
                if any(h == HONEST for _, h in calls):
                    result["at"] = t; break
            else:
                cb(m(source_hash=k.to_bytes(16, "big"), content=b"x", signature_validated=False, unverified_reason=LXMessage.SOURCE_UNKNOWN))
        result["honest_msgs"] = honest_msgs
        result["calls"] = len(calls)
    def handle_outbound(self, lxm): pass
LXMF.LXMessage, LXMF.LXMRouter = LXMessage, LXMRouter
sys.modules["RNS"], sys.modules["LXMF"] = RNS, LXMF
sys.stderr = open(os.devnull, "w")
sys.argv = [ADAPTER, "--config", CFG, "--identity", os.path.join(CFG, "id")]
sys.stdin = open(os.devnull)
try:
    runpy.run_path(ADAPTER, run_name="__main__")
except SystemExit:
    pass
sys.__stdout__.write("rate=%g/s phase=%g: honest path request at %s (honest messages sent %d, total request_path %d, horizon %gs)\n" % (RATE, PHASE, result.get("at", "never"), result["honest_msgs"], result["calls"], HORIZON))
