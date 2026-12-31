# Candidate path-request admission rules vs a fresh-identity SOURCE_UNKNOWN flood.
# Honest new sender: first message at 100 s, retries at the DtnSyncer poke backoff
# (30 s doubling, capped 1800 s). Reports the honest grant time over seeds.
import random, sys, statistics

import os
HORIZON = 86400
RATES = [float(x) for x in os.environ.get('RATES','0.1,1').split(',')]
SEEDS = int(os.environ.get('SEEDS','40'))
def honest_times():
    t, d, out = 100.0, 30.0, []
    while t <= HORIZON:
        out.append(t); t += d; d = min(d * 2, 1800.0)
    return out

def attacker(rate, repeat, rng):
    ev, k, phase = [], 0, rng.uniform(0, 1 / rate)
    while True:
        t = phase + k / rate
        if t > HORIZON: break
        src = k // repeat if repeat > 1 else k
        ev.append((t, src)); k += 1
    return ev

def run(rule, rate, repeat, seed, ttl=3600, cap=1024, every=10):
    rng = random.Random(seed)
    ev = [(t, ("a", s)) for t, s in attacker(rate, repeat, rng)] + [(t, "H") for t in honest_times()]
    ev.sort(key=lambda e: e[0])
    pending = {}  # src -> [last_ask, count]
    granted = {}
    next_draw = every
    i = 0
    while i < len(ev) or next_draw <= HORIZON:
        t_ev = ev[i][0] if i < len(ev) else float("inf")
        if next_draw <= t_ev:
            now = next_draw; next_draw += every
            for s in [s for s, (la, _) in pending.items() if now - la >= ttl]:
                del pending[s]
            if pending:
                pool = list(pending)
                if rule == "retry":
                    rep = [s for s in pool if pending[s][1] >= 2]
                    pool = rep or pool
                s = rng.choice(pool)
                del pending[s]; granted[s] = now
                if s == "H": return now
            continue
        now, src = ev[i]; i += 1
        if src in granted and now - granted[src] < 600: continue
        if src in pending:
            pending[src][0] = now; pending[src][1] += 1; continue
        if len(pending) >= cap:
            pool = list(pending)
            if rule == "retry":
                ones = [s for s in pool if pending[s][1] == 1]
                pool = ones or pool
            del pending[rng.choice(pool)]
        pending[src] = [now, 1]
    return None

for rule in ["random", "retry"]:
    for rate in RATES:
        for repeat in [1, 2]:
            if rule == "random" and repeat == 2: continue
            res = [run(rule, rate, repeat, s) for s in range(SEEDS)]
            done = sorted(r for r in res if r is not None)
            never = len(res) - len(done)
            q = lambda p: done[min(len(done) - 1, int(p * len(res)))] if len(done) > int(p * len(res)) else None
            print(f"{rule:6} rate={rate:>4}/s each-id-sent={repeat}x: median={q(0.5)} p95={q(0.95)} never-in-24h={never}/{SEEDS}")
