"""Mutation matrix for derive_to_and_whole. Run from the scratch worktree root."""
import subprocess, os
F = "crates/rrn-ledger/src/state.rs"
orig = open(F).read()
MUTS = {
 "copy one entry early (>=)": ("if entry.seq > max_seq && prefix.is_none() {\n                prefix = Some(snapshot.clone());", "if entry.seq >= max_seq && prefix.is_none() {\n                prefix = Some(snapshot.clone());"),
 "copy one entry late": ("if entry.seq > max_seq && prefix.is_none() {\n                prefix = Some(snapshot.clone());", "if entry.seq > max_seq.saturating_add(1) && prefix.is_none() {\n                prefix = Some(snapshot.clone());"),
 "recopy on every later entry": ("if entry.seq > max_seq && prefix.is_none() {\n                prefix = Some(snapshot.clone());", "if entry.seq > max_seq {\n                prefix = Some(snapshot.clone());"),
 "fallback prefix is empty": ("let prefix = prefix.unwrap_or_else(|| snapshot.clone());", "let prefix = prefix.unwrap_or_else(|| LedgerSnapshot { station_address: snapshot.station_address, ..LedgerSnapshot::default() });"),
 "fallback prefix lacks station": ("let prefix = prefix.unwrap_or_else(|| snapshot.clone());", "let prefix = prefix.unwrap_or_else(|| { let mut p = snapshot.clone(); p.station_address = None; p });"),
}
TESTS = ["one_replay_matches_a_prefix_and_a_whole_replay", "a_deterministic_rich_log_matches_and_is_non_empty",
         "probe_one_replay_matches_at_every_edge_bound", "probe_one_replay_on_an_empty_log"]
env = dict(os.environ)
def run(t):
    r = subprocess.run(["cargo","test","-p","rrn-ledger","--test","it","--","--exact","replay_dispatch_equivalence::"+t],
                       env=env, capture_output=True, text=True)
    out = r.stdout + r.stderr
    if "error[" in out or "could not compile" in out: return "BUILD-ERR"
    if "1 passed" in out: return "pass"
    if "1 failed" in out: return "KILLED"
    return "??"
try:
    print("baseline", [run(t) for t in TESTS])
    for name,(old,new) in MUTS.items():
        assert orig.count(old) == 1, (name, orig.count(old))
        open(F,"w").write(orig.replace(old,new))
        print(f"{name:30s} " + " ".join(f"{t[:22]}={run(t)}" for t in TESTS), flush=True)
finally:
    open(F,"w").write(orig)
