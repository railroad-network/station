"""Mutation matrix for the evidence memo key: break one part of the key at a
time and record which tests notice. Run from the scratch worktree root."""
import subprocess, sys, os
F = "crates/rrn-ledger/src/escrow.rs"
orig = open(F).read()
MUTS = {
 "drop item.signature": ("                .update(&item.signature.to_bytes())\n", ""),
 "drop item.signer": ("                .update(&item.signer.to_bytes())\n", "                .update(&[])\n"),
 "drop item.bytes (keep len)": ("                .update(&item.bytes);", "                .update(&[]);"),
 "drop item length prefix": ("                .update(&(item.bytes.len() as u64).to_le_bytes())\n", ""),
 "drop item count": ("        hasher.update(&(evidence.len() as u64).to_le_bytes());\n", "        let _ = evidence.len();\n"),
 "drop basis": ("            .update(&[*basis as u8]);", "            .update(&[]); let _ = basis;"),
 "drop member": (".update(&member.public_key().to_bytes())", ".update(&[]); let _ = member; hasher"),
 "drop cert id bytes": ("Some(cert_id) => hasher.update(&[1]).update(&cert_id.0.to_bytes()),", "Some(cert_id) => { let _ = cert_id; hasher.update(&[1]) }"),
 "drop cert option tag": ("Some(cert_id) => hasher.update(&[1]).update(&cert_id.0.to_bytes()),\n            None => hasher.update(&[0]),", "Some(cert_id) => hasher.update(&cert_id.0.to_bytes()),\n            None => hasher.update(&[0u8; 32]),"),
 "drop cap from key": ("let key = (self.evidence_digest(), cap_centi);", "let key = (self.evidence_digest(), cap_centi.map(|_| 0));"),
 "key by equivocation_id": ("let key = (self.evidence_digest(), cap_centi);", "let key = (self.equivocation_id.0, cap_centi);"),
}
TESTS = ["verify_evidence_answers_by_content_and_cap_on_every_call",
         "probe_a_remembered_pass_never_answers_for_an_edited_record",
         "probe_framing_separates_one_long_item_from_two_items"]
env = dict(os.environ)
def run(t):
    r = subprocess.run(["cargo","test","-p","rrn-ledger","--lib",t,"--","--test-threads=1","--exact","escrow::tests::"+t],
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
        print(f"{name:28s} pr_test={run(TESTS[0]):9s} probe_edit={run(TESTS[1]):9s} probe_framing={run(TESTS[2])}", flush=True)
finally:
    open(F,"w").write(orig)
