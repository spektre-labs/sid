"""Deterministic crypto tests for the SID kernel: self-custody identity, verifiable claims, selective
disclosure soundness, passwordless proof-of-control, and the fail-closed σ-honesty invariant."""
import sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import sid
from sid import Identity, issue, present, verify


def _setup():
    issuer = Identity.create()
    holder = Identity.create()
    cred = issue(issuer, holder.pub_hex,
                 {"age_over_18": True, "country": "FI", "human": True, "dob": "1990-01-01"})
    return issuer, holder, cred


def test_identity_self_custody():
    i = Identity.create()
    assert i.did.startswith("did:sid:") and len(i.pub_hex) == 64


def test_happy_path_verifies():
    issuer, holder, cred = _setup()
    pres = present(holder, cred, ["age_over_18"], "nonce-1")
    r = verify(pres, "nonce-1", {issuer.pub_hex})
    assert r["ok"] and r["claims"] == {"age_over_18": True}


def test_selective_disclosure_reveals_only_chosen():
    issuer, holder, cred = _setup()
    pres = present(holder, cred, ["age_over_18"], "n")
    r = verify(pres, "n", {issuer.pub_hex})
    # the bar learns "over 18" and NOTHING else — dob/country/name never disclosed
    assert r["ok"] and set(r["claims"]) == {"age_over_18"}
    assert "dob" not in r["claims"] and "country" not in r["claims"]


def test_multi_field_disclosure():
    issuer, holder, cred = _setup()
    pres = present(holder, cred, ["age_over_18", "country"], "n")
    r = verify(pres, "n", {issuer.pub_hex})
    assert r["ok"] and r["claims"] == {"age_over_18": True, "country": "FI"}


def test_forged_value_fails_merkle():
    issuer, holder, cred = _setup()
    pres = present(holder, cred, ["age_over_18"], "n")
    pres["disclosed"]["age_over_18"]["value"] = False     # holder lies about the value
    r = verify(pres, "n", {issuer.pub_hex})
    assert not r["ok"] and "merkle" in r["reason"]


def test_untrusted_issuer_rejected():
    issuer, holder, cred = _setup()
    pres = present(holder, cred, ["human"], "n")
    r = verify(pres, "n", {"deadbeef" * 8})               # different trusted set
    assert not r["ok"] and "issuer not trusted" in r["reason"]


def test_tampered_issuer_sig_rejected():
    issuer, holder, cred = _setup()
    pres = present(holder, cred, ["human"], "n")
    pres["issuer_sig"] = ("00" * 64)
    r = verify(pres, "n", {issuer.pub_hex})
    assert not r["ok"]


def test_replay_nonce_mismatch_rejected():
    issuer, holder, cred = _setup()
    pres = present(holder, cred, ["human"], "nonce-A")
    r = verify(pres, "nonce-B", {issuer.pub_hex})         # verifier expected a different challenge
    assert not r["ok"] and "nonce" in r["reason"]


def test_proof_of_control_required():
    # an attacker who copies the credential but lacks the holder key cannot forge the nonce signature
    issuer, holder, cred = _setup()
    attacker = Identity.create()
    pres = present(attacker, cred, ["human"], "n")         # signs nonce with the WRONG key
    r = verify(pres, "n", {issuer.pub_hex})
    assert not r["ok"]                                     # holder_sig won't match subject pubkey


def test_expired_rejected():
    issuer = Identity.create(); holder = Identity.create()
    cred = issue(issuer, holder.pub_hex, {"human": True}, ttl_days=0)
    cred["exp"] = int(time.time()) - 10                    # force-expire
    # re-sign so only expiry (not sig) triggers — issuer signs the expired payload
    import json as _j
    payload = _j.dumps({"root": cred["root"], "subject": cred["subject"], "exp": cred["exp"],
                        "issuer": cred["issuer"]}, sort_keys=True).encode()
    cred["sig"] = issuer.sign(payload)
    pres = present(holder, cred, ["human"], "n")
    r = verify(pres, "n", {issuer.pub_hex})
    assert not r["ok"] and "expired" in r["reason"]


if __name__ == "__main__":
    import pytest
    sys.exit(pytest.main([__file__, "-q"]))
