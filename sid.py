#!/usr/bin/env python3
"""
SID — the Sovereign Identity Protocol kernel.  Identity you OWN; prove a claim, reveal nothing else.

THE GLOBAL FRICTION IT SOLVES
-----------------------------
Identity online is broken the way value and compute are. You hold a hundred logins; passwords leak; every
service re-runs KYC; and to prove ONE fact ("I'm over 18", "I'm a verified human", "I own this email") you
must hand over your whole identity to a company that then owns and can lose it. There is no portable,
self-owned identity and no way to disclose exactly one verified claim and nothing more. SID is that layer:
a key you control IS your identity; issuers sign claims about it; you present only the field you choose,
and anyone verifies it offline — no central database, no password, no oversharing.

THE PARADIGM (protocol-level)
-----------------------------
1. SELF-CUSTODY IDENTITY — your Ed25519 keypair is your identity (`did:sid:<pubkey>`). No account, no
   provider owns it. Lose the company, keep the identity.
2. VERIFIABLE CLAIMS — an issuer signs a credential over a Merkle commitment of its fields
   (age_over_18=true, country=FI, human=true, …) + subject pubkey + expiry. The signature binds the whole
   set without revealing it.
3. SELECTIVE DISCLOSURE (the paradigm move) — the holder presents ONLY chosen fields, each with a Merkle
   proof to the issuer-signed root. "Prove I'm over 18" reveals the single bit, not your birth date, name,
   or document. Minimal disclosure, cryptographically sound.
4. PASSWORDLESS PROOF-OF-CONTROL — the verifier sends a nonce; the holder signs it with the identity key;
   the verifier checks the signature against the credential's subject key. No password, no shared secret,
   replay-safe.
5. OFFLINE, PERMISSIONLESS VERIFY — anyone verifies a presentation with only the issuer's public key and
   math. No call to the issuer, no central authority in the loop.

σ-HONESTY (hard invariant)
--------------------------
Verification is real cryptography and FAILS CLOSED: bad issuer signature, broken Merkle proof, wrong/absent
holder signature, untrusted issuer, or expiry → rejected, never "probably fine". A claim is trusted only
if it verifies. Nothing is asserted true that the math didn't prove.

Uses Ed25519 (cryptography lib) + SHA-256 Merkle. Pure-logic, offline, no network, no PII stored.
"""
from __future__ import annotations
import json
import time
import hashlib
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _hexpub(pk: Ed25519PublicKey) -> str:
    return pk.public_bytes_raw().hex()


# ── self-custody identity ──────────────────────────────────────────────────────
@dataclass
class Identity:
    priv: Ed25519PrivateKey

    @staticmethod
    def create() -> "Identity":
        return Identity(Ed25519PrivateKey.generate())

    @property
    def did(self) -> str:
        return "did:sid:" + _hexpub(self.priv.public_key())

    @property
    def pub_hex(self) -> str:
        return _hexpub(self.priv.public_key())

    def sign(self, msg: bytes) -> str:
        return self.priv.sign(msg).hex()


# ── Merkle commitment over credential fields (enables selective disclosure) ──────
def _leaf(field: str, value) -> bytes:
    return _h(b"leaf|" + json.dumps([field, value], sort_keys=True).encode())


def _merkle(leaves: list[bytes]) -> tuple[bytes, dict]:
    """Return (root, proofs) where proofs[i] is the audit path for leaf i. Stable, duplicate-last padding."""
    if not leaves:
        return _h(b"empty"), {}
    level = leaves[:]
    idx_paths = {i: [] for i in range(len(leaves))}
    positions = {i: i for i in range(len(leaves))}      # leaf index -> position in current level
    while len(level) > 1:
        nxt = []
        if len(level) % 2:
            level = level + [level[-1]]
        for j in range(0, len(level), 2):
            L, R = level[j], level[j + 1]
            nxt.append(_h(b"node|" + L + R))
            for li, pos in positions.items():
                if pos == j:
                    idx_paths[li].append(("R", R)); positions[li] = j // 2
                elif pos == j + 1:
                    idx_paths[li].append(("L", L)); positions[li] = j // 2
        level = nxt
    return level[0], idx_paths


def _root_from_proof(leaf: bytes, path: list) -> bytes:
    cur = leaf
    for side, sib in path:
        cur = _h(b"node|" + (sib + cur if side == "L" else cur + sib))
    return cur


# ── credential issuance + presentation + verification ───────────────────────────
def issue(issuer: Identity, subject_pub_hex: str, fields: dict, ttl_days: int = 365) -> dict:
    """Issuer signs a credential over a Merkle root of `fields`, bound to the subject key + expiry."""
    items = sorted(fields.items())
    leaves = [_leaf(k, v) for k, v in items]
    root, _ = _merkle(leaves)
    exp = int(time.time()) + ttl_days * 86400
    payload = json.dumps({"root": root.hex(), "subject": subject_pub_hex, "exp": exp,
                          "issuer": issuer.pub_hex}, sort_keys=True).encode()
    return {"subject": subject_pub_hex, "issuer": issuer.pub_hex, "root": root.hex(),
            "exp": exp, "fields": dict(items), "sig": issuer.sign(payload)}


def present(holder: Identity, credential: dict, reveal: list[str], nonce: str) -> dict:
    """Holder discloses ONLY `reveal` fields (+Merkle proofs) and signs the verifier's nonce."""
    items = sorted(credential["fields"].items())
    leaves = [_leaf(k, v) for k, v in items]
    _, proofs = _merkle(leaves)
    keys = [k for k, _ in items]
    disclosed = {}
    for f in reveal:
        i = keys.index(f)
        disclosed[f] = {"value": credential["fields"][f],
                        "proof": [[s, sib.hex()] for s, sib in proofs[i]]}
    return {
        "subject": credential["subject"], "issuer": credential["issuer"],
        "root": credential["root"], "exp": credential["exp"], "issuer_sig": credential["sig"],
        "disclosed": disclosed, "nonce": nonce, "holder_sig": holder.sign(nonce.encode()),
    }


def verify(presentation: dict, nonce: str, trusted_issuers: set[str]) -> dict:
    """Offline, fail-closed verification. Returns {ok, claims, reason}. claims = only what was proven."""
    p = presentation
    try:
        if p.get("nonce") != nonce:
            return {"ok": False, "reason": "nonce mismatch (replay?)"}
        if int(p["exp"]) < int(time.time()):
            return {"ok": False, "reason": "credential expired"}
        if p["issuer"] not in trusted_issuers:
            return {"ok": False, "reason": "issuer not trusted"}
        # 1) issuer signature over the root binding (authenticity of the claim set)
        issuer_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(p["issuer"]))
        payload = json.dumps({"root": p["root"], "subject": p["subject"], "exp": p["exp"],
                              "issuer": p["issuer"]}, sort_keys=True).encode()
        issuer_pub.verify(bytes.fromhex(p["issuer_sig"]), payload)
        # 2) holder controls the subject key (passwordless proof-of-control over the nonce)
        subj_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(p["subject"]))
        subj_pub.verify(bytes.fromhex(p["holder_sig"]), nonce.encode())
        # 3) each disclosed field's Merkle proof resolves to the signed root (selective disclosure soundness)
        root = bytes.fromhex(p["root"])
        claims = {}
        for f, d in p.get("disclosed", {}).items():
            leaf = _leaf(f, d["value"])
            path = [(s, bytes.fromhex(h)) for s, h in d["proof"]]
            if _root_from_proof(leaf, path) != root:
                return {"ok": False, "reason": f"merkle proof failed for '{f}' (forged disclosure)"}
            claims[f] = d["value"]
        return {"ok": True, "claims": claims, "subject": p["subject"], "issuer": p["issuer"]}
    except InvalidSignature:
        return {"ok": False, "reason": "signature invalid"}
    except Exception as e:
        return {"ok": False, "reason": f"malformed presentation: {str(e)[:80]}"}


def main(argv: Optional[list[str]] = None) -> int:
    """Self-contained demo/selftest: issue a credential, prove "18+" revealing nothing else."""
    gov = Identity.create()                       # an issuer (e.g. a government / KYC provider)
    me = Identity.create()                        # you — your self-custody identity
    cred = issue(gov, me.pub_hex, {"age_over_18": True, "country": "FI",
                                   "human": True, "full_name": "Lauri Elias Rainio", "dob": "1990-01-01"})
    nonce = "verifier-challenge-" + _h(b"x").hex()[:12]
    # a bar wants ONLY "over 18" — disclose that single bit, nothing else
    pres = present(me, cred, reveal=["age_over_18"], nonce=nonce)
    result = verify(pres, nonce, trusted_issuers={gov.pub_hex})
    print(json.dumps({"presented_fields": list(pres["disclosed"].keys()),
                      "verify": result}, indent=1))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    import sys
    raise SystemExit(main(sys.argv[1:]))
