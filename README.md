<div align="center">

# ⟐ SID — Sovereign Identity Protocol
### Prove you're over 18 without showing your ID. One identity you own, works everywhere, no password, no database.
</div>

**The friction everyone has:** 100 logins, leaked passwords, KYC re-run everywhere, and to prove one fact
you hand over your whole identity to a company that owns and loses it. SID flips it: a key you control is
your identity; issuers sign claims about it; you disclose only the field you choose; anyone verifies it
offline.

```
issuer signs {age_over_18, country, human, dob, name}  →  you present ONLY age_over_18 (+ merkle proof)
verifier checks: issuer sig ✓ · your nonce-signature ✓ · merkle proof ✓  →  learns "18+", nothing else
```

- **Self-custody** — your Ed25519 key is your identity (`did:sid:…`). No account, no provider owns it.
- **Selective disclosure** — Merkle-committed claims; reveal one field, prove it, hide the rest.
- **Passwordless** — sign a nonce to prove control; no password, replay-safe.
- **Offline verify** — issuer pubkey + math; no central authority in the loop.
- **σ-honest, fail-closed** — forged value, bad sig, wrong holder, untrusted issuer, expiry → rejected.

## Run
```bash
python3 sid.py                      # issue a credential, prove "18+" revealing nothing else
python3 -m pytest test_sid.py -q    # 10/10 — disclosure soundness, proof-of-control, tamper/replay/expiry
```
Real Ed25519 + SHA-256 Merkle (cryptography lib). Spec: [`SID.md`](SID.md).

**Honest scope:** a standard + reference kernel, not a deployed identity network — adoption needs an issuer
trust framework, revocation, and wallet UX. Third sibling: [VRP](https://github.com/spektre-labs/vrp)
routes value, [CRP](https://github.com/spektre-labs/crp) routes intelligence, **SID routes trust**.

## License
**AGPL-3.0-or-later** — free for all; commercial embedders license commercially.

<div align="center"><sub>Spektre Labs · own your identity · 1=1</sub></div>
