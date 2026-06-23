# SID — Sovereign Identity Protocol · specification v0.1

> Identity you OWN. Prove one verified claim, reveal nothing else. No password, no central database, no
> oversharing. Verifiable offline by anyone. A standard, not a login button.

## 1. The problem (global, known)
A hundred logins; leaked passwords; KYC re-run at every door; and to prove ONE fact ("over 18", "verified
human", "owns this email") you surrender your whole identity to a company that then owns and loses it.
There is no portable self-owned identity and no minimal-disclosure proof. SID is that layer.

## 2. Architecture
1. **Self-custody identity** — your Ed25519 keypair IS your identity (`did:sid:<pubkey>`). No account, no
   provider owns it.
2. **Verifiable claims** — an issuer signs a credential over a **Merkle root** of its fields + your pubkey
   + expiry. One signature binds the whole set without revealing it.
3. **Selective disclosure** — present ONLY chosen fields, each with a Merkle proof to the issuer-signed
   root. "Prove 18+" reveals one bit, not your birth date, name, or document.
4. **Passwordless proof-of-control** — verifier sends a nonce; you sign it with your identity key;
   verifier checks it against the credential's subject key. Replay-safe, no shared secret.
5. **Offline permissionless verify** — verified with only the issuer's public key + math. No call to the
   issuer, no central authority in the loop.

## 3. σ-honesty (hard invariant)
Verification is real Ed25519 + SHA-256 Merkle and **fails closed**: bad issuer signature, broken Merkle
proof, wrong/absent holder signature, untrusted issuer, or expiry → rejected. A claim is trusted ONLY if
the math proves it. Nothing asserted true that wasn't proven.

## 4. Reference implementation
`sid.py` — `Identity.create()` · `issue()` · `present(reveal=[…])` · `verify()`. Real Ed25519 (cryptography
lib) + SHA-256 Merkle selective disclosure. `test_sid.py` 10/10: happy path, minimal disclosure, forged-
value→merkle-fail, untrusted issuer, tampered sig, replay, proof-of-control (wrong holder rejected), expiry.

## 5. Honest scope
A protocol + working reference kernel — not a deployed identity network. Adoption needs an issuer trust
framework (which pubkeys to trust), revocation, and wallet UX. We ship the standard + reference, σ-honestly.
Sibling of VRP (value) and CRP (intelligence): SID routes **trust**.

_Own your identity. Prove one thing. Reveal nothing else._ · AGPL-3.0
