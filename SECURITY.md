<!--
SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Security Policy

## Reporting a vulnerability

Report privately through **[GitHub Security Advisories](https://github.com/ScriptKittyOS/beam_mcp_signer/security/advisories/new)**.
Please do not open a public issue for a suspected vulnerability. A report that cannot go
through the form goes to **ayla@scriptkittyos.com**, the maintainer, on the same commitments.

A report about `beam_mcp` itself (the protocol core, the canonical bytes) belongs to
[its policy](https://github.com/ScriptKittyOS/beam_mcp/blob/main/SECURITY.md); if you are not
sure which package it is, send it to either and it will be routed.

## What this project commits to

One person maintains this package, and these are commitments that can be kept:

- **Acknowledgement within 7 days.** If you hear nothing after 7 days, assume the report did
  not arrive and open a public issue saying only that you are waiting on a security response.
- **An assessment within 30 days** of acknowledgement: in scope or not, a rough severity, and
  an intended fix window. If it will take longer, you are told so.
- **Credit in the advisory and the changelog**, unless you ask otherwise.

No paid bounty and no guaranteed fix deadline.

## What you can expect from this package

The security requirements a host can rely on, each held by a test in `test/`:

- **The key is read from one place.** `sign/2` reads the private key from
  `opts[:private_key]` (and `BeamMCP.Signer.MLDSA87` and `BeamMCP.Signer.COSE` also the
  public key, from `opts[:public_key]`, and COSE the issuer, from `opts[:issuer]`) on each call
  and from nowhere else: no environment variable, file,
  application config, default key or store. A two-layer census holds it
  (`test/beam_mcp/signer/no_key_source_test.exs`).
- **The key does not leave in a result or an exception.** Every return value is a signature or
  a fixed error term; neither carries the key. Nothing is raised, because a raised error can
  print the values it was raised over: a mistyped call is answered `{:error, :bad_arguments}`
  (so is an improper list whose end comes before a `:private_key` entry), a key function that
  raises, throws or exits is answered `{:error, {:private_key, :unreadable}}`, and a refusal
  from `:crypto` is answered `{:error, :crypto_refused}`. Passed by reference
  (`private_key: fn -> key end`, the README's form), the key cannot be printed by this package
  or core: not an exception raised earlier in core's `Canonical.signature/3` on a mistyped
  call, not a log line that inspects the options. Passed as bytes, the key is as safe as every
  piece of code that handles the options; tests pin both halves
  (`test/beam_mcp/signer/ed25519_test.exs`, `test/beam_mcp/signer/mldsa87_refusals_test.exs`).
- **The signature is standard Ed25519** (RFC 8032, FIPS 186-5) over exactly the canonical bytes
  `beam_mcp` produced, computed by Erlang/OTP's `:crypto` (OpenSSL), and verifiable by any
  Ed25519 implementation.
- **The ML-DSA-87 signature is standard ML-DSA-87** (FIPS 204, pure, empty context, as RFC
  9964 requires for COSE) over exactly the canonical bytes, computed by `:crypto` (OpenSSL 3.5
  or later), and **it verifies under the public key the host handed in**: every signature is
  verified under that key, and must not verify over bytes one bit away, before it is returned;
  otherwise the answer is a named error and no signature
  (`test/beam_mcp/signer/mldsa87_test.exs`).
- **The COSE carrier names what signed it, inside what is signed.** `BeamMCP.Signer.COSE`
  returns deterministic CBOR whose ML-DSA-87 signature covers the algorithm (-50), the key's
  SHA-384 thumbprint (computed from the public key, never taken from the host) and a statement
  naming the canonical bytes by SHA-384 and length; change any of them and the signature is
  invalid (`test/beam_mcp/signer/cose_test.exs`; Go and Rust verifiers in CI).
- **Randomness.** Ed25519 signing is deterministic and uses none. ML-DSA-87 signing is hedged:
  OpenSSL's DRBG supplies per-signature randomness, and FIPS 204's construction keeps the
  signature secure if that randomness fails. The package generates no key and no nonce.

What it does **not** do: store, load, rotate or protect the key between calls (the host's
decision, `docs/assurance-case.md` says why), or decide what a signature authorizes. It does
check signatures others made: `BeamMCP.Signer.Verify` holds raw signatures to a policy that
names every scheme that must verify, and the two carriers to the bytes they name. Whose key to
trust, and what a verified issuer may claim, stay the host's.

## Severity, in this package's terms

| level | what it means here |
|---|---|
| **Critical** | On a call with the documented types: the key is read from anywhere but the call's options, or reaches a log, an error, a crash report or a return value; or a signature is produced over bytes other than those given. |
| **High** | A signature that standard Ed25519 or ML-DSA-87 verification rejects, or accepts over different bytes; an ML-DSA-87 signature returned that does not verify under the public key given. |
| **Medium** | A documented behaviour the package does not match, with a security consequence a host can work around. |
| **Low** | Wrong error terms or documentation that could mislead. |

## CVEs

Advisories are published from this repository's GitHub Security Advisories. CVE IDs come from
the [Erlang Ecosystem Foundation's CNA](https://cna.erlef.org/), the CVE Numbering Authority for
every active package on hex.pm (GitHub is a CNA too, and does not assign for a package another CNA
covers). An advisory that warrants one is requested before publication; Critical and High always are.
Whether it qualifies is the CNA's decision.
The EEF CNA's points of contact (@IngelaAndin, @maennchen, @voltone) are added to the draft
advisory as collaborators, the CVE is left as "request later", and the ID they assign is entered
as an existing CVE ([their maintainer process](https://cna.erlef.org/maintainer-process)).
Published advisories reach the GitHub Advisory Database and OSV, which `mix hex.audit` reads.

## Published advisories

| advisory | severity | CVE | fixed in | what |
|---|---|---|---|---|
| [GHSA-mqx9-mg7p-vxf3](https://github.com/ScriptKittyOS/beam_mcp_signer/security/advisories/GHSA-mqx9-mg7p-vxf3) | Medium | none: the EEF CNA found it does not qualify (it is logged only to the host, which already holds the key) | `0.2.1` | the private key could be printed in an exception report |

A CVE was first requested from GitHub, which cannot assign it for a hex.pm package, and then
from the EEF CNA, which found on 2026-10-08 that it does not qualify, since no security boundary
is crossed. The advisory stands as published.

## Out of scope

- How and where the host stores the key.
- Defects in Erlang/OTP's `:crypto` or OpenSSL; report those upstream.
- `beam_mcp`'s own code; see its policy, linked above.

## Supported versions

| version | supported |
|---|---|
| `1.0.x` | yes |
| `0.5.x` | no: fixes land on the latest release, and `1.0.0` changes no `0.5` answer (its `beam_mcp` requirement widens to admit core's `1.0.0`) |
| `0.4.x` | no: fixes land on the latest release. `0.5.0` changes one default, the hash envelope's digest (SHA-512, was SHA-384): a host that needs SHA-384 envelopes passes `payload_hash: :sha384`; everything else is added |
| `0.3.x` | no: fixes land on the latest release, and `0.4.0` changes no `0.3` answer (it adds modules and an option) |
| `0.1.x` | no, superseded (the key could reach an exception report; see the 0.2.0 CHANGELOG entry) |

A host still on `0.2.x` should be on `0.2.1`: `0.2.0` could print the key from options that are an
improper list, from an entry `{:private_key, key, extra}`, or from a key function that raised
(the 0.2.1 CHANGELOG entry).

Fixes land on the latest release.
