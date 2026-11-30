<!--
SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Roadmap

What this package intends to do, and not do, over the next year (to September 2027). Dates
are not promised; the order is.

## Planned

1. **Done: the misuse path** (`docs/assurance-case.md`, "Closed"). The key passed by reference
   reaches no exception report; a mistyped call is answered, not raised.
2. **Done: follow `beam_mcp` to `1.0.0`.** Core shipped `1.0.0` and this package took its own
   `1.0.0` beside it, with `0.5.0`'s surface unchanged. The requirement is `~> 0.12 or ~> 1.0`,
   wider than the `~> 1.0` first planned, so a host on core's `0.12` or `0.13`, which `1.0.0`
   matches entry for entry, is not made to move core first.
3. **Release tooling as core has it**: the canonical tarball script (in the tree) used for
   every publish, and a build-provenance attestation on each release tag.
4. **Keep current**: security fixes on `SECURITY.md`'s commitments, dependency updates through
   Dependabot, and the OTP/Elixir pairs CI tests moved forward with `beam_mcp`'s.
5. **After `1.0.0`: verifiers in TypeScript and Python**, published to npm and PyPI, checking
   the signatures and both carriers exactly as `BeamMCP.Signer.Verify` does, code for code. First
   a conformance vector set exported from this package's tests (inputs, expected bytes, expected
   verdict or code), which the Elixir, Go, Rust, TypeScript and Python verifiers all run in CI,
   so a disagreement between any two fails the build.

## Will not do

- **Store, load, generate or rotate keys.** The host holds the key; this package reads it from
  the call's options and nowhere else. That is the package's reason to exist.
- **Implement cryptography.** Ed25519, ECDSA P-384 and ML-DSA-87 are OTP's `:crypto`, backed by
  OpenSSL, or the host's key service through `remote:`; this package computes only the digest
  or μ it sends and checks every signature it returns.
- **Decide what a signature authorizes.** Whether a key belongs to the party a consumer
  thinks it does, and what a verified statement permits, are the consumer's.
- **Make `beam_mcp` depend on it.** The dependency runs one way.

A second algorithm was added as this page said it would be: ML-DSA-87, as a separate module
implementing the same behaviour (`BeamMCP.Signer.MLDSA87`): the post-quantum signature on the
CNSA 2.0 algorithm list. A third, ECDSA P-384 (`BeamMCP.Signer.ECDSAP384`, `0.4.0`), followed
the same rule, decided in the open, for hosts whose validated module approves it.

A third module wraps the second rather than adding an algorithm: `BeamMCP.Signer.COSE` signs
the same ML-DSA-87 inside COSE, so the algorithm and the key are named in the signed bytes and
not only beside them, in the deterministic-CBOR form (N6) Script Kitty's systems share. The
RFC 9995 hash envelope, for artifacts too large to hand over whole, is its own module beside
it (`BeamMCP.Signer.COSE.HashEnvelope`), outside the behaviour. It is not a claimed path until
its standing under CNSA 2.0 is settled.

A verifier was added in `0.5.0` (`BeamMCP.Signer.Verify`), reversing an earlier "will not do".
Checking one raw signature is still one standard call, but a host that signs with two keys
needs a stated rule for which must verify, and the carriers need the profile's checks in order.
Leaving those to each consumer is where an any-of or a skipped kid check would come from.

## How it changes

A change to this page is made in the pull request that changes direction, and recorded in the
CHANGELOG. Proposals are issues on the repository.
