<!--
SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Verifying a release

## The tag's signature

Every release tag (`v0.1.0` on) is an annotated tag signed with the maintainer's OpenPGP key,
the same key that signs `beam_mcp`'s tags. It is published on the maintainer's GitHub account,
and its fingerprint is:

```text
24FE 4F05 E3E8 EC26 1462  A0C7 82A6 7035 D628 7F15
```

```sh
v=0.2.1
f=24FE4F05E3E8EC261462A0C782A67035D6287F15
export GNUPGHOME="$(mktemp -d)"                                # a keyring of its own, not yours
curl -fsSL https://github.com/HackTuah.gpg | gpg --import
git clone https://github.com/ScriptKittyOS/beam_mcp_signer && cd beam_mcp_signer
git verify-tag --raw "v${v}" 2>&1 | grep -q "^\[GNUPG:\] VALIDSIG .* ${f}\$" \
  && echo "v${v}: signed by the key above" || echo "v${v}: NOT VERIFIED"
```

The last command is the check: it passes only when the tag carries a valid signature whose
primary key has the fingerprint above (the last field of GnuPG's `VALIDSIG` line). The account
may publish other keys, and your own keyring holds others; `git tag -v` says "Good signature"
for any key it knows, so it is not the check, and until 1.0.2 this page asked the reader to
compare the fingerprint by eye. The keyring made here is a temporary directory: `unset
GNUPGHOME` afterwards.

The private key is held on the maintainer's own machine, not on GitHub or hex.pm. If it is
ever replaced, this page and the CHANGELOG say so in the same commit, with the new
fingerprint.

## The package bytes

hex.pm serves the package over HTTPS, and `mix` checks each download against the checksum in
`mix.lock`. To rebuild the tarball from a tag and compare:

```sh
tools/release_tarball.sh "v${v}" "beam_mcp_signer-${v}.tar"   # prints the tarball's sha256
```

The script builds from `git archive` of the tag (tracked files only, every file mode 644) so
two machines produce the same bytes. A release published with the script (`--publish`) has
the checksum hex.pm shows; `0.1.0` and `0.1.1` were built from a working tree before the
script existed, and are verified by their signed tags only.

The bytes also depend on the Hex that packages them: Hex 2.5.2 and later sort the tarball's
entries, and from Hex 2.6.0 the metadata records the Hex that built the package (`build_env`),
so each Hex version gives its own checksum for one tree. The script builds only with the Hex
`tools/hex-version` names; to reproduce an earlier release, name its Hex:

| releases | built with |
|---|---|
| `0.2.0` to `0.5.0` | Hex 2.5.1 |
| from `1.0.0` | Hex 2.7.0 |

```sh
mix local.hex 2.5.1 --force    # from inside the clone: a version manager keeps one Hex per Elixir
RELEASE_HEX=2.5.1 tools/release_tarball.sh v0.5.0 rebuilt-0.5.0.tar
```

## Build provenance

From `0.2.1` each release's tarball carries a SLSA build-provenance attestation, made by
`.github/workflows/provenance.yml`: CI builds the tarball from the tag with the same script,
attests its digest (Sigstore-signed, in GitHub's attestation store), and checks that the
bytes hex.pm serves are the bytes it attested. `0.2.1` was attested after its release, by a
manual run of the workflow on its tag; later releases are attested by the tag's own run.

```sh
v=0.2.1
curl -fsSLO "https://repo.hex.pm/tarballs/beam_mcp_signer-${v}.tar"
gh attestation verify "beam_mcp_signer-${v}.tar" --repo ScriptKittyOS/beam_mcp_signer \
  --signer-workflow ScriptKittyOS/beam_mcp_signer/.github/workflows/provenance.yml
```

`gh attestation` needs GitHub CLI 2.49 or newer.

## The release signature

From `1.0.0` each release's tarball is signed with the project's own release keys. `0.5.0` is
signed after its release. The same keys sign `beam_mcp`'s releases.

| scheme | standard | public key (in `release-keys/`) | sha256 of its DER SubjectPublicKeyInfo |
|---|---|---|---|
| `mldsa87` | ML-DSA-87, FIPS 204 | `mldsa87-0b9dc2c7615418b6.pem` | `0b9dc2c7615418b6d9b904d9887125f6e979a84ff3a430e95e2b1f3b401e4648` |
| `ecdsa_p384_sha384` | ECDSA P-384 with SHA-384, FIPS 186-5 | `ecdsa_p384_sha384-a5f29ff4bb6ba809.pem` | `a5f29ff4bb6ba809564f49d0d9346f68a238854205c74bc08b1bcd9dcb8a6298` |

The private keys are AWS KMS keys and are never exported. CI signs from the tag's run, and
reaches KMS through GitHub's OIDC token, under a role that may only sign, with each key held to
its one algorithm. Who can cause a signature: the job runs in the `release-signing`
environment, which admits only `v*` tags; a tag ruleset lets only the repository admin create,
move or delete a `v*` tag; and each signing run waits for approval by a required reviewer, the
maintainer or a named second maintainer. Before 2026-11-30 neither the ruleset nor the reviewer
existed, and any account with push access could have pushed a `v*` tag carrying its own
workflow (a review lane found it); the signing service's log shows no signature in that time
other than this project's own runs. The signature does not hold against a compromise of the
GitHub accounts that tag and approve a release.

What is signed is a statement of five lines, each ending in a line feed:

```text
beam_mcp release statement v1
package beam_mcp_signer
version 1.0.0
sha256 <the tarball's SHA-256: hex.pm's package checksum>
sha512 <the tarball's SHA-512>
```

The ML-DSA-87 signature is pure ML-DSA with an empty context, over the statement's bytes. The
P-384 signature is ECDSA over the statement's SHA-384, written as `r || s`. SHA-512 is in the
statement because FIPS 204 §5.4 asks a digest signed under ML-DSA-87 for 256 bits of collision
strength.

The signature document is attested over the tarball's digest, as the SBOM is. GitHub's
attestation search filters only by the predicate types it knows, so fetch every attestation for
the digest and pick the release signature by its type. To fetch it and check it (ML-DSA-87 needs
an OTP whose `:crypto` links OpenSSL 3.5 or later, OTP 28.1 and up):

```sh
v=1.0.0
t=https://github.com/ScriptKittyOS/beam_mcp/blob/main/docs/provenance.md#the-release-signature
curl -fsSLO "https://repo.hex.pm/tarballs/beam_mcp_signer-${v}.tar"
d=$(sha256sum "beam_mcp_signer-${v}.tar" | cut -d' ' -f1)
gh api "repos/ScriptKittyOS/beam_mcp_signer/attestations/sha256:${d}" --jq '.attestations[].bundle | tojson' \
  | jq -c --arg t "$t" 'select(.dsseEnvelope.payload | @base64d | fromjson | .predicateType == $t)' \
  > signature.bundle.jsonl
gh attestation verify "beam_mcp_signer-${v}.tar" --repo ScriptKittyOS/beam_mcp_signer --bundle signature.bundle.jsonl \
  --predicate-type "$t" --signer-workflow ScriptKittyOS/beam_mcp_signer/.github/workflows/provenance.yml
head -1 signature.bundle.jsonl | jq -r '.dsseEnvelope.payload' | base64 -d | jq '.predicate' > signature.json
elixir tools/release_signature.exs verify "beam_mcp_signer-${v}.tar" signature.json \
  --package beam_mcp_signer --version "${v}"
```

`gh attestation verify` checks who attested the document: this repository's provenance workflow,
through Sigstore. `tools/release_signature.exs verify` checks the signatures under the project's
own keys, independent of GitHub and Sigstore. That second check is the one this section exists for.

`verify` holds the document's statement to the tarball's own two digests and checks the
signatures before it reads anything inside the tarball; then the tarball's metadata must name
the release the signature names, and that release must be the one named by `--package` and
`--version`. Both are required: the same keys have signed every release of both packages, and
without them a genuine older release, or the other package, served in this one's place would
verify (they were optional until 1.0.2, and it did). The answer is the exit status: 0 with one
line beginning `verified:`, or 1 with one line beginning `NOT VERIFIED:`. A script, or an agent
reading a terminal, checks the status and not the text. It requires both algorithms unless
told otherwise. A reader who relies
on one names only that one, with `--require mldsa87` or `--require ecdsa_p384_sha384`. There is
no any-of, because a reader who would accept "either" loses the moment someone strips the
signature they rely on. The tool is this package's `0.5.0` from hex.pm, installed through
`tools/release_signature.lock` with each package's checksum. Any FIPS 204 or FIPS 186-5
implementation can do the same check. For example, OpenSSL 3.5 checks the ML-DSA-87 signature:

```sh
jq -j .statement signature.json > statement.txt
jq -r .signatures.mldsa87.signature signature.json | base64 -d > mldsa87.sig
openssl pkeyutl -verify -pubin -inkey release-keys/mldsa87-0b9dc2c7615418b6.pem \
  -rawin -in statement.txt -sigfile mldsa87.sig
```

That checks the signature over `statement.txt`, and says nothing yet about the tarball. Hold
the two together before relying on it:

```sh
elixir tools/release_signature.exs statement "beam_mcp_signer-${v}.tar" --against statement.txt
```

It exits 0 only when `statement.txt` names the tarball's SHA-256 and SHA-512 and the tarball's
own metadata names the same package and version; the digests are compared before anything
inside the tarball is read. `sha256sum` and `sha512sum` against the statement's last two lines
are the same check without this tool. Read the package and the version off the statement's
second and third lines yourself: the signature covers them, and nothing here knows which
release you meant to fetch.

A KMS key is not rotated in place. A new key gets a new file in `release-keys/`, a new
fingerprint, and a line in the CHANGELOG. A key that signed a release stays in the directory,
so its releases still verify. That holds for a key retired in good order. `verify` accepts any
key in `release-keys/` that a document names, so a key believed compromised does not stay: its
file is deleted in a commit that says why, the releases it signed that are still supported
are signed again under the new key, and a security advisory names the commit. A checkout from
before that commit still accepts the old key, which is why the advisory names it.

## Software bill of materials

From `0.5.0` each release's tarball also carries a CycloneDX 1.6 SBOM of its runtime
dependencies, attested over the same digest by the same workflow (`tools/sbom.sh`, the EEF's
`mix_sbom` pinned by version and sha256, run on the tag's tree outside `mix.exs`). Verify it and
fetch it:

```sh
v=0.5.0
curl -fsSLO "https://repo.hex.pm/tarballs/beam_mcp_signer-${v}.tar"
gh attestation verify "beam_mcp_signer-${v}.tar" --repo ScriptKittyOS/beam_mcp_signer \
  --signer-workflow ScriptKittyOS/beam_mcp_signer/.github/workflows/provenance.yml \
  --predicate-type https://cyclonedx.org/bom
gh attestation download "beam_mcp_signer-${v}.tar" --repo ScriptKittyOS/beam_mcp_signer \
  --predicate-type https://cyclonedx.org/bom
```

The document is not byte-reproducible (CycloneDX gives each one a fresh serial number and a
timestamp); the attestation over the tarball's digest is what binds it.
