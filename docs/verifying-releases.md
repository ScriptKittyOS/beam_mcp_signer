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
curl -fsSL https://github.com/HackTuah.gpg | gpg --import
gpg --fingerprint 24FE4F05E3E8EC261462A0C782A67035D6287F15   # compare with the line above
git clone https://github.com/ScriptKittyOS/beam_mcp_signer && cd beam_mcp_signer
git tag -v v0.2.1                                             # "Good signature" or it did not verify
```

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
