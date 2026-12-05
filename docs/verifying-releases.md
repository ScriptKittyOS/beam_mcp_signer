<!--
SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Verifying a release

## The tag's signature

Every release tag (`v0.1.0` on) is an annotated tag signed with one of the maintainer's OpenPGP
keys, the same keys that sign `beam_mcp`'s tags, each published on the maintainer's GitHub
account. Tags `v0.1.0` to `v1.0.2` are signed with an Ed25519 key; every tag from `v1.1.0` is
signed with one of two ECDSA P-384 keys, either of which may sign. Their fingerprints:

```text
24FE 4F05 E3E8 EC26 1462  A0C7 82A6 7035 D628 7F15   v0.1.0 to v1.0.2 (Ed25519)
EB19 574E 7D29 DA1C FF68  9BF0 E134 CB4A 761F 7132   from v1.1.0 (ECDSA P-384)
C771 A566 5D5C F034 B41C  088F 30B6 E419 A791 420A   from v1.1.0 (ECDSA P-384)
```

```sh
v=1.0.1
f=24FE4F05E3E8EC261462A0C782A67035D6287F15
g='EB19574E7D29DA1CFF689BF0E134CB4A761F7132|C771A5665D5CF034B41C088F30B6E419A791420A'
s=$(mktemp -d "$HOME/.release-check.XXXXXX") && cd "$s"
r="${s:?}/repo"
cd "${s:?}" && export GNUPGHOME="$s/gnupg" && mkdir -m 700 "$GNUPGHOME" \
  && curl -fsSL https://github.com/HackTuah.gpg | gpg --import
cd "${s:?}" && git init -q "$r" \
  && git -C "$r" fetch -q --no-tags https://github.com/ScriptKittyOS/beam_mcp_signer '+refs/tags/v*:refs/tags/v*'
release_commit() {
  case "$1" in 0.*|1.0.*) p=${f:?} ;; *) p=${g:?} ;; esac
  o=$(git -C "${r:?}" verify-tag --raw "v$1" 2>&1) \
    && [ "$(git -C "$r" cat-file tag "refs/tags/v$1" | sed -n 's/^tag //p' | head -1)" = "v$1" ] \
    && git -C "$r" show "refs/tags/v$1^{commit}:mix.exs" | grep -q '^ *app: :beam_mcp_signer,$' \
    && [ "$(printf '%s\n' "$o" | grep -c "^\[GNUPG:\] NEWSIG")" = 1 ] \
    && printf '%s\n' "$o" | grep -q "^\[GNUPG:\] GOODSIG " \
    && printf '%s\n' "$o" | grep -Eq "^\[GNUPG:\] VALIDSIG .* (${p})\$" \
    && git -C "$r" rev-parse --verify --quiet "refs/tags/v$1^{commit}"
}
c=$(release_commit "$v") && echo "v${v}: signed by its key above" || echo "v${v}: NOT VERIFIED"
```

The block first makes a directory of its own under your home directory, `$s`, and every block
on this page runs there: each starts by stepping into it, and every file a block writes is
made in it. The tag check reads a repository the block makes in `$s/repo` and fetches from the
project's URL, and no block reads, runs or writes anything in a directory you were in, or in a
clone you had; the release signature section says why that matters. When you have finished
with the page, `rm -rf "$HOME"/.release-check.*` removes every directory it made.

`release_commit` is the check, and the last line runs it for `$v`. It prints the commit the
tag names only when six things hold, and every later block on this page takes the commit
from it in the same command: no attestation is checked against a tag that did not pass,
against the tag of another version than the one the block names, or with no commit at all.
(A first cut of 1.0.2 set `c` with `git rev-parse` on a line of its own. When that failed,
`gh` was handed an empty `--source-digest`; and a block that set `v` again took the commit
of a tag nothing had checked.) The blocks below need this function, `s`, `r`, `f`, `g` and the
keyring in the same shell. The six. git's own status: it must have found
a signed tag and GnuPG must have passed it. The tag object's own `tag` line must be the name
asked for: a ref named `v1.0.2` can be pointed at the signed tag object of another release,
and the signature on that object is good. The commit the tag names must be this package's:
its `mix.exs` must say `app: :beam_mcp_signer`. The same key signs the tags of `beam_mcp`, under
the same names, and a ref here pointed at that repository's signed `v1.0.2` passed every
other line (measured before this one was added). There must be exactly one signature (`NEWSIG` is
printed once for each): with two, the lines below could come one from each. `GOODSIG` is
GnuPG's word that the signature is good and the key is neither expired nor revoked: for
those it prints `EXPKEYSIG` or `REVKEYSIG` in its place. `VALIDSIG` carries the fingerprint
of the primary key (its last field), which must be the one above for the tag's version: `f`
for `v0.1.0` to `v1.0.2`, either of `g` from `v1.1.0` (the `case` line picks; a version it
has no key for, with `f` or `g` empty, is refused). A tag of `v1.1.0` or later signed with the
Ed25519 key does not pass, so that key cannot sign a new release; nor does an old tag signed
with a P-384 key. `VALIDSIG` alone is not the
check: GnuPG prints that line beside `EXPKEYSIG` and `REVKEYSIG` too, so a tag signed by this
key after it had been revoked would pass a check that read only it (measured, GnuPG 2.4.4).
Until 1.0.2 the check was the last two lines alone, and both ways past them were measured:
the ref pointed at another release's tag, and a tag signed by a second key beside this one
revoked. The suite now runs this block on tags planted for each case. The
account may publish other keys, and your own keyring holds others; `git tag -v` says "Good
signature" for any key it knows, so it is not the check, and until 1.0.2 this page asked the
reader to compare the fingerprint by eye. The keyring is made in `$s`:
`unset GNUPGHOME` when you have finished with this page, and not before: the blocks below
read the key from it. (No block here carries a `#` comment: zsh allows comments in a shell that is typed into
only when its `INTERACTIVE_COMMENTS` option is set. The test suite runs the tag check under bash and
under sh on tags made for the test, with git and GnuPG as they are installed, and the blocks
that take a commit from it and check an attestation, under bash and under sh, with `gh`,
`curl`, `elixir` and the tag check planted; and the rebuild blocks, under bash and under sh,
with `mix` and the tag check planted and a release script in the checked commit. Each is
started in a planted clone of the kind a fork could carry, with a release script of its own
and a link under every name a block writes, and the test holds that nothing in it is read,
run or written. It runs none of them under zsh, and it does
not run the OpenSSL commands or the `statement` line further down.)

With the tag checked, hold the attestation to the commit that tag names. `--source-ref` holds
a name, and a name can be moved; the commit is what the signed tag object fixes:

```sh
cd "${s:?}" && curl -fsSLO "https://repo.hex.pm/tarballs/beam_mcp_signer-${v}.tar" \
  && c=$(release_commit "$v") && gh attestation verify "beam_mcp_signer-${v}.tar" --repo ScriptKittyOS/beam_mcp_signer \
       --signer-workflow ScriptKittyOS/beam_mcp_signer/.github/workflows/provenance.yml \
       --source-ref "refs/tags/v${v}" --source-digest "$c"
```

`--source-digest` needs GitHub CLI 2.68 or newer. The release workflow gives it on every
check it makes of its own attestations, from 1.0.2's tag on, and so does every check below
on this page: the release signature's and the SBOM's are held to `$c` as this one is (a first
cut of 1.0.2 gave it on this command alone, and an attestation made by a run on the same
ref name at another commit passed the others). A release this page says was
attested by a manual run on a branch has no attestation from its tag's commit: for those it
is the ref named for them, and no `--source-digest`.

The private key is held on the maintainer's own machine, not on GitHub or hex.pm. If it is
ever replaced, this page and the CHANGELOG say so in the same commit, with the new
fingerprint.

## The package bytes

hex.pm serves the package over HTTPS, and `mix` checks each download against the checksum in
`mix.lock`. To rebuild the tarball from a tag and compare:

```sh
cd "${s:?}" && c=$(release_commit "$v") \
  && git -C "$r" -c advice.detachedHead=false checkout -q --detach "$c" \
  && (cd "$r" && tools/release_tarball.sh "$c" "$s/rebuilt-${v}.tar")
```

It prints the tarball's sha256. The tree it builds and the script that builds it are the
commit the signed tag names, checked out in `$r`, the repository the tag block made: what
you had checked out anywhere is not read. (Until 1.1.0 this block ran
`tools/release_tarball.sh` as a clone had it, and then the tag's build code: in a fork, or on
another branch, a script nobody had checked built the tarball and printed its checksum.) The script builds from `git archive` of the tag (tracked files only, every file mode 644) so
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
v=0.5.0
cd "${s:?}" && c=$(release_commit "$v") \
  && git -C "$r" -c advice.detachedHead=false checkout -q --detach "$c" \
  && (cd "$r" && export MIX_HOME="$s/mix" && mix local.hex 2.5.1 --force \
       && RELEASE_HEX=2.5.1 tools/release_tarball.sh "$c" "$s/rebuilt-${v}.tar")
```

`mix local.hex` runs in `$r`, after the checkout, so the Elixir it installs for is the one
the release's `.tool-versions` names; and it installs into `$s/mix`, not into that Elixir's
own home. A version manager keeps one Hex for each Elixir, and without the `MIX_HOME` line
this block replaced the reader's Hex for that Elixir: the next rebuild of a current release
then refused to build, asking for the Hex it had before (measured, asdf, Elixir 1.18.4).

## Build provenance

From `0.2.1` each release's tarball carries a SLSA build-provenance attestation, made by
`.github/workflows/provenance.yml`: CI builds the tarball from the tag with the same script,
attests its digest (Sigstore-signed, in GitHub's attestation store), and checks that the
bytes hex.pm serves are the bytes it attested.

```sh
v=1.0.1
cd "${s:?}" && curl -fsSLO "https://repo.hex.pm/tarballs/beam_mcp_signer-${v}.tar" \
  && c=$(release_commit "$v") && gh attestation verify "beam_mcp_signer-${v}.tar" --repo ScriptKittyOS/beam_mcp_signer \
       --signer-workflow ScriptKittyOS/beam_mcp_signer/.github/workflows/provenance.yml \
       --source-ref "refs/tags/v${v}" --source-digest "$c"
```

`--signer-workflow` holds the attestation to this repository's provenance workflow,
`--source-ref` to the run on the release's own tag, and `--source-digest` to the commit the
signed tag names. The first names a file and no ref: the
workflow can be started by hand on any branch, and a run on a branch whose copy of the file
had been changed would attest whatever that copy built, under the same name. Until 1.0.2 this
page gave the command without it. Every release from `0.4.0` has an attestation made by its
tag's run (read back from GitHub's store on 2026-12-02). `0.2.1` and `0.3.0` were attested
after their release, by a manual run on `main` that built the tag's tree, so for those two
the ref is `refs/heads/main` and there is no `--source-digest`; `0.4.0` and `0.5.0` also carry some made by manual runs on
branches, which the command above does not accept.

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
w=1.0.2
t=https://github.com/ScriptKittyOS/beam_mcp/blob/main/docs/provenance.md#the-release-signature
signatures_checked() {
  i=0
  tool=$(mktemp -d "${s:?}/tool.XXXXXX") \
    && git -C "$r" archive "$k" tools/release_signature.exs tools/release_signature.lock release-keys | tar -x -C "$tool" \
    && [ -f "$tool/tools/release_signature.exs" ] || return 1
  while IFS= read -r bundle; do
    i=$((i + 1))
    printf '%s' "$bundle" | jq -r '.dsseEnvelope.payload' | base64 -d > "$s/signature-${i}.statement.json"
    (cd "$tool" && elixir tools/release_signature.exs verify "$s/beam_mcp_signer-${v}.tar" \
      "$s/signature-${i}.statement.json" --package beam_mcp_signer --version "${v}" --attested) < /dev/null || return 1
  done < "$s/signature.bundle.jsonl"
  [ "$i" -gt 0 ]
}
cd "${s:?}" && curl -fsSLO "https://repo.hex.pm/tarballs/beam_mcp_signer-${v}.tar" \
  && d=$(sha256sum "beam_mcp_signer-${v}.tar" | cut -d' ' -f1) \
  && gh api "repos/ScriptKittyOS/beam_mcp_signer/attestations/sha256:${d}?per_page=100" --jq '.attestations[].bundle | tojson' \
  | jq -c --arg t "$t" 'select(.dsseEnvelope.payload | @base64d | fromjson | .predicateType == $t)' \
  > signature.bundle.jsonl \
  && c=$(release_commit "$v") && k=$(release_commit "$w") \
  && gh attestation verify "beam_mcp_signer-${v}.tar" --repo ScriptKittyOS/beam_mcp_signer --bundle signature.bundle.jsonl \
       --predicate-type "$t" --signer-workflow ScriptKittyOS/beam_mcp_signer/.github/workflows/provenance.yml \
       --source-ref "refs/tags/v${v}" --source-digest "$c" \
  && signatures_checked \
  && echo "v${v}: ${i} release signature document(s) verified" || echo "v${v}: NOT VERIFIED"
```

Every document of that type attested to the tarball is checked, and each must print
`verified:`. The last line is the verdict, and it is `NOT VERIFIED` when the tag does not
pass, when the attestation check fails, when the tool refuses any one document, and when
there is no document to check. (A first cut left the loop with `break`, whose status is 0,
and asked for the first 30 attestations where the workflow asks for 100.)

The tool that does the checking, its lock and the keys in `release-keys/` are taken out of
the commit `$k`, into a directory made for it in `$s`, and run with that directory as the
current one. `$k` is the commit of the
release `$w`, and it comes from `release_commit` as `$c` does: a tag that names the version,
signed by its key above. What a clone of yours has checked out is not run, and the clone is
not where the tool runs either: Erlang looks for code in the current directory before its own
libraries, and run from a clone, the extracted tool loaded and ran a `crypto.beam` or a `json.beam` that lay
at the clone's root, before it had checked anything (a last review; measured, each of the
two, and neither when the tool runs from its own directory). So the block steps into the
tool's directory for each run and hands it the tarball and the document by their full
paths. The directory is under your home directory (`$s` is) and not under the temporary directory
that the machine's accounts share: a version manager such as asdf chooses the `elixir` it
runs from a `.tool-versions` file in the current directory or in any directory above it,
and with the tool's directory made under `/tmp`, a `.tool-versions` that another account
had written into `/tmp` chose the `elixir` that printed the verdict (a last review;
measured with asdf). That rests on your home directory being yours alone, which the block
does not check: where `$HOME` lies inside a directory that other accounts can write to (a
home under `/tmp` in a container, say), such a file is above the tool's directory again
(measured). The `elixir` a version manager runs there is the one your home directory
sets, not the one this repository's `.tool-versions` names; with none set, asdf runs
nothing and the verdict is `NOT VERIFIED` (measured, asdf 0.18.0). Every run of the block
that gets as far as the tool makes a new directory in `$s`, whatever its verdict, and
`rm -rf "$HOME"/.release-check.*` removes them with the rest. A clone can be on any branch, or
be a fork that carries this project's signed tags, and until 1.0.2 this block ran
`tools/release_signature.exs` and read `release-keys/` as the working tree had them: the tag
check and the attestation check passed on the genuine release, and then a script nobody had
checked printed the verdict (a review ran it so). `$w` is `1.0.2` or later because the tool
takes `--attested` from that release on (`--package` and `--version` it took before, as
options; from that release it requires them); it checks the
signatures of every release, the earlier ones included. `--attested` hands the tool the statement the attestation carries, as it was
signed, and the tool takes the signature document out of it. Until 1.0.2 this page took the
first bundle of the file, whichever `gh attestation verify` had passed, and had `jq
'.predicate'` take the document out: jq keeps the last of two equal keys and says nothing,
so the tool, which refuses a document that repeats a key, was handed one that no longer did.

Until 1.1.0 that care was taken for the tool and the keys of this block alone. The rebuild
ran `tools/release_tarball.sh` as the clone had it, and then the build code of the tag; and
every block wrote its files, under fixed names, into the clone it was run in, through any
link that lay there under one of those names (a review; measured, both). From 1.1.0 every
block runs in `$s`, which the first block made empty, and the tag check, the rebuild and
this block read the repository the tag block made in `$s/repo` from the project's URL. A
clone you have, on any branch, a fork, or a tree others have written to, is not read or
written, and its `.git/config`, which git obeys for every command run in it, is not read
either. The repository in `$s/repo` is trusted only as far as its tags pass the check: a tag
that does not pass gives no commit, and a block given no commit checks nothing.

`gh attestation verify` checks who attested the document: this repository's provenance workflow,
on the release's tag at the commit the signed tag names, through Sigstore. `0.5.0` was signed
after its release, by a manual run on `main`, so for that one version the ref is
`refs/heads/main` and there is no `--source-digest`. `tools/release_signature.exs
verify` checks the signatures under the project's own keys, independent of GitHub and Sigstore.
That second check is the one this section exists for, and it does not depend on which run
attested the document.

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
signature they rely on. The tool is this package's `1.0.2` from hex.pm, installed through
`tools/release_signature.lock` with each package's checksum. Any FIPS 204 or FIPS 186-5
implementation can do the same check. For example, OpenSSL 3.5 checks the ML-DSA-87 signature:

```sh
cd "${s:?}" && jq -j .predicate.statement signature-1.statement.json > statement.txt \
  && jq -r .predicate.signatures.mldsa87.signature signature-1.statement.json | base64 -d > mldsa87.sig \
  && openssl pkeyutl -verify -pubin -inkey "${tool:?}/release-keys/mldsa87-0b9dc2c7615418b6.pem" \
       -rawin -in statement.txt -sigfile mldsa87.sig
```

`$tool` is the directory the block above filled from the checked commit, so the key is that
commit's and not the working tree's; its SHA-256 is in the table above for a reader who
would rather compare it by hand.

That checks the signature over `statement.txt`, and says nothing yet about the tarball. Hold
the two together before relying on it:

```sh
(cd "${tool:?}" && elixir tools/release_signature.exs statement "${s:?}/beam_mcp_signer-${v}.tar" --against "$s/statement.txt")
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
before that commit still accepts the old key, which is why the advisory names it. So does a
copy of this page from before it: the block above reads the keys of the release it names as
`w`, not the newest ones. `w` on this page is the release the page ships with or a later one
(a test holds it there), so the page of the first release after the deletion no longer reads
the deleted key; read the page of the newest release.

### Revoked keys

A deleted key reaches a reader only with the next release. From `1.1.0` the tool also asks a
list, each time `verify` runs, and refuses a release that verified under a key the list
revokes. The list is `revocations.json` on the `release-key-revocations` branch of
`beam_mcp`'s repository, fetched over HTTPS from
`https://raw.githubusercontent.com/ScriptKittyOS/beam_mcp/release-key-revocations/revocations.json`.
One list serves both packages, since they share the keys. Every list ever published stays in
that branch's history, and a ruleset keeps the branch from being rewritten or deleted.

The list is a signature document like a release's, over these lines, each ending in a line
feed:

```text
beam_mcp release-key revocations v1
sequence 2
revoked sha256:<the revoked key's SubjectPublicKeyInfo SHA-256>
```

Both keys of one set sign it: the release keys above, or the standby pair below. The standby
pair signs nothing else, and `verify` does not read it for a release. A set cannot sign a list
that revokes one of its own keys; the tool refuses such a list, so a stolen key cannot clear
itself by revoking its partner.

| scheme | standby public key (in `release-keys/standby/`) | sha256 of its DER SubjectPublicKeyInfo |
|---|---|---|
| `mldsa87` | `mldsa87-74a4fa184245df93.pem` | `74a4fa184245df93bf7aa55432aca80f7abd59374e23fcd53a1d8676e46e5ecc` |
| `ecdsa_p384_sha384` | `ecdsa_p384_sha384-07663cdebbea508d.pem` | `07663cdebbea508dbc3137a566a50e072b8333ee1d50f965cfd1a4d5a5648215` |

What the tool does with the list:

- If the list cannot be fetched, or does not verify, the verdict is `NOT VERIFIED`. A missing
  list is never read as an empty one.
- The highest sequence number checked is kept in
  `${XDG_CACHE_HOME:-$HOME/.cache}/beam_mcp/revocations-sequence`. A list with a lower number
  is refused, so a server cannot hand an old list to a machine that has seen a newer one. A
  machine that has never checked a list takes the first one that verifies.
- `--revocations FILE` checks a list fetched some other way, with the same checks.
- `--offline` checks no list. The verdict line then ends `revocations not checked
  (--offline)`: the signatures verify, and nothing says their keys are still trusted.
- Otherwise the verdict line ends `revocation list N`, naming the list it was held to.

## Software bill of materials

From `0.5.0` each release's tarball also carries a CycloneDX 1.6 SBOM of its runtime
dependencies, attested over the same digest by the same workflow (`tools/sbom.sh`, the EEF's
`mix_sbom` pinned by version and sha256, run on the tag's tree outside `mix.exs`). Fetch it,
verify each bundle by itself until one passes, and take the document out of that bundle:

```sh
v=1.0.1
cd "${s:?}" && curl -fsSLO "https://repo.hex.pm/tarballs/beam_mcp_signer-${v}.tar" \
  && c=$(release_commit "$v") \
  && d=$(sha256sum "beam_mcp_signer-${v}.tar" | cut -d' ' -f1) \
  && gh attestation download "beam_mcp_signer-${v}.tar" --repo ScriptKittyOS/beam_mcp_signer \
       --predicate-type https://cyclonedx.org/bom \
  && rm -f sbom.bundle.jsonl \
  && while IFS= read -r bundle; do printf '%s\n' "$bundle" > sbom.bundle.jsonl; \
       gh attestation verify "beam_mcp_signer-${v}.tar" --repo ScriptKittyOS/beam_mcp_signer --bundle sbom.bundle.jsonl \
         --signer-workflow ScriptKittyOS/beam_mcp_signer/.github/workflows/provenance.yml \
         --source-ref "refs/tags/v${v}" --source-digest "$c" --predicate-type https://cyclonedx.org/bom \
         < /dev/null > /dev/null 2>&1 && break; rm -f sbom.bundle.jsonl; done < "sha256:${d}.jsonl" \
  && [ -f sbom.bundle.jsonl ] \
  && jq -r '.dsseEnvelope.payload' sbom.bundle.jsonl | base64 -d | jq '.predicate' > "beam_mcp_signer-${v}.cdx.json" \
  && echo "v${v}: the SBOM is in beam_mcp_signer-${v}.cdx.json" || echo "v${v}: NOT VERIFIED, no SBOM to read"
```

The block is one chain, and a step that fails ends it: the document is written out only
from a bundle that verified, at the commit of a tag that passed. (A first cut ran the lines
one after another, and wrote the document out whether or not the check before it had
passed.) `gh attestation download` writes `sha256:<digest>.jsonl`, every SBOM attestation
stored for the digest, newest first, and a release can carry some made by manual runs of
the workflow, which these checks do not accept (0.5.0 does). So each bundle is verified by
itself, in turn, and the first that verifies is the one read; a bundle that does not verify
is removed before the next is tried, so the file is there after the loop only if one
passed. (A first cut of 1.0.2 read the
first line alone, and answered NOT VERIFIED for 0.5.0, measured.) Until 1.0.2 this
page verified that some attestation passed and then downloaded all of them: `0.4.0` and
`0.5.0` carry attestations made by manual runs on branches, and a reader who opened the
downloaded file could read a document no check had covered. The release workflow runs the
download, the check of each bundle and the extraction on every tag.

The document is not byte-reproducible (CycloneDX gives each one a fresh serial number and a
timestamp); the attestation over the tarball's digest is what binds it.
