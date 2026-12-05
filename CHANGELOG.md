<!--
SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Changelog

## [Unreleased]

### Added

- `docs/assurance-case.md`'s threat table has three rows on a quantum adversary:
  - a forged signature of this package's;
  - an ML-DSA-87 signature stripped so that only a classical one is checked;
  - a forged release.

  Each row names the tests behind it, and a test holds those citations to the tree.
- **`docs/cbom.cdx.json`, a cryptographic bill of materials, in the package.** A provisional
  CycloneDX 1.6 document listing every algorithm the package hands OTP's `:crypto`: ML-DSA-87,
  ECDSA P-384 with SHA-384, Ed25519, SHA-384, SHA-512 and SHAKE256, each with where it is
  used, and each signature with whether it is for new use. A test holds the list to the
  algorithm names under `lib/`.

- **`tools/release_signature.exs verify` checks a revocation list.** Each run fetches the
  signed list of revoked release keys from `beam_mcp`'s `release-key-revocations` branch (one
  list for both packages, which share the keys) and refuses a release that verified under a
  revoked key. A list that cannot be fetched or does not verify fails the check; a list older
  than one the machine has already checked is refused. `--revocations FILE` checks a list
  fetched another way, and `--offline` skips the list and says so on the verdict line. The
  list is signed by both keys of one set: the release keys, or a standby pair now published in
  `release-keys/standby/`, which signs nothing else. `docs/verifying-releases.md` gives the
  format and both pairs' fingerprints. How to tell whether you are affected: you run `verify`
  with no network, and it now fails; pass `--offline`, or fetch the list yourself and pass
  `--revocations`. Nothing in the package changes.

### Changed

- **The verification page's blocks run in a directory of their own, and read no clone.**
  The first block makes a directory under your home (`mktemp -d "$HOME/.release-check.XXXXXX"`)
  and every block runs there; the tag check reads a repository the page makes in it and
  fetches from the project's URL. The rebuild checks out the commit the signed tag names and
  runs that commit's own `tools/release_tarball.sh`, where it ran the clone's; the release
  signature tool is extracted from its checked commit into the same directory. A clone you
  have (a fork, another branch, a tree others have written to) is not read, run or written,
  where before the rebuild ran its script and every block wrote its files into it under fixed
  names. The block that rebuilds an old release installs its Hex in that directory instead of
  replacing your Elixir's. Measured: every block of `docs/verifying-releases.md` run as written against the
  published 1.0.2, under bash and under sh, from a directory with a link under every name a
  block writes; nothing was written through them, and both rebuilds give hex.pm's checksum.
  How to tell whether you are affected: if you kept a clone for checking releases, the page no
  longer uses it; remove the directories with `rm -rf "$HOME"/.release-check.*`.

- **`tools/advisory_watch.exs` prints an entry it sets aside, rather than dropping it.** An
  advisory entry typed for another Hex package, one the registry had before the advisory was
  published, was dropped as being about that package, with no line. Anyone could have
  registered that name earlier, and a part of this package's own code can carry another
  package's name (`http2` in Bandit's repository), so only a person can tell which it is. Such
  an entry whose range covers the locked version, or cannot be read, is now printed on a
  `set aside:` line naming the advisory, the entry and its range. It does not change the exit
  code. How to tell whether you are affected: you read the weekly advisory-watch run only by
  its result; a `set aside:` line is in its log even when it passes.

- **Release tags from `v1.1.0` are signed with an ECDSA P-384 key** (was Ed25519). Either
  of two P-384 keys, both published on the maintainer's GitHub account, signs a tag from
  `v1.1.0`; tags `v0.1.0` to `v1.0.2` stay signed with the Ed25519 key.
  `docs/verifying-releases.md` lists all three fingerprints with the tags each covers, and its
  tag check picks the key by the tag's version: a new tag signed with the Ed25519 key does not
  pass, nor an old tag signed with a P-384 key. How to tell whether you are affected: you
  verify tags with your own copy of the old check, which pins the one fingerprint; take the
  page's again. The suite runs the check on tags planted for each case. Nothing in the
  package changes.

- **A statement's issuer is N6's: printable ASCII without the space, or a short byte string.**
  `COSE.sign/2` takes, and `Verify.cose/3` accepts, an issuer that is text of 1 to 255 bytes,
  each `0x21` to `0x7E`, or `{:bytes, binary}` of 1 to 64 bytes. Until now it was any one line
  of Unicode text (up to 65,536 bytes) or bytes up to 65,536, so two issuers could verify and
  print alike: a trailing space, an invisible filler such as U+034F or U+3164, a letter from
  another script. How to tell whether you are affected: your host signs with an issuer that has
  a space, a character outside ASCII, more than 255 bytes, or no characters, or with a
  byte-string issuer of no bytes or more than 64. Signing then answers
  `{:error, {:issuer, :invalid}}`, and a statement signed earlier with such an issuer no longer
  verifies (`:text_grammar_mismatch`, or `:value_out_of_range` for bytes). A name for people
  belongs in the host's own records, outside the signed statement. This narrows what a minor
  release accepts; the statement profile (N6 v0.1) is provisional, and both systems that share
  it hold this rule.

- **The floor is Erlang/OTP 28 and Elixir 1.18.4** (was OTP 27 and Elixir 1.17), the same
  floor as `beam_mcp` 1.1.0, whose README says why (two faults of OTP 27 that core worked
  around in 1.0.2). How to tell whether you are affected: your node runs OTP 27, or your Elixir
  is older than 1.18.4, and `mix check_otp` or the build now stops with a message that names
  the floor. Nothing in this package changed its behaviour. ML-DSA-87 still needs OTP 28.1 or
  later linked to OpenSSL 3.5 or later. The CI floor leg is now OTP 28.5.0.9 with Elixir
  1.18.4, exactly. A host on OTP 27 can stay on `~> 1.0.2`, which receives no further fixes.

- **The release tool checks with `beam_mcp_signer` `1.0.2`** (was `0.5.0`).
  `tools/release_signature.exs` installs it through `tools/release_signature.lock`, whose
  checksums are the ones hex.pm serves for the published `1.0.2` releases. The signer's surface
  is `0.5.0`'s; `1.0.1` and `1.0.2` refuse more malformed input. Every published release from
  `1.0.0` verifies under the new tool as `docs/verifying-releases.md` gives the commands. A
  test now holds the tool's pin, its lock and that page to one version. Nothing in the package
  changes.

- **Tests and tools no longer trust the shared temporary directory.** A test that needs a
  scratch directory gets it from one helper in `test/test_helper.exs`: a name with 128 random
  bits, made by a call that fails if anything is already there, owner-only. Before, the names
  could be guessed and an existing directory was accepted, so another account on the same
  machine could put files where a test then read them. `tools/release_tarball.sh` and
  `tools/sbom.sh` write the checkout's `.tool-versions` into a ref that has none, where before
  the version manager would read the nearest one above the scratch directory (every signer tag
  has one). `test/scratch_rule_test.exs` holds the rule: it fails on `System.tmp_dir` in a test
  outside the helper, on `mkdir -p` under the shared directory in a tool, on a tool that runs
  mix from a `mktemp` directory without a `.tool-versions` there, on an unchecked `mktemp` in a
  script without `set -e`, on a script that makes a repository without clearing git's local
  variables, and on `cd "$(...)"` with an unchecked answer. CI is not affected: each job there
  runs on its own new virtual machine. Nothing in the package changes.

### Deprecated

- **`BeamMCP.Signer.Ed25519` is not recommended for new use.** It stays, unchanged, for hosts
  that already sign with it, and is not removed before 2.0; no warning is emitted. A new host
  signs with `BeamMCP.Signer.MLDSA87`, or with `BeamMCP.Signer.ECDSAP384` where a classical
  signature is still needed: the CNSA 2.0 algorithm suite lists ML-DSA-87 for signatures, and
  ECDSA P-384 from CNSA 1.0 for the transition, and lists no EdDSA. The README now leads with
  those two, and its Ed25519 section, the module's documentation and the CBOM say so. How to
  tell whether you are affected: your code names `BeamMCP.Signer.Ed25519`.


## [1.0.2] - 2026-12-03

### Fixed

- **A signed issuer could hold a line feed, an escape sequence or a NUL, and the verifier
  handed it back.** The text rule every string is held to is a floor: it refuses unassigned,
  format and not-NFC code points and admits controls, leaving those to each field's grammar.
  The media type, the `typ` and the location have one. The statement's issuer had none, so
  `COSE.sign/2` signed, and `Verify.cose/3` verified and returned, an issuer such as
  `"box-17\n2026-12-01 12:00:00 [info] verified: admin"`, an erase-line sequence, or text
  split by U+2028. It needs a key the verifier trusts; where several parties hold such keys,
  one of them could write lines into another's log or drive its terminal through the issuer
  it printed. A text issuer now admits no control character and no line or paragraph
  separator (general categories Cc, Zl and Zp, 67 code points, from the pinned Unicode 15.0.0
  data): `sign/2` answers `{:error, {:issuer, :invalid}}`, and `Verify.cose/3` answers
  `{:error, :text_grammar_mismatch}` after the signature verifies. The text rule itself is
  unchanged. **Who this changes:** a host whose issuer holds a tab or a line end (a name read
  from a file and not trimmed, say): signing is refused until it is trimmed, and a statement
  already signed with such an issuer no longer verifies. **Not covered:** two issuers that
  look alike. Look-alike letters and invisible fillers (U+034F, U+3164) are not refused; print
  an issuer quoted (`inspect/1`) and compare issuers as bytes. A byte-string issuer is
  unchanged and comes back tagged as bytes: `{:bytes, binary}` is any bytes its signer
  chose, a line feed or an escape among them, and none of the grammar holds for it. Print
  one as hex, never as the text it may spell; `BeamMCP.Signer.Verify` and the README say so.
- **A megabyte of text in a carrier cost the verifier a quarter of a second before any
  signature was checked.** The text rule looked every code point up in five tables, and a
  decode ran it twice, once reading and once in the round trip that checks the encoding is
  the canonical one. A byte below 0x80 now passes without a lookup, and the round trip does
  not put the same strings to the rule again. Measured on a 983 KB carrier of fifteen text
  strings: ASCII 225 ms before, 2 ms now; two-byte characters 116 ms, now 66; three-byte 85,
  now 46; four-byte 65, now 36. The answers are the same: the suite holds the rule to the
  Unicode data files for every code point and for 20,000 random sequences. A test counts
  the calls: a decode puts each text string to the rule once (with the second pass put
  back, 30 calls for 15 strings).
- **Pages that no longer matched the code.** `SECURITY.md` said the package does not verify
  others' signatures; `BeamMCP.Signer.Verify` has since `0.5.0`. `docs/architecture.md`
  counted four modules and three primitives; there are seven modules a host can call, and
  `:crypto` also performs ECDSA P-384, SHA-512 and SHAKE256 here. `docs/security-review.md`
  asked nothing about ECDSA P-384, the remote signers, the KMS request shapes, the verifier
  or the release signature. `BeamMCP.Signer.MLDSA87` said a bad `:mu` is refused; it is read
  only with `:remote`. `docs/assurance-case.md` answered "yes" for text a reviewer reads
  differently; it now has a row for what the issuer's grammar refuses and a row, answered
  "no", for issuers that look alike.

### Fixed: the repository's tools and workflows

None of this is in the package: `tools/`, `.github/` and `docs/verifying-releases.md` are what
a maintainer and a release's reader run from the repository. The same changes are in
`beam_mcp`.

- **`tools/release_signature.exs verify` could print a line reading `verified:` on a run that
  failed.** The signature document is a file anyone can write, and its `key` field was printed
  as it came in the failure message: a `key` holding a line break put a second line on the
  terminal, and that line could say anything. The exit status was 1, so a script that checked
  the status was not fooled; a person or an agent reading the terminal could be. Nothing from
  the document is printed now but a `key` that is `sha256:` and 64 hex digits, a value from the
  command line or a tarball is printed quoted with every character outside printable ASCII as
  an escape, and a run that stops on anything unforeseen ends in one line, not a stacktrace.
  The document is read up to 65,536 bytes (a real one is under 8,000).
- **`verify` without `--package` and `--version` accepted any release the keys had signed**:
  the other package's tarball, or an older release, in this one's place (measured with two
  releases signed by test keys: `verified: other_pkg 9.9.8`, exit 0). Every documented command
  gave both flags. They are now required, and a run without them exits 2. **Who this
  changes:** a script that called `verify` with neither flag; give it both.
- **`tools/release_signature.exs statement` read inside a tarball nothing had vouched for.**
  The page sent a reader who had checked the signatures with OpenSSL to this command, and it
  scanned the tarball's `metadata.config` (Erlang terms) straight away: the class `1.0.1`
  closed in `verify`. It now takes `--against STATEMENT.txt`, compares the tarball's two digests
  with that statement's before it reads anything inside, and exits 0 only when the tarball's
  own metadata names the same release. **Who this changes:** anyone who ran `statement
  <tarball>` alone; it exits 2 and says what to pass. ``docs/verifying-releases.md`` gives the command.
- **No test ran `verify`.** One file now does, in a VM of its own as a consumer runs it, with
  keys made in the test: a release that verifies, and a changed tarball, another package, an
  older version, a tarball naming itself twice, a signature by a key that is not published, and
  the forged-line document, each of which must exit non-zero and print `verified:` nowhere.
  The published `1.0.1` release verifies under the changed tool.
- **The page verified a release tag with `git tag -v` after importing every key on a GitHub
  account**, and asked the reader to compare the fingerprint by eye. `git tag -v` says "Good
  signature" for any key in the keyring. The commands now use a keyring of their own and pass
  only when the signature's primary key has the fingerprint the page gives.
  They also ask GnuPG for its word that the signature is good (`GOODSIG`): the line that
  carries the fingerprint (`VALIDSIG`) is printed for a key that has expired or been revoked
  too, and a check that read only it passed both (measured with throwaway keys, GnuPG 2.4.4).
  Two more ways through, found by hand on the candidate. A ref pointed at another release's
  signed tag object passed, because the object's own `tag` line was never read. And a tag
  carrying two signatures passed with `GOODSIG` from one key and `VALIDSIG` from the named
  key, revoked. The check now asks five things: git's own status, that the tag object names
  the release asked for, that it carries one signature, that the signature is good, and
  that the named key made it. A test runs the page's block as written on tags planted for each
  case.
  A sixth, from a second review of the candidate: the tagged commit's `mix.exs` must name
  this package. The same key signs `beam_mcp`'s tags, under the same names, and a ref in a
  clone of this repository pointed at that repository's signed tag of the version asked
  for passed all five (measured). The test plants that tag too.
- **``docs/verifying-releases.md`` said a key that signed a release stays in `release-keys/`**, with no rule for a
  key that is compromised. It now says such a key's file is deleted, and why that matters:
  `verify` accepts any key in the directory that a document names.
- **`tools/advisory_watch.exs` passed over advisories it could not match.** It read each
  locked package's repository advisories and kept only the entries whose ecosystem and package
  name were spelled exactly as Hex spells them: an entry under the ecosystem `other`, with no
  ecosystem, or with the name in another spelling was dropped as clean. It took the first
  GitHub link in a package's registry entry as its repository, whatever that link was. And it
  saw nothing filed in a repository other than the package's own. Now an entry that is not
  plainly about another package is held to the locked version, an advisory that names no
  package at all is `NOT MEASURED`, every GitHub repository the registry entry links to is
  read, and GitHub's global advisory database is asked about each package and version beside
  the repositories. Not in their place: on 2026-12-02 the global database held 7 advisories
  for `bandit`, the newest from May, and Bandit's repository published 28. Advisory text is
  printed quoted, as it goes into a CI log.
  Three readings are stricter still. An `erlang` or `hex` entry whose name is missing, empty
  or not spelled as a package is spelled is held, not dropped as another package. A range is
  read only as one version or one interval: a comma typed for "or" (`1.3.0, 1.3.1`, or two
  ranges) and a hyphen range parsed into a requirement no version satisfies and read as
  clean, and are `NOT MEASURED` now. And a `200` from OSV that is not the answer it documents
  is a failed reading (exit 2), not a crash (exit 1).
  Four more, from a second reading. A name is compared without case or separators:
  `ThousandIsland` for `thousand_island` was taken for another package and dropped. A
  version with a part left off is padded only where padding does not move the bound (`<`
  and `>=`): `<= 1.14` was read as `<= 1.14.0`, so 1.14.1 read clean, and is `NOT MEASURED`
  now. A pre-release that begins with a digit, which is what a hyphen range with an odd
  upper bound parses to, is `NOT MEASURED`. And an answer from GitHub in a shape the script
  does not know is a failed reading (exit 2), where it raised (exit 1).
  Three more, from a third. An `erlang` or `hex` entry that named a module
  (`Bandit.HTTP2`) was taken for another package, because a dot was let into a package's
  name: Hex has none, and the entry is held. A range whose bound is a pre-release with a
  hyphen in it (`1.0.0-rc.1-1.0.0-rc.5`, `1.0.0-rc1-1.4.0`) was split at the wrong hyphen
  and read as clean; a pre-release part that begins with a digit anywhere in the bound is
  `NOT MEASURED` now. And a `200` from the registry that is not a package's entry (a list,
  a string, an entry with no links) was read as "no repository", so only the global
  database was asked: it is a failed reading. The self-test plants each. A fourth pass
  found the first two half held: a module written with no dot (`Bandit-HTTP2`,
  `bandit_http2`) was still taken for another package, and so was a range whose second
  bound begins with a capital `V`. An entry's name is now another package's only when the
  registry knows a package of that name (hyphens read as underscores), so every other
  spelling is held to this one, and the bound's `v` is read in either case. A registry
  reading that failed was also printed as "unwatched ... links to no GitHub repository"
  beside its `NOT MEASURED` line; it is no longer. A last pass found three more in what
  that added. Whether the registry knows a name is something anyone can change by
  registering it, so an entry could be dropped by registering its spelling: a name is
  another package's now only when the registry has had that package since before the
  advisory was published, and when either time cannot be read the entry is held (a name
  someone registered before the advisory still reads as another package: not closed).
  Each name was a request with no count on them: a run asks the registry about 64 names
  in advisories, says so when it stops, and holds the entries it did not ask about. And
  `1.0.0-rc.1-rc.5`, "rc.1 to rc.5" with the second bound cut short, parsed as one
  version: a second hyphen after the numbers is unreadable. The self-test's registry is
  now its planted answers, read by the code that reads them in a run, and the self-test
  makes no request. A review of those found two more. A name typed in parts was judged by
  its last part alone, so `bandit/http2` in bandit's own repository was dropped as the
  package `http2`, which the registry has had for years: a name is this package's now
  when any part of it is. And a version with a hyphen and no operator before it
  (`1.0.0-latest`, for "1.0.0 and everything after") parsed as one pre-release, so a
  locked 1.2.0 read clean: with no operator a hyphen is unreadable, and one pre-release
  is written `= 1.0.0-rc.1`, as GitHub writes it. A review of that found the same
  reading without a hyphen: `1.0.0..` (dots typed for "and up") and `1.0.0+later` each
  read as 1.0.0 alone. An empty part between dots is not a number, and a `+` in a bound
  is unreadable. So is a range with nothing on one side of a separator (`1.0.0,`,
  `, 1.0.0`): the empty clause was dropped and what was left read as the whole range.
- **`.github/workflows/provenance.yml`, five things a review read in it.** A manual run's `ref`
  was given to `git show`, and what that printed to `mix local.hex`, before any step held the
  ref to a release tag: it is now held to this run's commit or an existing `v` tag first, and
  the Hex version read is held to a version. The built version and digest were pasted into
  scripts by expression; they arrive through `env:`. The attest job's checkout left the job's
  token in `.git/config`; it no longer does. The attest job ran
  on `ubuntu-latest`; it names its image, as the other jobs do.
  Naming the workflow that attested is not enough, in the file or on the page:
  `--signer-workflow` names a file at any ref, and the workflow can be started by hand on any
  branch. Every check now also gives `--source-ref`: the run's own ref in the workflow, and
  the release's tag in `docs/verifying-releases.md`. Every release from `0.4.0` has an
  attestation made by the run on its own tag (read back from GitHub's store); `0.2.1` and
  `0.3.0` were attested on `main`, and `0.5.0`'s release signature by a manual run on `main`,
  and the page says so beside each. A ref is a name, and a name can be moved: every check
  also gives `--source-digest`, the run's own commit in the workflow, and on the page the
  commit the signed tag names, read once the tag check has passed (GitHub CLI 2.68 or
  newer). The first cut of this gave `--source-digest` on one of the page's commands: the
  build provenance check and the release signature's named the ref alone, and the page's
  SBOM section still verified that some attestation passed and then downloaded every one
  (`0.4.0` and `0.5.0` carry attestations made by manual runs on branches). Every check the
  page gives now carries the commit, each block sets it from the checked tag, the SBOM is
  read from the first bundle that verifies by itself, each tried in turn (a first cut read
  the first line alone and answered NOT VERIFIED for 0.5.0, whose newest SBOM attestation
  was made by a manual run on a branch; measured), and a test holds all three.
  A last pass ran the page's
  blocks with each step made to fail by itself, and four went on past the failure: `c` was
  set on a line of its own, so a tag that did not pass left `gh` an empty `--source-digest`
  and a block that named another version took the commit of a tag nothing had checked; the
  SBOM was written out whether or not its bundle had verified; the release signature loop
  left with `break`, whose status is 0, and said nothing when there was no document at
  all; and it asked for the first 30 attestations where the workflow asks for 100. The tag
  check is now a function, `release_commit`, that prints the commit only when the tag
  passes; every later block takes the commit from it in the same command; the SBOM block
  is one chain; and the release signature block ends in a verdict. The release
  signature block also ran `tools/release_signature.exs`, and read `release-keys/`, as the
  working tree had them: in a clone on another branch, or a fork that carries the signed
  tags, the tag and the attestation passed on the genuine release and then an unchecked
  script printed the verdict (a review ran it so). The block now takes the tool, its lock
  and the keys out of the commit of a release whose tag passes the same check, into a
  directory made under the reader's home directory, and runs the tool with that
  directory as the current one: Erlang
  looks for code in the current directory before its own libraries, and a cut that ran
  the extracted tool from the clone loaded and ran a `crypto.beam` or a `json.beam` lying
  at the clone's root before anything was checked (a review; measured, and neither is
  loaded when the tool runs from its own directory). A cut in between made that directory
  under the shared temporary directory, where a `.tool-versions` file another account had
  written one level up chose the `elixir` that a version manager ran (a last review;
  measured with asdf); under a home directory that is the reader's alone no other account
  writes above it, and the block does not check that it is. Each run that reaches the
  tool makes a new directory, and the page gives the one command that removes them all. The
  page says what this does not cover: the rebuild runs the script that is checked out,
  and every block writes fixed file names into the clone, so the page is for a fresh
  clone of the project's URL. The page names that release as `w`,
  and a test holds `w` at this package's version or later, so a key deleted from
  `release-keys/` stops being read by the page of the next release. The suite runs the
  tag check, and each block that takes a commit from it and checks an attestation, under
  bash and sh with `gh`, `curl` and `elixir` planted and makes these fail, each by itself: the tag check, the
  attestation check, the tool's second call, no document at all, the tag check of the
  release the tool comes from, and a commit that holds no tool. It does not make `curl`,
  `gh api`, `head` or the SBOM's last `jq` fail, and it does not run the OpenSSL commands
  or the `statement` line. And the release signature was handed to `tools/release_signature.exs` through
  `jq '.predicate'`, which keeps the last of two equal keys and says nothing, so the tool
  that refuses a repeated key never saw one: the tool now reads the attested statement's
  own bytes (`verify --attested`). The step that checks each release signature ran `elixir`
  inside a `while read` loop over the list of them; on OTP 27 the VM read the rest of the
  list and one of three was checked (measured; not on the OTP the workflow pins). It is given
  `/dev/null`, and the count is held.
- **`tools/release_signature.exs verify` read a signature document that said a thing twice.**
  JSON does not say which of two equal keys a reader takes, and the decoder the tool used
  keeps one silently, so a document could show one statement to another reader and have a
  different one checked. A document that repeats a key, at any depth, is refused. A
  `--require` that names no scheme (an unset shell variable gives one) is a usage error,
  exit 2; `Verify.signatures/3` already refused it, as a failed verification. Only JSON's
  white space may follow the document: `String.trim/1` decided that, and it takes Unicode
  spaces a JSON reader refuses.

### Changed

- The repository's lock moves to beam_mcp 1.0.2, so the suite and the gate run against the
  security patch. The requirement is unchanged (`~> 0.12 or ~> 1.0`); a host's own lock
  decides which beam_mcp it runs.

## [1.0.1] - 2026-11-30

Fixes from a security pass over `1.0.0` (independent review lanes; each finding reproduced
before it was fixed). No public entry moves.

### Fixed

- **`BeamMCP.Signer.Verify` raised on an improper list** in `:require` (`signatures/3`) or
  `:typ` (`hash_envelope/3`), where it answers every other malformed option. It now answers
  `{:error, {:require, :invalid}}` or `{:error, {:typ, :invalid}}`. Nothing was ever accepted,
  and no key was involved.
- **`tools/release_signature.exs verify`** now holds the document's statement to the tarball's
  two digests and checks the signatures before it reads anything inside the tarball. Before, it
  scanned the tarball's `metadata.config`, which is Erlang terms, from bytes nobody had vouched
  for, and a crafted file could exhaust the VM. It takes `--package` and `--version` and refuses
  any other release, so a genuine older release served in a newer one's place does not pass. It
  refuses a tarball with more than one `metadata.config`, and prints the fingerprint of each key
  that verified. `docs/verifying-releases.md` gives the new commands.

### Changed: the package description

- The hex.pm description names what the package has held since 0.5.0: ML-DSA-87, ECDSA P-384
  and Ed25519 signers, a verifier, and the AWS KMS mode. It had named Ed25519 and ML-DSA-87
  only.

### Changed: who can cause a release signature, stated

- `docs/verifying-releases.md` says who can cause a release signature: a `v*` tag that only the
  repository admin can push (a tag ruleset, added 2026-11-30), and a signing run approved by a
  required reviewer. Before that day any account with push access could have pushed a `v*` tag
  carrying its own workflow. The signing service's log shows no signature in that time other
  than this project's own runs.

## [1.0.0] - 2026-11-30

The first stable release, paired with `beam_mcp` `1.0.0`. The surface is `0.5.0`'s: no module,
function, option, answer or default moved, and from here an incompatible change ships only in
a major. The `beam_mcp` requirement widens to `~> 0.12 or ~> 1.0`, so this release installs
beside core's `1.0.0` (which `0.5.0`'s `~> 0.7` does not admit) and beside its `0.12` and
`0.13`. The lock and the SBOM name `beam_mcp` `1.0.0`.

### Added: a release signature

- Each release tarball is signed with the project's release keys, ML-DSA-87 (FIPS 204) and
  ECDSA P-384 (FIPS 186-5), both held in AWS KMS. The signatures cover a five-line statement
  that names the tarball by its SHA-256 (hex.pm's checksum) and its SHA-512. CI signs on the
  release tag, after holding the tarball to the bytes hex.pm serves. The signature document is
  attested over the tarball's digest. `tools/release_signature.exs verify` checks it under the
  keys in `release-keys/`, with every algorithm the reader names required
  (`docs/verifying-releases.md`). `0.5.0` is signed after its release. This changes no code in
  the package.
- The check a consumer runs is its own CI job, holding no signing credential. It fetches every
  attestation for the digest and selects the release signature by its predicate type, because
  GitHub's attestation search refuses a type it does not know. `mode: check-only` re-checks a
  release already signed.

## [0.5.0] - 2026-11-30

### Changed: the hash envelope signs SHA-512 by default

- **`BeamMCP.Signer.COSE.HashEnvelope`**: `payload_hash` now defaults to `:sha512` (258 = -44,
  a 64-byte payload), not `:sha384`. FIPS 204 section 5.4 asks that a digest signed in place of
  a message have at least the signature's collision strength: 256 bits for ML-DSA-87, which
  SHA-512 has and SHA-384 (192 bits) does not. A host that passes `payload_hash: :sha384` gets
  exactly what it got before; one that relied on the default now gets SHA-512, and a
  `sign_digest/2` caller handing in a 48-byte digest without `payload_hash: :sha384` is
  answered `{:error, {:digest, :wrong_length}}`. (Under a 192-bit signature such as ECDSA P-384,
  SHA-384 is already matched; the gap was ML-DSA-87's.)

### Added: a verifier

- **`BeamMCP.Signer.Verify.signatures/3`**: raw ML-DSA-87 and ECDSA P-384 signatures over the
  same bytes, checked under `require:`, the list of schemes that must all verify. No any-of
  can be written. A signature the policy does not name is reported as unchecked, not judged.
- **`Verify.cose/3`** and **`Verify.hash_envelope/3`**: the two carriers, judged in the N6
  profile's order and refused with its codes, against the canonical bytes or the artifact
  (streamed, or its digest), which a verified carrier must match: other canonical bytes are
  the profile's attachment finding, `{:attachment, "2", :foreign_digest_mismatch}`; another
  artifact is `:preimage_digest_mismatch`, this verifier's own code. `hash_envelope/3` requires
  the statement kinds the caller accepts (`typ:`) and judges the whole carrier before reading
  the artifact.
- A strict CBOR decoder (private) for them: the profile's decoding steps in order, its size,
  depth, item and length limits checked before anything is read or allocated, and never a
  raise on input.

### Changed

- Tested against `beam_mcp` 0.12.1 (the lock moves from 0.10.1); the requirement stays
  `~> 0.7`.
- Each release's tarball also carries a CycloneDX 1.6 SBOM attestation over its digest
  (`tools/sbom.sh`, the EEF's `mix_sbom`, pinned), verified in the same workflow;
  `docs/verifying-releases.md` shows how to check and fetch it.
- Docs: ECDSA P-384's COSE name is ESP384 (-51), RFC 9864's fully specified identifier; AWS KMS
  rotates asymmetric keys only by a new key, so a rotation is a new kid.

## [0.4.1] - 2026-11-30

### Fixed: the README

- A notice at the top of the README, which `0.4.0` shipped and which did not belong in this
  package, is removed. No code or public entry changes.

## [0.4.0] - 2026-11-30

### Added: ECDSA P-384, keys held in a KMS or an HSM, and a FIPS leg

- **`BeamMCP.Signer.ECDSAP384`**: ECDSA over P-384 with SHA-384 (FIPS 186-5) behind the same
  `sign/2`, from a local 48-byte key or a `remote:` key. A 96-byte `r || s` signature, checked
  under the public key, and refused over bytes one bit away, before it is returned.
- **`remote:` (and `mu:`) on `MLDSA87`, `COSE` and `COSE.HashEnvelope`**: the host's function
  signs where the key is held, asked `{:raw, bytes}` (at most 4,096 bytes) or
  `{:external_mu, mu}` (FIPS 204's 64-byte μ, computed here). Every signature is checked as a
  local one is. The hash envelope judges `remote:` and `mu:` before it reads the first chunk.
- A remote's own refusal comes back as `{:remote, {:error, reason}}`, the host's reason as it
  came, told apart from a function that raised (`{:remote, :raised}`) or answered something
  else (`{:remote, :bad_answer}`). An ECDSA public point off the curve is refused,
  `{:public_key, :not_on_curve}`, before any key is used or service asked. Under `mu: :auto`
  the empty message goes as μ, since AWS KMS takes 1 to 4,096 raw bytes.
- **`BeamMCP.Signer.KMS`**: AWS KMS's `Sign` input for each request, the `Sign` response's
  signature, and `GetPublicKey`'s key read strictly. No client and no new dependency.
- **A FIPS CI leg**: the suite in FIPS mode under OpenSSL FIPS providers 3.5.9 (CMVP #5586) and
  3.1.2 (CMVP #4985), on x86_64 and aarch64, recording what each signature does there; and one
  `quality gate` job that is green only when every job is.

### Fixed

- **`COSE.HashEnvelope` refused to sign on every FIPS host.** It asked `crypto:supports/1`
  whether ML-DSA-87 is offered, and in FIPS mode that list leaves ML-DSA-87 out even where the
  provider serves it. It now asks by trying a verify. The same fix in the test helper, which
  would have skipped every ML-DSA-87 test in FIPS mode.

### Documented

- On a FIPS host OTP refuses EdDSA by its own rule (erlang/otp#12305); `Ed25519.sign/2`
  answers `{:error, :crypto_refused}` there, and its tests run only outside FIPS mode.

### Changed: patched OTP floors (instruments; no public entry)

- `tools/otp-floors` moves every line to the releases of 2026-11-24, as beam_mcp's does:
  27.3.4.20, 28.5.0.9 and 29.1.3, which fix ten EEF CNA advisories (five in the runtime itself;
  CVE-2026-124286 is a critical TLS 1.2 client defect). The box leg runs 28.5.0.9.

### Added: a weekly advisory watch on main (instruments; no public entry)

- `.github/workflows/advisory-watch.yml` reads the lock on `main` every Monday, and by hand,
  with `mix hex.audit` and `tools/advisory_watch.exs`, which reads each locked package's GitHub
  repository's published advisories and says for each finding whether OSV has it yet (OSV
  imports a repository's advisory some time after it is published). A finding is a failed
  scheduled run, reported to the maintainer; it never runs on a push or a pull request.

## [0.3.0] - 2026-11-29

Three modules added, ML-DSA-87 among them; nothing an `0.2` host calls changes. `Ed25519` and
core's `BeamMCP.Signer` behaviour are as they were, so moving is the requirement alone:
`{:beam_mcp_signer, "~> 0.3"}`. Core requirement unchanged (`~> 0.7`). ML-DSA-87 needs an OTP
whose `:crypto` is linked to OpenSSL 3.5 or later; elsewhere its modules answer
`{:error, :crypto_refused}` and `Ed25519` is unaffected.

- **Provisional formats.** `BeamMCP.Signer.COSE` and `BeamMCP.Signer.COSE.HashEnvelope` write the
  shared N6 profile (v0.1, a draft). Its schema numbers and `typ` values are provisional, and a
  change to them comes in a new version of this package.
- **Non-claimed.** The hash envelope is not a claimed path under CNSA 2.0 (see its entry).
- **Pre-release review.** Two independent lanes read every module added since 0.2.1, one on key
  handling and error surfaces, one on encoding and cryptographic correctness. They are recorded
  here; they are not a review under `docs/security-review.md`, which a person does. Fixed in this
  release:
  - A key function that returned a function was resolved twice. COSE then computed the kid from
    the placeholder and returned a carrier with a 48-byte zero kid. Every key read now requires
    the key's bytes at their size (`{:public_key, :not_2592_bytes}`), so the kid is always the
    signing key's thumbprint.
  - Text followed the runtime's NFC normaliser, not N6's text rule. The rule is now Unicode
    15.0.0 tables embedded in the package, from `tools/unicode_tables.sh`. Format and
    bidirectional controls, unassigned code points and NFC quick-check MAYBE are refused, and no
    normaliser is called. An issuer such as `"a\u202Eb"` was signed and is now
    `{:issuer, :invalid}`. Text is at most 65,536 bytes, and so is a byte-string issuer.
  - The issuer is judged before either key function is called. A `:crypto` refusal while
    hashing the kid or the canonical bytes is answered `:crypto_refused`, not raised with the
    public key in the frame.
  - An improper list given to the encoder is refused, not raised on.
  - `sign_stream/2` refuses a function that is not an enumerable (`:bad_arguments`).
  - Documented: `sign_digest/2` cannot know its 48 bytes are a digest; one key per scheme;
    "the seed is not held through the stream" holds only for a key function that fetches the
    seed when it is called.
  - Tests: the census bars the process dictionary, ports and `binary_to_term` in every module.
    The 10 GiB test also bounds the VM's peak RSS (VmHWM, reset before the stream), with no
    sampling gap.

### Added: `BeamMCP.Signer.COSE.HashEnvelope`, large artifacts signed by their digest (non-claimed)

- A new public module, outside core's `BeamMCP.Signer` behaviour, which is unchanged; `COSE`
  still exports only `sign/2`. `sign_stream/2` hashes any enumerable of binaries with
  `:crypto.hash_init/update/final`, so memory is one chunk whatever the size.
  `sign_digest/2` takes a digest the host already has.
- **Output:** the N6 single-signer carrier, with the digest as its payload, signed as an RFC 9995
  COSE Hash Envelope under ML-DSA-87. The protected header is `{1: -50, 2: [258], 4: kid,
  16: typ, 258: -43 | -44, 259: preimage type, ? 260: location}`; label 3 is never written.
- **Why:** a raw signature over a digest leaves the hash algorithm unsigned and the digest
  indistinguishable from content. Here both are in the signed bytes, and `crit` makes a verifier
  that does not know hash envelopes refuse.
- **Options:** the two keys, read as `MLDSA87` reads them (the seed function is called after
  the last chunk); `:typ` and `:preimage_type` (required); `:location` (optional);
  `:payload_hash` (`:sha384`, the default, or `:sha512`). Every option is judged before the
  first chunk is read. New errors: `:no_typ`, `{:typ, :invalid | :full_payload}`,
  `:no_preimage_type`, `{:preimage_type, :invalid}`, `{:location, :invalid}`,
  `{:payload_hash, :invalid}`, `{:digest, :wrong_length}`, `{:stream, :not_binary |
  :unreadable}`.
- **Non-claimed:** the signature is pure ML-DSA-87, not HashML-DSA, but no NSA, NIST or IETF text
  yet names the construction, so it is not a claimed path.
- **Tests:** a 10 GiB file (sparse), signed on CI's box leg (`mix test --only ten_gb`), with the
  VM's memory growth held under 64 MiB and the digest held to `sha384sum`'s; a test-side
  verifier that holds only the envelope and the public key. CI's Go and Rust cross-verify jobs
  read the box leg's envelope. coset 0.4.2 refuses it over `crit` [258] (it predates RFC 9995),
  and the Rust check asserts that refusal, then verifies with coset's ToBeSigned.
- `BeamMCP.Signer.COSE`: the option walk, the key read and the kid moved to the private
  module BeamMCP.Signer.COSE.Keys, shared with the hash envelope; its answers do not change.

### Added: `BeamMCP.Signer.COSE`, ML-DSA-87 in COSE with the algorithm and key signed

- A third module implementing core's `BeamMCP.Signer` behaviour, unchanged. It returns
  deterministic CBOR, the N6 single-signer carrier: an untagged, detached COSE_Sign1 (RFC 9052,
  RFC 9964 algorithm -50) whose protected header is `{1: -50, 4: kid, 16: typ}`, over a
  statement that names the canonical bytes by SHA-384 and length, with the host's issuer. The
  `kid` is the key's SHA-384 COSE Key Thumbprint (RFC 9679), computed from the public key.
- **Why:** `Canonical.signature/3` places `scheme:` and `key_id:` beside a raw signature,
  unsigned; swapping either leaves the signature valid. Here both are inside the signed bytes.
- **Options:** `BeamMCP.Signer.MLDSA87`'s two keys, read the same way, and `:issuer`
  (required; text under N6's text rule or `{:bytes, binary}`, each at most 65,536 bytes). New
  errors: `:no_issuer`, `{:issuer, :invalid}`;
  every other answer is `MLDSA87`'s, which makes and checks the signature.
- **Provisional:** the statement's schema number (0x85000101) and `typ`
  (`application/vnd.example.b85.connectome.v0+cose`) are provisional, as is the N6 profile
  (v0.1, a draft); they change when the shared registry assigns them.
- **Encoder:** the package's own (private), deterministic CBOR under N6's rules, refusing
  floats, tags, other simple values, non-integer keys and non-NFC text by name. Held to RFC 8949
  Appendix A and RFC 9964 Appendix A.2 byte for byte (`tools/vectors_cose.sh` writes the A.2
  fixture from the RFC); a strict reader in the tests checks every encoding without it.
- **Other implementations:** CI's cross-verify job also reads the box leg's carrier with Go
  (fxamacker/cbor, `crypto/mldsa`) and Rust (coset, ciborium, aws-lc-rs), each building
  ToBeSigned itself; each refuses the signature with the algorithm, key or `typ` changed.
- `mldsa87_test.exs`: a key-reference test's `send(...) && key` became two expressions, which
  Elixir 1.20's type checker no longer warns about.

### Added: `BeamMCP.Signer.MLDSA87`, an ML-DSA-87 signer

- A second module implementing core's `BeamMCP.Signer` behaviour, unchanged: ML-DSA-87
  (FIPS 204), pure, external interface, empty context, the form RFC 9964 requires for COSE.
  `Ed25519` is untouched.
- **Two keys on every call:** the 32-byte seed under `:private_key` and its 2,592-byte public
  key under `:public_key`, each as bytes or a zero-arity function. The public key is required
  because `:crypto` cannot derive one from a seed.
- **Every signature is checked before it is returned:** it must verify under the given public
  key (`{:error, {:public_key, :does_not_verify}}` otherwise, so a seed and public key that
  are not a pair produce no signature) and must not verify over bytes one bit away
  (`{:error, :self_check_failed}` otherwise).
- **Hedged signing:** two signatures of the same bytes differ.
- **Where it runs:** OTP 28.1 or later with `:crypto` linked to OpenSSL 3.5 or later. Elsewhere,
  OTP 27 included, every call answers `{:error, :crypto_refused}`; the package's floor stays
  OTP 27 for Ed25519.
- **Tests:** the ML-DSA-87 tests run on CI's box leg, which fails if `:crypto` lacks the
  algorithm. The suite holds the runtime to NIST ACVP and Wycheproof ML-DSA-87 vectors, every
  case `:crypto` can express, and counts the rest by reason (`tools/vectors_mldsa87.sh` writes
  the fixtures at pinned commits). A new CI job verifies the box leg's signature with Go's
  `crypto/mldsa` and aws-lc-rs (`tools/cross_verify/`); it is the seventh required check.
- **Docs:** the README, `SECURITY.md`, the assurance case, the architecture page, the security
  review checklist and the roadmap describe both modules.

### Changed: a test of Ed25519's "nothing kept" claim

- `ed25519_test.exs` looked for an ETS table named like "signer" or "key" after a call; with
  more test files compiling, ExUnit's per-module tables (named after the test modules) matched.
  It now compares the tables before and after the call and refuses any new one owned by the
  calling process, which is what a table made by the call would be.

### Added: build provenance for each release

- `.github/workflows/provenance.yml`: on a release tag, CI builds the tarball with
  `tools/release_tarball.sh`, attests its digest (SLSA build provenance), and verifies the
  attestation against what hex.pm serves. A manual run takes a published tag, so `0.2.1` is
  attested after its release. `docs/verifying-releases.md` gives the command.

### Changed: `main` is protected by a ruleset (no code change)

- `GOVERNANCE.md`: how a change lands is now enforced on `main` (pull requests only, rebase
  merges, linear history, the five checks required, no bypass), where it had been practice.

## [0.2.1] - 2026-09-26

A security fix: two more ways the private key could reach an exception report are closed.
Upgrade by taking the patch; the requirement `~> 0.2.0` already admits it. Core requirement
unchanged (`~> 0.7`).

### Fixed: the key no longer reaches an exception report from two option shapes

- `sign/2` read the key with `Keyword.fetch/2`, which raised with the key in view on two
  shapes: an improper list (an `ArgumentError` from `:lists.keyfind/3`, the list in its frame)
  and an entry `{:private_key, key, extra}` (a `CaseClauseError` carrying the entry). The
  options are now walked by this module: an entry that is not a `{:private_key, _}` pair is
  skipped, and an improper list whose end is reached before a `:private_key` entry is answered
  `{:error, :bad_arguments}`. The first `{:private_key, key}` entry is read, as before, so a
  key found before an improper tail still signs (0.2.0's `:lists.keyfind/3` also returned
  before reaching the tail). Found by
  the project's own security review. **How to tell whether you are affected:** only a host
  that built its options in one of those shapes, and passed the key as bytes rather than by
  reference, could have printed it.

### Fixed: a key function that raises, throws or exits is answered

- A key passed by reference is read by the host's own function, and its failure could print
  the key (a seed file read with a trailing newline and matched as 32 bytes raises a
  `MatchError` over all 33). It is now answered `{:error, {:private_key, :unreadable}}`, a new
  error term, and what the function raised, threw or exited with is dropped unread, an
  `exit/1` the function means on purpose included. **How to
  tell whether you are affected:** a host whose key function can fail sees the new term in
  place of its own exception, and logs inside the function if it needs the reason.

### Fixed: a refusal from `:crypto` is answered, never re-raised

- `:crypto.sign/4` raises when it will not sign Ed25519 (a build or FIPS provider without it,
  or no `:crypto` loaded, whose `:undef` carries the call's arguments, the key among them). It
  is now answered `{:error, :crypto_refused}`, a new error term; the reason is dropped unread.

### Changed: the bus factor is two (no code change)

- `GOVERNANCE.md`: `znmead` knows the code (the maintainer's word, 2026-09-23) and reviews pull
  requests from that date, so the bus factor is two.

## [0.2.0] - 2026-09-23

A security fix and an addition, placed at the minor (0.x): the private key no longer reaches an
exception report. Upgrade from `0.1.x` by changing the requirement to `~> 0.2.0`; pass the key as
`private_key: fn -> key end`. Core requirement unchanged (`~> 0.7`, which admits `beam_mcp`
0.7 to 0.10).

### Changed: a mistyped call is answered, never raised

- A mistyped call to `sign/2` (bytes that are not a binary, options that are not a list) is
  answered `{:error, :bad_arguments}` instead of raising `FunctionClauseError`. Found by this
  package's own audit: the raised error printed its arguments, the private key among them
  (`sign("bytes", %{private_key: key})` printed all 32 bytes). **How to tell whether you are
  affected:** only code that rescued `FunctionClauseError` from `sign/2` sees a difference;
  a call through `Canonical.signature/3` with a keyword list never reached that clause.

### Added: the key by reference

- `:private_key` may be a zero-arity function returning the 32-byte key
  (`private_key: fn -> key end`), and the README now passes it that way. Anything that prints
  the options (an exception, a log line, a crash report) prints `#Function<...>` in place of
  the key's bytes, including an exception raised in `beam_mcp`'s `Canonical.signature/3` on a
  mistyped call. A function that does not return 32 bytes is `{:error, {:private_key,
  :not_32_bytes}}`, as a key that is not 32 bytes is.

### Added: the project's pages and checks (no code change)

- `SECURITY.md` (private reporting, commitments, what a host can rely on, one known limit),
  `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1, CC-BY-4.0 in
  `LICENSES/`), `GOVERNANCE.md`, and `docs/`: architecture, assurance case, roadmap,
  verifying a release (the tag-signing key's fingerprint). The pages are in the docs extras.
- CI: `mix credo --strict` (Credo as a dev/test dependency; `.credo.exs` adds `UnsafeToAtom`
  and `LeakyEnvironment` on `lib/`), `mix hex.audit`, and a DCO sign-off check on every
  commit. Dependabot weekly for Mix and GitHub Actions.
- `tools/release_tarball.sh`, beam_mcp's canonical-tarball script, and `files:` in `mix.exs`
  as globs, so a release's bytes are the same on every machine.
- README: the OpenSSF Best Practices badge and links to the pages above.

### Added: gold groundwork (no code change)

- `docs/security-review.md`: how a security review of this package is done, a checklist centred
  on the key, and its record, empty until the first review. `CONTRIBUTING.md`: a code-review
  section. REUSE compliance: `.gitignore` headed, `.tool-versions`, `mix.lock` and `NOTICE`
  with `.license` sidecars, `LICENSES/Apache-2.0.txt`, and `reuse lint` in CI.

### Changed: governance (no code change)

- `GOVERNANCE.md` names two continuity holders, as on `beam_mcp`: `znmead` (the Maintain role
  on this repository) and Mike Hostetler (`maintainer` ownership on hex.pm; invited to
  Maintain), what that covers and what it does not. The bus factor stays one for knowledge.
  Mike Hostetler has since accepted Maintain here too; the organization requires secure
  two-factor authentication.

## [0.1.1] - 2026-09-19

### Changed

- The `beam_mcp` requirement is `~> 0.7` (two numbers): `0.1.0`'s `~> 0.7.0` held a host on
  core `0.7.x`, so `{:beam_mcp, "~> 0.8.0"}` beside `{:beam_mcp_signer, "~> 0.1.0"}` did not
  resolve. Core's public surface is frozen from `0.7.0` to `1.0.0` by its own rule, and this
  package uses nothing outside the `BeamMCP.Signer` behaviour and the canonical bytes, so the
  wider requirement is safe until core's `1.0.0`. No code changes.

## [0.1.0] - 2026-09-19

### Added

- `BeamMCP.Signer.Ed25519.sign/2`: Ed25519 through OTP's `:crypto` over the canonical bytes,
  with the 32-byte private key read from `opts[:private_key]` and from nowhere else. Answers
  `{:ok, signature}` (64 bytes), `{:error, :no_private_key}` or
  `{:error, {:private_key, :not_32_bytes}}`.
