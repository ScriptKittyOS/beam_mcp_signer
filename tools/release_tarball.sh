#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0
#
# The release tarball, built the one way that gives the same bytes on every machine.
#
#     tools/release_tarball.sh <ref> <out.tar>             build; print the checksum
#     tools/release_tarball.sh <ref> <out.tar> --publish   the same, then `mix hex.publish` FROM
#                                                          THAT TREE, so what is published is
#                                                          what was built and attested
#
# WHY A SCRIPT. `mix hex.build` packages the working tree as it lies: each entry carries the
# file's on-disk mode (umask 002 gives 664, umask 022 gives 644 -- two checksums for one commit),
# and a directory named in `files:` is walked in readdir order (fixed by globs in mix.exs). So
# the bytes are made canonical by construction: the tree is `git archive`'d at the ref with
# `tar.umask=022` (every regular file 644, and only tracked files), extracted, the lock's
# dependencies resolved, and built there. The publisher runs it with --publish; anyone runs it
# to reproduce a release's checksum. The same script as beam_mcp's tools/release_tarball.sh,
# where the measurements behind it are recorded (docs/provenance.md there).
#
# ONE HEX FOR EVERY SEAT, READ FROM tools/hex-version. Hex 2.5.2 and later (hex_core 0.20) sort
# the tarball's entries and its metadata `files` list, so one commit gives a different checksum
# under 2.5.1 and under 2.5.2 or later (measured in beam_mcp, 2026-10-19). Unpinned, the 0.3.0
# tag's provenance run built e6a51240... with Hex 2.7.0 where the publisher's Hex 2.5.1 built and
# published 537ae038... from the same tree (2026-11-29). So the publisher and CI build with the
# Hex this file names, and the script refuses any other with the command that installs it.
# RELEASE_HEX=<version> overrides the pin to reproduce a release built with another Hex: 0.2.0
# to 0.5.0 were built with Hex 2.5.1. From Hex 2.6.0 the metadata records the Hex that built the
# package (`build_env`), so every Hex version gives its own checksum (docs/verifying-releases.md).
# Needs bash, git, and sha256sum or shasum.
set -euo pipefail
ref=${1:?ref (a tag or commit)}; out=${2:?output tarball path}; publish=${3:-}
[ -z "$publish" ] || [ "$publish" = "--publish" ] || { echo "third argument is --publish or nothing" >&2; exit 2; }
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
root=$(git rev-parse --show-toplevel)
want_hex=${RELEASE_HEX:-$(tr -d '[:space:]' < "$root/tools/hex-version")}
work=$(mktemp -d "${TMPDIR:-/tmp}/beam_mcp_signer-release.XXXXXX"); trap 'rm -rf "$work"' EXIT
git -C "$root" -c tar.umask=022 archive --format=tar "$ref" | tar -xp -C "$work"
# The ref's .tool-versions decides the Elixir that builds. A ref without one gets this tree's:
# with none, a version manager reads the nearest .tool-versions above the scratch directory,
# which is in the shared temporary directory, where another account can put one (G-210).
[ -f "$work/.tool-versions" ] || cp "$root/.tool-versions" "$work/.tool-versions"
cd "$work"
# Checked HERE, in the tree that builds: a version manager keeps one Hex per Elixir install and
# picks the Elixir from this tree's .tool-versions, the ref's. `|| true`: with no Hex at all,
# hex.info fails, and the refusal below must still print.
have_hex=$(mix hex.info 2>/dev/null | sed -nE 's/^Hex: +([0-9][0-9.]*).*/\1/p' || true)
[ "$have_hex" = "$want_hex" ] || {
  echo "this build needs Hex ${want_hex}; the Hex in the tree's Elixir is ${have_hex:-none}." >&2
  echo "  mix local.hex ${want_hex} --force    # run it from inside the clone" >&2
  exit 3
}
mix deps.get >/dev/null
mix hex.build -o "$out" | tee "$work/build.out"
sha=$(sha256 "$out")
grep -q "Package checksum: ${sha}" "$work/build.out" \
  || { echo "the tarball's sha256 ${sha} is not the checksum hex printed" >&2; exit 1; }
echo "release tarball ${out}: sha256 ${sha} (= hex's package checksum) from ${ref} = $(git -C "$root" rev-parse "${ref}^{commit}"), built with Hex ${have_hex}"
if [ "$publish" = "--publish" ]; then
  mix hex.publish
fi
