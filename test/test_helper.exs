# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

# The one way a test makes a scratch directory (G-210; the gate's scratch step holds every test
# under test/ to it). A name under the shared temporary directory that another account can
# guess, made by a call that accepts a directory already there, hands that account the test's
# files and anything the test then runs from them. Here the name carries 128 random bits; the
# directory is made by mkdir(2), which fails if anything is already at the name and does not
# follow a symbolic link left there; it is owner-only before anything is written into it; and
# what is at the name afterwards must be that directory, not a link. The caller removes it.
defmodule BeamMCP.Signer.TestTmp do
  @moduledoc false

  def dir!(label) when is_binary(label) do
    unless label =~ ~r/\A[a-z0-9_-]{1,40}\z/, do: raise(ArgumentError, "label: #{inspect(label)}")
    random = Base.encode32(:crypto.strong_rand_bytes(16), case: :lower, padding: false)
    path = Path.join(System.tmp_dir!(), label <> "-" <> random)

    case File.mkdir(path) do
      :ok -> :ok
      {:error, reason} -> raise "scratch directory #{path}: #{:file.format_error(reason)}"
    end

    File.chmod!(path, 0o700)
    %File.Stat{type: :directory, mode: mode} = File.lstat!(path)

    if Bitwise.band(mode, 0o077) != 0,
      do: raise("scratch directory #{path}: mode #{inspect(mode, base: :octal)}")

    path
  end
end

# ML-DSA-87 needs an OTP whose `:crypto` is linked to OpenSSL 3.5 or later. Where it is offered,
# the tests tagged `:mldsa87` run and the ones tagged `:no_mldsa87` (the refusal a runtime
# without it answers) do not; elsewhere the other way round. With MLDSA_REQUIRED=1 (CI's box
# leg) a runtime without it is refused here, so that leg cannot pass by excluding the tests.
#
# Asked by trying, not by `:crypto.supports/1`, which leaves mldsa87 out in FIPS mode even where
# the provider serves it (erlang/otp#12305): a verify of zeros answers false where ML-DSA-87 works, and
# raises where it does not.
#
# A positive control beside it: the KMS fixture's recorded signature must verify (true), so a
# runtime whose verify answers false to everything is not taken for one that offers ML-DSA-87.
kms = "test/fixtures/mldsa87/aws_kms.json" |> File.read!() |> Jason.decode!()

mldsa87? =
  try do
    :crypto.verify(:mldsa87, :none, <<>>, <<0::size(4627)-unit(8)>>, <<0::size(2592)-unit(8)>>) ==
      false and
      :crypto.verify(
        :mldsa87,
        :none,
        kms["small"]["message"],
        Base.decode16!(kms["small"]["raw_signature"]),
        Base.decode16!(kms["pk"])
      ) == true
  rescue
    _ -> false
  end

if System.get_env("MLDSA_REQUIRED") == "1" and not mldsa87? do
  raise "MLDSA_REQUIRED=1 and this runtime's :crypto does not offer mldsa87: refused"
end

# In FIPS mode OTP refuses EdDSA by its own rule, sign and verify alike, whatever the provider
# approves (erlang/otp#12305): the Ed25519 tests (tagged `:ed25519`) cannot pass there and
# do not run; fips_test.exs (tagged `:fips`) runs instead and records what each algorithm does.
# Outside FIPS mode it is the other way round.
fips? =
  try do
    :crypto.info_fips() == :enabled
  rescue
    _ -> false
  end

# The 10 GiB test (cose_hash_envelope_ten_gb_test.exs) runs only when asked for: `--only ten_gb`;
# the live AWS KMS tests (kms_live_test.exs) likewise, `--only aws_live`.
# `:gpg` (the page's tag check, run on tags planted under keys made for the test) needs
# GnuPG and git on the path. Required where ML-DSA-87 is (CI's box leg).
gpg? = System.find_executable("gpg") != nil and System.find_executable("git") != nil

if System.get_env("MLDSA_REQUIRED") == "1" and not gpg? do
  raise "MLDSA_REQUIRED=1 and no gpg command is found: refused"
end

# `:jq` (the page's blocks, run with the tools they call planted) needs jq on the path,
# as the blocks themselves do. Required on the box leg with the rest.
jq? = System.find_executable("jq") != nil

if System.get_env("MLDSA_REQUIRED") == "1" and not jq?,
  do: raise("MLDSA_REQUIRED=1 and no jq command is found: refused")

ExUnit.start(
  exclude:
    [:ten_gb, :aws_live] ++
      if(gpg?, do: [], else: [:gpg]) ++
      if(jq?, do: [], else: [:jq]) ++
      if(mldsa87?, do: [:no_mldsa87], else: [:mldsa87]) ++
      if(fips?, do: [:ed25519], else: [:fips])
)

Code.require_file("support/ucd.exs", __DIR__)
BeamMCP.Signer.Test.UCD.load()
Code.require_file("support/strict_cbor.exs", __DIR__)
Code.require_file("support/hash_envelope_verifier.exs", __DIR__)
