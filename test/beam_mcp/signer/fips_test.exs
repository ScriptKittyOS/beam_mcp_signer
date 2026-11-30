# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.FIPSTest do
  # Runs only in FIPS mode (test_helper.exs), as CI's fips job does, once per provider. It holds
  # each algorithm to what that provider's certificate and OTP give, and writes one line per
  # algorithm to the file at FIPS_RECORD (the job publishes it), so the leg's record is the test's
  # own reading, not a copy of an expectation. FIPS_PROVIDER, FIPS_CMVP and FIPS_MLDSA
  # ("offered" or "refused") come from the job's matrix.
  use ExUnit.Case, async: false

  alias BeamMCP.Signer.{COSE, ECDSAP384, Ed25519, MLDSA87}

  @moduletag :fips

  @pair "test/fixtures/mldsa87/acvp_keygen.json"
        |> File.read!()
        |> Jason.decode!()
        |> Map.fetch!("test")
  @seed Base.decode16!(@pair["seed"])
  @pub Base.decode16!(@pair["pk"])

  defp env(name), do: System.get_env(name) || flunk("#{name} is not set")

  defp record(line) do
    case System.get_env("FIPS_RECORD") do
      nil -> :ok
      path -> File.write!(path, line <> "\n", [:append])
    end
  end

  test "the provider, and what each signature algorithm does under it" do
    provider = env("FIPS_PROVIDER")
    cmvp = env("FIPS_CMVP")
    info = :crypto.info()

    assert :crypto.info_fips() == :enabled
    assert to_string(info.fips_provider_buildinfo) == provider

    record(
      "FIPS mode, OpenSSL FIPS provider #{provider} (CMVP ##{cmvp}) over #{info.cryptolib_version_linked}"
    )

    # Ed25519: refused by OTP's own rule in FIPS mode (erlang/otp#12305), sign and verify, answered, not raised.
    assert Ed25519.sign("m", private_key: :binary.copy(<<7>>, 32)) == {:error, :crypto_refused}

    assert {:notsup, _, _} =
             catch_error(:crypto.verify(:eddsa, :none, "m", <<0::512>>, [<<0::256>>, :ed25519]))

    record("Ed25519: refused by OTP in FIPS mode (sign and verify); erlang/otp#12305")

    # ECDSA P-384 with SHA-384: works, through this package's signer and checked by it.
    {pub, priv} = :crypto.generate_key(:ecdh, :secp384r1)
    assert {:ok, <<_::binary-size(96)>>} = ECDSAP384.sign("m", private_key: priv, public_key: pub)
    record("ECDSA P-384 / SHA-384: works")

    # ML-DSA-87: as the provider's certificate implies, through the signer and through COSE.
    case env("FIPS_MLDSA") do
      "offered" ->
        assert {:ok, sig} = MLDSA87.sign("m", private_key: @seed, public_key: @pub)
        assert :crypto.verify(:mldsa87, :none, "m", sig, @pub)
        assert {:ok, _} = COSE.sign("{}", private_key: @seed, public_key: @pub, issuer: "fips")
        record("ML-DSA-87 (pure, empty context): works")

      "refused" ->
        assert MLDSA87.sign("m", private_key: @seed, public_key: @pub) ==
                 {:error, :crypto_refused}

        record("ML-DSA-87: refused (not in this provider)")
    end
  end
end
