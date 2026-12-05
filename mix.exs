# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.Ed25519.MixProject do
  use Mix.Project

  @version "1.0.2"
  @source_url "https://github.com/ScriptKittyOS/beam_mcp_signer"

  # The same floor as beam_mcp: the behaviour this package implements lives there, and one
  # OTP line for both is one fewer thing for a host to reason about. From 1.1.0 core's floor
  # is OTP 28 (its README, "The OTP floor", says why: two faults of OTP 27 that core works
  # around no longer); nothing in this package needs more than 27, and the floor is core's.
  # ML-DSA-87 needs OTP 28.1 or later, linked to OpenSSL 3.5 or later, and answers
  # `:crypto_refused` below it, so the floor is not raised for it: a host on OTP 28.0, or on
  # an older OpenSSL, keeps ECDSA P-384 and Ed25519.
  @otp_floor 28

  def project do
    [
      app: :beam_mcp_signer,
      version: @version,
      # OTP 28 needs Elixir 1.18.4 or newer, the first 1.18 with a build for it (core's pair).
      elixir: "~> 1.18 and >= 1.18.4",
      elixirc_options: [warnings_as_errors: true],
      # test/support/ holds code the tests load (the strict CBOR reader), not tests.
      test_ignore_filters: [&String.starts_with?(&1, "test/support/")],
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      package: package(),
      description:
        "Signers and a verifier for beam_mcp's canonical connectome bytes: ML-DSA-87 (FIPS 204), ECDSA P-384 and Ed25519, raw or in COSE, through OTP's :crypto or an AWS KMS key; the host hands the keys in",
      source_url: @source_url,
      docs: [
        main: "readme",
        extras: [
          "README.md",
          "CHANGELOG.md",
          "SECURITY.md",
          "docs/architecture.md",
          "docs/assurance-case.md",
          "docs/roadmap.md",
          "docs/verifying-releases.md",
          "docs/security-review.md"
        ]
      ],
      aliases: [check_otp: &check_otp!/1]
    ]
  end

  def application, do: [extra_applications: [:crypto]]

  defp deps do
    [
      # The behaviour, `BeamMCP.Signer`, is public in beam_mcp from 0.7.0 and frozen from
      # there, and core's 1.0.0 froze its whole surface as 0.13.0 had it; this package touches
      # nothing but that behaviour and `Canonical.signature/3`'s bytes. So the requirement spans
      # core's 0.12, 0.13 and every 1.x: a host on 0.12 or 0.13 (the releases with the patched
      # OTP floors and Bandit requirement) takes this package without moving core first, and a
      # host on 1.x is never held back by it. `~> 0.12` stops before 1.0.0, so the `or` admits
      # the major. Nothing else: both algorithms are OTP's.
      {:beam_mcp, "~> 0.12 or ~> 1.0"},
      {:ex_doc, "~> 0.34", only: :dev, runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false}
    ]
  end

  defp package do
    [
      name: "beam_mcp_signer",
      licenses: ["Apache-2.0", "Unicode-3.0"],
      links: %{"GitHub" => @source_url, "beam_mcp" => "https://github.com/ScriptKittyOS/beam_mcp"},
      # Globs, not a directory: a directory in `files:` is walked in readdir order, which differs
      # between filesystems, so the tarball would be the machine's (tools/release_tarball.sh).
      # LICENSES/Unicode-3.0.txt travels with lib/beam_mcp/signer/cose/unicode.ex, whose tables are
      # Unicode's data: the Unicode License v3 asks for its notice with every copy.
      files:
        ~w(lib/**/*.ex docs/cbom.cdx.json mix.exs README.md CHANGELOG.md LICENSE NOTICE LICENSES/Unicode-3.0.txt)
    ]
  end

  def otp_floor, do: @otp_floor

  def check_otp!(_args \\ []) do
    {major, _} = :erlang.system_info(:otp_release) |> to_string() |> Integer.parse()

    if major < @otp_floor do
      Mix.raise(
        "beam_mcp_signer requires Erlang/OTP #{@otp_floor} or newer (beam_mcp's floor); found OTP #{major}."
      )
    end

    :ok
  end
end
