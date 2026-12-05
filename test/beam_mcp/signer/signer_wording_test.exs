# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.SignerWordingTest do
  # How the package speaks of its signers. From 1.1.0 the README leads with ML-DSA-87 and
  # ECDSA P-384; Ed25519 stays for hosts that already sign with it, is not recommended for new
  # use, and says so wherever a host meets it (the README's list and section, the module's
  # documentation, the CBOM). No file claims that a signature is safe against a quantum
  # adversary or complies with a suite: what is measured is stated instead.
  use ExUnit.Case, async: true

  @self "test/beam_mcp/signer/signer_wording_test.exs"

  defp flat(text), do: String.replace(text, ~r/\s+/, " ")

  test "the README lists ML-DSA-87 and ECDSA P-384 first, and Ed25519 last, marked" do
    readme = File.read!("README.md")

    modules =
      for [_, m] <- Regex.scan(~r/^- \*\*`(BeamMCP\.Signer\.[A-Za-z0-9.]+)`\*\*/m, readme), do: m

    assert Enum.take(modules, 2) |> Enum.sort() == [
             "BeamMCP.Signer.ECDSAP384",
             "BeamMCP.Signer.MLDSA87"
           ]

    assert List.last(modules) == "BeamMCP.Signer.Ed25519"

    [ed_bullet] = Regex.run(~r/^- \*\*`BeamMCP\.Signer\.Ed25519`\*\*.*?(?=\n\n|\n- )/ms, readme)
    assert flat(ed_bullet) =~ "not recommended for new use"

    assert flat(readme) =~
             "The CNSA 2.0 algorithm suite lists ML-DSA-87 for signatures, and ECDSA P-384 from CNSA 1.0 for the transition; it lists no EdDSA."
  end

  test "the README's Ed25519 section comes after ML-DSA-87's and opens by saying it is not for new use" do
    readme = File.read!("README.md")
    {ml, _} = :binary.match(readme, "\n## ML-DSA-87\n")
    {ed, _} = :binary.match(readme, "\n## Ed25519\n")
    assert ml < ed

    [_, section] = String.split(readme, "\n## Ed25519\n\n", parts: 2)
    assert String.starts_with?(section, "**Not recommended for new use.**")
  end

  test "the module's own documentation says it is not recommended for new use" do
    {:docs_v1, _, _, _, %{"en" => doc}, _, _} = Code.fetch_docs(BeamMCP.Signer.Ed25519)
    assert flat(doc) =~ "**Not recommended for new use.**"
    assert flat(doc) =~ "lists no EdDSA"
  end

  test "the CHANGELOG records the deprecation" do
    [unreleased | _] = File.read!("CHANGELOG.md") |> String.split("\n## [Unreleased]\n") |> tl()
    [unreleased | _] = String.split(unreleased, "\n## [")
    assert [_, deprecated] = String.split(unreleased, "\n### Deprecated\n", parts: 2)
    assert deprecated =~ "`BeamMCP.Signer.Ed25519`"
  end

  test "no tracked file claims quantum safety or compliance with a suite" do
    claim =
      ~r/quantum[- ](safe|proof|resistant|secure)|CNSA (2\.0 )?[- ]?compliant|compliant with CNSA/i

    {out, 0} = System.cmd("git", ["ls-files", "-z"])

    hits =
      for f <- String.split(out, <<0>>, trim: true),
          f != @self,
          File.regular?(f),
          String.valid?(text = File.read!(f)),
          flat(text) =~ claim,
          do: f

    assert hits == []
  end
end
