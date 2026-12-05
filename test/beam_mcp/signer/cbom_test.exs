# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.CBOMTest do
  # docs/cbom.cdx.json, the provisional cryptographic bill of materials, held to the code: the
  # algorithm names the package hands OTP's `:crypto` under lib/ are exactly the ones its
  # components list, so an algorithm added on either side without the other fails here. Each
  # signature says whether it is for new use, and only Ed25519 says it is not.
  use ExUnit.Case, async: true

  @path Path.expand("../../../docs/cbom.cdx.json", __DIR__)
  @external_resource @path

  # Every algorithm name OTP's :crypto takes that a signer might pass; the census reads which of
  # them appear under lib/.
  @universe ~w(eddsa ed25519 ed448 ecdsa secp256r1 secp384r1 secp521r1 mldsa44 mldsa65 mldsa87
               sha sha224 sha256 sha384 sha512 sha3_256 sha3_384 sha3_512 shake128 shake256
               rsa dss hmac cmac x25519 x448 mlkem512 mlkem768 mlkem1024)

  defp bom, do: @path |> File.read!() |> :json.decode()

  defp property(component, name) do
    Enum.find_value(component["properties"] || [], fn
      %{"name" => ^name, "value" => value} -> value
      _ -> nil
    end)
  end

  test "a CycloneDX 1.6 document, every component a cryptographic asset of the package's own" do
    bom = bom()
    assert %{"bomFormat" => "CycloneDX", "specVersion" => "1.6"} = bom
    assert bom["metadata"]["component"]["name"] == "beam_mcp_signer"

    for c <- bom["components"] do
      assert c["type"] == "cryptographic-asset", c["name"]
      assert property(c, "beam_mcp_signer:scope") =~ ~r/\Apackage: /, c["name"]
    end

    assert [%{"dependsOn" => refs}] = bom["dependencies"]
    assert Enum.sort(refs) == bom["components"] |> Enum.map(& &1["bom-ref"]) |> Enum.sort()
  end

  test "the algorithms the components name are exactly the ones lib/ hands to :crypto" do
    {out, 0} = System.cmd("git", ["ls-files", "-z", "--", "lib"])

    used =
      for f <- String.split(out, <<0>>, trim: true),
          [_, name] <- Regex.scan(~r/:([a-z0-9_]+)\b/, File.read!(f)),
          name in @universe,
          into: MapSet.new(),
          do: name

    listed =
      for c <- bom()["components"],
          name <- String.split(property(c, "beam_mcp_signer:crypto")),
          into: MapSet.new(),
          do: name

    assert listed == used
  end

  test "every signature says whether it is for new use, and only Ed25519 is not" do
    signatures =
      for c <- bom()["components"],
          c["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature",
          into: %{},
          do: {c["name"], property(c, "beam_mcp_signer:new-use")}

    assert Map.keys(signatures) |> Enum.sort() == [
             "ECDSA P-384 with SHA-384",
             "Ed25519",
             "ML-DSA-87"
           ]

    assert signatures["Ed25519"] =~ ~r/\Anot recommended: /
    assert signatures["Ed25519"] =~ "the CNSA 2.0 algorithm suite lists no EdDSA"
    assert signatures["ML-DSA-87"] =~ ~r/\Arecommended: /

    assert signatures["ECDSA P-384 with SHA-384"] =~
             ~r/\Arecommended where a classical signature is still needed/
  end

  test "it ships in the package" do
    assert "docs/cbom.cdx.json" in Mix.Project.config()[:package][:files]
  end
end
