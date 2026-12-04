# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.KMSLiveTest do
  # Against AWS KMS itself, through the AWS CLI: only when asked (`mix test --only aws_live`),
  # with credentials and a region in the CLI's own configuration, and two keys whose ids are in
  # BEAM_MCP_KMS_MLDSA87 and BEAM_MCP_KMS_P384 (key ids, ARNs or alias names). Each request goes
  # out as exactly `KMS.sign_input/2`'s map (`--cli-input-json`; the CLI v2 reads a blob in it as
  # base64, as the KMS API does), and each answer is read back through `KMS.signature/1` and
  # `KMS.public_key/1`. The signers then check every signature, as they always do.
  use ExUnit.Case, async: false

  alias BeamMCP.Signer.{COSE, ECDSAP384, KMS, MLDSA87, TestTmp}
  alias BeamMCP.Signer.COSE.HashEnvelope

  @moduletag :aws_live
  @moduletag timeout: 120_000

  defp key(var), do: System.get_env(var) || flunk("#{var} is not set")

  defp aws(args, input \\ nil) do
    dir = if input, do: TestTmp.dir!("kms-input")

    args =
      if input do
        path = Path.join(dir, "input.json")
        File.write!(path, Jason.encode!(input))
        args ++ ["--cli-input-json", "file://" <> path]
      else
        args
      end

    try do
      case System.cmd("aws", ["kms" | args] ++ ["--output", "json"], stderr_to_stdout: true) do
        {out, 0} -> {:ok, Jason.decode!(out)}
        {out, _} -> {:error, {:aws_cli, String.trim(out)}}
      end
    after
      if dir, do: File.rm_rf!(dir)
    end
  end

  defp remote(key_id) do
    fn request ->
      with {:ok, body} <- aws(["sign"], KMS.sign_input(key_id, request)), do: KMS.signature(body)
    end
  end

  defp public_key(key_id) do
    {:ok, response} = aws(["get-public-key", "--key-id", key_id])
    {:ok, {_kind, public}} = KMS.public_key(response)
    public
  end

  test "ML-DSA-87: RAW below 4,096 bytes, EXTERNAL_MU above, both checked under :crypto" do
    id = key("BEAM_MCP_KMS_MLDSA87")
    pub = public_key(id)

    for bytes <- ["small, sent whole", :binary.copy("m", 50_000)] do
      assert {:ok, sig} = MLDSA87.sign(bytes, remote: remote(id), public_key: pub)
      assert :crypto.verify(:mldsa87, :none, bytes, sig, pub)
    end
  end

  test "COSE and the hash envelope, signed by the KMS key" do
    id = key("BEAM_MCP_KMS_MLDSA87")
    pub = public_key(id)
    assert {:ok, _carrier} = COSE.sign("{}", remote: remote(id), public_key: pub, issuer: "live")

    assert {:ok, _carrier} =
             HashEnvelope.sign_stream(
               Stream.repeatedly(fn -> :binary.copy("c", 65_536) end) |> Stream.take(64),
               remote: remote(id),
               public_key: pub,
               typ: "application/vnd.example.b80.test_hash.v0+cose",
               preimage_type: "application/octet-stream"
             )
  end

  test "ECDSA P-384: DIGEST, KMS's DER turned into r || s" do
    id = key("BEAM_MCP_KMS_P384")
    pub = public_key(id)

    assert {:ok, <<_::binary-size(96)>>} =
             ECDSAP384.sign("live", remote: remote(id), public_key: pub)
  end
end
