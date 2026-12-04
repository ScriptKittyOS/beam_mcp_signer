# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.COSERemoteTest do
  # `remote:` through the two N6 carriers. The stand-in remote signs `{:raw, bytes}` with
  # ACVP's keyGen pair through `:crypto`; what it is asked, and when, is reported to the test.
  use ExUnit.Case, async: true

  alias BeamMCP.Signer.COSE
  alias BeamMCP.Signer.COSE.{CBOR, HashEnvelope}
  alias BeamMCP.Signer.Test.StrictCBOR

  @moduletag :mldsa87

  @pair "test/fixtures/mldsa87/acvp_keygen.json"
        |> File.read!()
        |> Jason.decode!()
        |> Map.fetch!("test")
  @seed Base.decode16!(@pair["seed"])
  @pub Base.decode16!(@pair["pk"])
  @typ "application/vnd.example.b80.test_hash.v0+cose"

  defp remote(test_pid) do
    fn {:raw, bytes} = request ->
      send(test_pid, {:asked, request})
      {:ok, :crypto.sign(:mldsa87, :none, bytes, {:seed, @seed})}
    end
  end

  # The carrier's COSE_Sign1 and ToBeSigned, read back with the test's strict decoder.
  # The carrier's COSE_Sign1 and ToBeSigned, read back with the test's strict decoder, whose
  # byte strings come back as `{:bytes, b}`.
  defp signed_parts(carrier, payload) do
    {:ok, %{2 => [{:bytes, _} = protected, %{}, nil, {:bytes, signature}]}} =
      StrictCBOR.decode(carrier)

    {:ok, tbs} =
      CBOR.encode(["Signature1", protected, {:bytes, ""}, {:bytes, payload}])

    {tbs, signature}
  end

  test "COSE: the same carrier a seed gives, signed by the remote over its ToBeSigned" do
    assert {:ok, carrier} =
             COSE.sign("{}", remote: remote(self()), public_key: @pub, issuer: "box-17")

    assert_received {:asked, {:raw, tbs}}
    assert byte_size(tbs) <= 4096

    {:ok, %{1 => {:bytes, body}}} = StrictCBOR.decode(carrier)
    {expected_tbs, signature} = signed_parts(carrier, body)
    assert tbs == expected_tbs
    assert :crypto.verify(:mldsa87, :none, tbs, signature, @pub)

    # A seed-signed carrier differs only in the hedged signature.
    assert {:ok, seeded} = COSE.sign("{}", private_key: @seed, public_key: @pub, issuer: "box-17")
    {seeded_tbs, _} = signed_parts(seeded, body)
    assert seeded_tbs == tbs
  end

  # From 1.1.0 the issuer is at most 255 bytes of text or 64 of bytes (G-200), so a statement's
  # ToBeSigned is always far under the 4,096 bytes AWS KMS signs as a raw message, and
  # `mu: :auto` always sends the raw bytes.
  test "COSE: with the longest issuer the profile admits, the remote is asked for the raw ToBeSigned" do
    assert {:ok, _carrier} =
             COSE.sign("{}",
               remote: remote(self()),
               public_key: @pub,
               issuer: String.duplicate("~", 255)
             )

    assert_received {:asked, {:raw, tbs}}
    # 463 bytes for this two-byte statement; the body's length field grows by at most 8 bytes
    # for the largest, so 471 is the most any statement's ToBeSigned can be.
    assert byte_size(tbs) == 463
  end

  test "COSE: both a seed and a remote, and a bad :mu, are refused before anything is signed" do
    assert {:error, :private_key_and_remote} =
             COSE.sign("{}",
               private_key: @seed,
               remote: remote(self()),
               public_key: @pub,
               issuer: "i"
             )

    assert {:error, {:mu, :invalid}} =
             COSE.sign("{}", remote: remote(self()), mu: :maybe, public_key: @pub, issuer: "i")

    assert {:error, {:remote, :not_a_function}} =
             COSE.sign("{}", remote: :kms, public_key: @pub, issuer: "i")

    refute_received {:asked, _}
  end

  test "HashEnvelope: the remote is asked once, after the last chunk, for a ToBeSigned of about a hundred bytes" do
    me = self()

    chunks =
      Stream.map(1..3, fn i ->
        send(me, {:chunk, i})
        :binary.copy(<<i>>, 1_000_000)
      end)

    assert {:ok, carrier} =
             HashEnvelope.sign_stream(chunks,
               remote: remote(me),
               public_key: @pub,
               typ: @typ,
               preimage_type: "application/octet-stream"
             )

    assert_received {:chunk, 3}
    assert_received {:asked, {:raw, tbs}}
    assert byte_size(tbs) < 400

    digest = :crypto.hash(:sha512, Enum.map_join(1..3, &:binary.copy(<<&1>>, 1_000_000)))
    {expected_tbs, signature} = signed_parts(carrier, digest)
    assert tbs == expected_tbs
    assert :crypto.verify(:mldsa87, :none, tbs, signature, @pub)
  end

  test "HashEnvelope: a bad remote or :mu is refused before the first chunk is read" do
    me = self()
    chunks = Stream.map([1], fn _ -> send(me, :read) && "x" end)
    base = [public_key: @pub, typ: @typ, preimage_type: "text/plain"]

    assert {:error, {:remote, :not_a_function}} =
             HashEnvelope.sign_stream(chunks, [remote: fn -> :ok end] ++ base)

    assert {:error, {:mu, :invalid}} =
             HashEnvelope.sign_stream(chunks, [remote: remote(me), mu: :sometimes] ++ base)

    assert {:error, :private_key_and_remote} =
             HashEnvelope.sign_stream(chunks, [private_key: @seed, remote: remote(me)] ++ base)

    refute_received :read
    refute_received {:asked, _}
  end
end
