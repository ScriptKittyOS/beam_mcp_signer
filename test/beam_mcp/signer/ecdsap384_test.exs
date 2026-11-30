# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.ECDSAP384Test do
  # A local key from `:crypto.generate_key/2`, and AWS KMS replayed from
  # test/fixtures/ecdsap384/aws_kms.json: a DER signature an ECC_NIST_P384 key made on
  # 2026-11-29 over the SHA-384 digest of the fixture's message (MessageType DIGEST).
  use ExUnit.Case, async: true

  alias BeamMCP.Connectome.{Canonical, Graph, Node}
  alias BeamMCP.Signer.ECDSAP384

  @kms "test/fixtures/ecdsap384/aws_kms.json" |> File.read!() |> Jason.decode!()
  @kms_pub Base.decode16!(@kms["public_key"])
  @kms_message @kms["message"]
  @kms_der Base.decode16!(@kms["der_signature"])

  defp pair do
    {pub, priv} = :crypto.generate_key(:ecdh, :secp384r1)
    {pub, priv}
  end

  # The fixed r || s back to DER, as a verifier holding the 96 bytes would.
  defp der(<<r::unsigned-big-384, s::unsigned-big-384>>) do
    int = fn v ->
      b = :binary.encode_unsigned(v)
      b = if :binary.first(b) >= 0x80, do: <<0, b::binary>>, else: b
      <<0x02, byte_size(b), b::binary>>
    end

    body = int.(r) <> int.(s)
    <<0x30, byte_size(body), body::binary>>
  end

  @n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

  defp der_of(r, s), do: der(<<r::unsigned-big-384, s::unsigned-big-384>>) |> fix_width(r, s)

  # der/1 takes 96 bytes; a value of n or more needs 49, so it is encoded here directly.
  defp fix_width(_der, r, s) do
    int = fn v ->
      b = :binary.encode_unsigned(v)
      b = if :binary.first(b) >= 0x80, do: <<0, b::binary>>, else: b
      <<0x02, byte_size(b), b::binary>>
    end

    body = int.(r) <> int.(s)
    <<0x30, byte_size(body), body::binary>>
  end

  defp verify(bytes, raw, pub),
    do: :crypto.verify(:ecdsa, :sha384, bytes, der(raw), [pub, :secp384r1])

  test "implements BeamMCP.Signer, and only sign/2" do
    assert BeamMCP.Signer in Keyword.get(ECDSAP384.__info__(:attributes), :behaviour, [])
    assert ECDSAP384.__info__(:functions) == [sign: 2]
  end

  test "a local key: 96 bytes r || s, verifying over exactly the bytes given" do
    {pub, priv} = pair()
    assert {:ok, sig} = ECDSAP384.sign("abc", private_key: fn -> priv end, public_key: pub)
    assert byte_size(sig) == 96
    assert verify("abc", sig, pub)
    refute verify("abd", sig, pub)
  end

  test "through core's seam: the signature is over encode/2's bytes and sits beside them" do
    {pub, priv} = pair()
    srv = Node.new!(kind: :server, level: :server, identity: {:server, "srv"})
    g = Graph.new!(nodes: [srv], edges: [], schema_version: Graph.schema_version())

    assert {:ok, %{algorithm: :sha384, signature: sig, signer: ECDSAP384, scheme: :ecdsa_p384}} =
             Canonical.signature(g, ECDSAP384,
               private_key: priv,
               public_key: pub,
               algorithm: :sha384,
               scheme: :ecdsa_p384
             )

    assert verify(Canonical.encode!(g, algorithm: :sha384), sig, pub)
  end

  test "AWS KMS, replayed: asked for the SHA-384 digest only, and its DER becomes r || s" do
    digest = :crypto.hash(:sha384, @kms_message)
    me = self()

    remote = fn request ->
      send(me, {:asked, request})

      if request == {:digest, digest},
        do: {:ok, @kms_der},
        else: {:error, :not_what_kms_was_asked}
    end

    assert {:ok, sig} = ECDSAP384.sign(@kms_message, remote: remote, public_key: @kms_pub)
    assert_received {:asked, {:digest, ^digest}}
    assert verify(@kms_message, sig, @kms_pub)
    assert der(sig) == @kms_der
  end

  describe "what it refuses" do
    test "both a key and a remote" do
      {pub, priv} = pair()

      assert {:error, :private_key_and_remote} =
               ECDSAP384.sign("x", private_key: priv, remote: fn _ -> :ok end, public_key: pub)
    end

    test "no key, no public key, and keys of the wrong size or form" do
      {pub, priv} = pair()
      assert {:error, :no_private_key} = ECDSAP384.sign("x", public_key: pub)
      assert {:error, :no_public_key} = ECDSAP384.sign("x", private_key: priv)

      assert {:error, {:private_key, :not_48_bytes}} =
               ECDSAP384.sign("x", private_key: "short", public_key: pub)

      <<4, point::binary>> = pub

      assert {:error, {:public_key, :not_97_bytes}} =
               ECDSAP384.sign("x", private_key: priv, public_key: <<2, point::binary>>)

      assert {:error, {:private_key, :unreadable}} =
               ECDSAP384.sign("x", private_key: fn -> raise "vault down" end, public_key: pub)
    end

    test "a key and a public key that are not a pair" do
      {_pub, priv} = pair()
      {other, _} = pair()

      assert {:error, {:public_key, :does_not_verify}} =
               ECDSAP384.sign("x", private_key: priv, public_key: other)
    end

    test "a service that signs with another key" do
      {pub, _priv} = pair()

      assert {:error, {:public_key, :does_not_verify}} =
               ECDSAP384.sign(@kms_message, remote: fn _ -> {:ok, @kms_der} end, public_key: pub)
    end

    test "a service answer that is not strict DER" do
      <<0x30, len, body::binary>> = @kms_der

      for bad <- [
            "not der",
            <<0x30, len + 1, body::binary, 0>>,
            @kms_der <> <<0>>,
            <<0x30, 6, 0x02, 1, 0, 0x02, 1, 1>>,
            <<0x30, 7, 0x02, 2, 0, 1, 0x02, 1, 1>>,
            <<0x30, 6, 0x02, 1, 0x80, 0x02, 1, 1>>,
            # s = 0
            <<0x30, 6, 0x02, 1, 1, 0x02, 1, 0>>,
            # r = n, the group order, and r = n + 1
            der_of(@n, 1),
            der_of(@n + 1, 1),
            # the long form of a length, which DER refuses for lengths under 128
            <<0x30, 0x81, 6, 0x02, 1, 1, 0x02, 1, 1>>
          ] do
        assert {:error, {:remote, :not_der}} =
                 ECDSAP384.sign(@kms_message,
                   remote: fn _ -> {:ok, bad} end,
                   public_key: @kms_pub
                 )
      end
    end

    test "a public point off the curve is refused before the service is asked" do
      <<4, x::binary-size(48), y0, yr::binary>> = @kms_pub
      me = self()
      remote = fn r -> send(me, {:asked, r}) && {:ok, @kms_der} end

      for off <- [<<4, x::binary, Bitwise.bxor(y0, 1), yr::binary>>, <<4, 0::768>>] do
        assert {:error, {:public_key, :not_on_curve}} =
                 ECDSAP384.sign(@kms_message, remote: remote, public_key: off)
      end

      refute_received {:asked, _}
    end

    test "an r or s shorter than 48 bytes is left-padded, and the signature still verifies" do
      {pub, priv} = pair()

      # About one ECDSA signature in 256 has an r under 2^376 (a leading zero byte).
      {der, r_len} =
        Stream.repeatedly(fn -> :crypto.sign(:ecdsa, :sha384, "pad", [priv, :secp384r1]) end)
        |> Stream.map(fn <<0x30, _, 0x02, lr, _::binary>> = d -> {d, lr} end)
        |> Enum.find(fn {_d, lr} -> lr < 48 end)

      assert r_len < 48

      assert {:ok, <<0, _::binary-size(95)>> = sig} =
               ECDSAP384.sign("pad", remote: fn _ -> {:ok, der} end, public_key: pub)

      assert der(sig) == der
      assert verify("pad", sig, pub)
    end

    test "the service's refusal, a raise, and a bad answer" do
      assert {:error, {:remote, {:error, :throttled}}} =
               ECDSAP384.sign("x", remote: fn _ -> {:error, :throttled} end, public_key: @kms_pub)

      assert {:error, {:remote, :raised}} =
               ECDSAP384.sign("x", remote: fn _ -> raise "boom" end, public_key: @kms_pub)

      assert {:error, {:remote, :bad_answer}} =
               ECDSAP384.sign("x", remote: fn _ -> :ok end, public_key: @kms_pub)

      assert {:error, {:remote, :not_a_function}} =
               ECDSAP384.sign("x", remote: :kms, public_key: @kms_pub)
    end

    test "arguments that are not a binary and a list" do
      assert {:error, :bad_arguments} = ECDSAP384.sign(:x, [])
      assert {:error, :bad_arguments} = ECDSAP384.sign("x", %{})
    end
  end
end
