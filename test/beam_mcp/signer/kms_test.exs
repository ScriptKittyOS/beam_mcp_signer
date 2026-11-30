# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.KMSTest do
  # KMS's wire shapes, offline: the inputs the three requests become, the response reading, and
  # the strict SPKI read, against the public keys AWS KMS returned on 2026-11-29 (rebuilt into
  # their SPKI here from the fixtures' raw keys and the one DER head each key type has).
  use ExUnit.Case, async: true

  alias BeamMCP.Signer.KMS

  @mldsa_pub "test/fixtures/mldsa87/aws_kms.json"
             |> File.read!()
             |> Jason.decode!()
             |> Map.fetch!("pk")
             |> Base.decode16!()
  @p384_pub "test/fixtures/ecdsap384/aws_kms.json"
            |> File.read!()
            |> Jason.decode!()
            |> Map.fetch!("public_key")
            |> Base.decode16!()

  # The SubjectPublicKeyInfo exactly as AWS KMS's GetPublicKey returned it on 2026-11-29, kept in
  # the fixtures beside the raw keys; nothing here is rebuilt from this module's own constants.
  @mldsa_spki "test/fixtures/mldsa87/aws_kms.json"
              |> File.read!()
              |> Jason.decode!()
              |> Map.fetch!("get_public_key_spki_base64")
              |> Base.decode64!()
  @p384_spki "test/fixtures/ecdsap384/aws_kms.json"
             |> File.read!()
             |> Jason.decode!()
             |> Map.fetch!("get_public_key_spki_base64")
             |> Base.decode64!()

  defp mldsa_spki, do: @mldsa_spki
  defp p384_spki, do: @p384_spki

  describe "sign_input/2" do
    test "each request becomes the Sign input KMS expects, the message base64" do
      assert KMS.sign_input("alias/k", {:raw, "abc"}) == %{
               "KeyId" => "alias/k",
               "Message" => "YWJj",
               "MessageType" => "RAW",
               "SigningAlgorithm" => "ML_DSA_SHAKE_256"
             }

      mu = :binary.copy(<<1>>, 64)

      assert %{"MessageType" => "EXTERNAL_MU", "SigningAlgorithm" => "ML_DSA_SHAKE_256"} =
               KMS.sign_input("k", {:external_mu, mu})

      digest = :crypto.hash(:sha384, "abc")

      assert %{"MessageType" => "DIGEST", "SigningAlgorithm" => "ECDSA_SHA_384", "Message" => m} =
               KMS.sign_input("k", {:digest, digest})

      assert Base.decode64!(m) == digest
    end

    test "a request no signer makes is a mistyped call, raised on" do
      for bad <- [
            {:raw, :binary.copy("a", 4097)},
            {:external_mu, "short"},
            {:digest, :crypto.hash(:sha256, "x")},
            {:other, "x"}
          ] do
        assert_raise ArgumentError, fn -> KMS.sign_input("k", bad) end
      end
    end
  end

  describe "signature/1" do
    test "the base64 Signature of a Sign response" do
      assert KMS.signature(%{"Signature" => "AQID", "KeyId" => "arn"}) == {:ok, <<1, 2, 3>>}
    end

    test "no Signature, or not base64" do
      for body <- [%{}, %{"Signature" => "not base64!"}, %{"Signature" => 3}, "x"] do
        assert KMS.signature(body) == {:error, :no_signature}
      end
    end
  end

  describe "public_key/1" do
    test "the SPKI KMS returns, for each key type, read to the bytes the signers take" do
      assert KMS.public_key(mldsa_spki()) == {:ok, {:ml_dsa_87, @mldsa_pub}}
      assert KMS.public_key(p384_spki()) == {:ok, {:ecdsa_p384, @p384_pub}}
      assert byte_size(mldsa_spki()) == 2614
      assert byte_size(p384_spki()) == 120
    end

    test "a GetPublicKey response, its KeySpec and KeyUsage held to the key" do
      ok = %{
        "PublicKey" => Base.encode64(mldsa_spki()),
        "KeySpec" => "ML_DSA_87",
        "KeyUsage" => "SIGN_VERIFY"
      }

      assert KMS.public_key(ok) == {:ok, {:ml_dsa_87, @mldsa_pub}}

      assert KMS.public_key(%{ok | "KeySpec" => "ECC_NIST_P384"}) == {:error, :unsupported_key}
      assert KMS.public_key(%{ok | "KeyUsage" => "ENCRYPT_DECRYPT"}) == {:error, :unsupported_key}
      assert KMS.public_key(%{ok | "PublicKey" => "%%"}) == {:error, :unsupported_key}
    end

    test "anything but the one DER encoding of each key is refused" do
      <<head::binary-size(23), 4, point::binary>> = p384_spki()

      for bad <- [
            "",
            mldsa_spki() <> <<0>>,
            binary_part(mldsa_spki(), 0, 2613),
            head <> <<2>> <> point,
            # ML-DSA-65's OID (…04 03 12) in an otherwise ML-DSA-87-shaped key
            :binary.replace(mldsa_spki(), <<0x04, 0x03, 0x13>>, <<0x04, 0x03, 0x12>>),
            # secp256r1's OID in place of secp384r1's
            :binary.replace(
              p384_spki(),
              <<0x2B, 0x81, 0x04, 0x00, 0x22>>,
              <<0x2B, 0x81, 0x04, 0x00, 0x0A>>
            )
          ] do
        assert KMS.public_key(bad) == {:error, :unsupported_key}
      end
    end
  end
end
