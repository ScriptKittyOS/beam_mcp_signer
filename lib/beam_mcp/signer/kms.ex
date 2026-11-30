# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.KMS do
  @moduledoc """
  AWS KMS's wire shapes for a `remote:` signer, and nothing that talks to AWS. This package holds
  no credential, HTTP client or SDK: the host's own client sends the request (aws-elixir,
  ex_aws_kms, the AWS CLI, a sidecar), so FIPS endpoints, credentials, retries and timeouts stay
  the host's, and this package keeps no dependency beyond OTP.

  With aws-elixir, for example:

      {:ok, key, _} = AWS.KMS.get_public_key(client, %{"KeyId" => key_id})
      {:ok, {:ml_dsa_87, public_key}} = BeamMCP.Signer.KMS.public_key(key)

      remote = fn request ->
        with {:ok, body, _response} <-
               AWS.KMS.sign(client, BeamMCP.Signer.KMS.sign_input(key_id, request)) do
          BeamMCP.Signer.KMS.signature(body)
        end
      end

      BeamMCP.Signer.COSE.sign(canonical_bytes,
        remote: remote, public_key: public_key, issuer: "box-17")

  A client pointed at a FIPS endpoint (`kms-fips.<region>.amazonaws.com`, in both GovCloud
  regions too) is the host's configuration.

  The three requests the signers make become these `Sign` inputs:

  | request (from)                         | `MessageType` | `SigningAlgorithm`  |
  |----------------------------------------|---------------|---------------------|
  | `{:raw, bytes}` (`MLDSA87`, at most 4,096 bytes) | `RAW`  | `ML_DSA_SHAKE_256`  |
  | `{:external_mu, mu}` (`MLDSA87`, 64 bytes)       | `EXTERNAL_MU` | `ML_DSA_SHAKE_256` |
  | `{:digest, sha384}` (`ECDSAP384`, 48 bytes)      | `DIGEST` | `ECDSA_SHA_384`   |

  Measured against AWS KMS on 2026-11-29 (us-east-1): each of the three signs, and each
  signature verifies under `:crypto` in FIPS mode on OpenSSL FIPS provider 3.5.9. The signers
  verify every signature they return, so a key the host did not mean, or a service that signs
  something else, is caught on the first call.
  """

  @mldsa87_spki_head <<0x30, 0x82, 0x0A, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                       0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0A, 0x21, 0x00>>
  @p384_spki_head <<0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                    0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00>>

  @typedoc "A request a signer's `remote:` function is called with."
  @type request :: {:raw, binary()} | {:external_mu, <<_::512>>} | {:digest, <<_::384>>}

  @doc """
  The `Sign` input for `request` under `key_id` (a key id, key ARN, alias name or alias ARN),
  with the message base64-encoded as the KMS JSON API carries a blob.

  Raises `ArgumentError` for a request no signer in this package makes (a raw message over
  4,096 bytes, μ that is not 64 bytes, a digest that is not 48), which is a host's own call
  mistyped, not an answer from KMS.
  """
  @spec sign_input(String.t(), request()) :: %{String.t() => String.t()}
  def sign_input(key_id, {:raw, bytes}) when is_binary(key_id) and byte_size(bytes) <= 4096,
    do: input(key_id, bytes, "RAW", "ML_DSA_SHAKE_256")

  def sign_input(key_id, {:external_mu, <<_::512>> = mu}) when is_binary(key_id),
    do: input(key_id, mu, "EXTERNAL_MU", "ML_DSA_SHAKE_256")

  def sign_input(key_id, {:digest, <<_::384>> = digest}) when is_binary(key_id),
    do: input(key_id, digest, "DIGEST", "ECDSA_SHA_384")

  def sign_input(_key_id, _request),
    do: raise(ArgumentError, "not a request a BeamMCP.Signer remote is called with")

  defp input(key_id, message, type, algorithm) do
    %{
      "KeyId" => key_id,
      "Message" => Base.encode64(message),
      "MessageType" => type,
      "SigningAlgorithm" => algorithm
    }
  end

  @doc """
  The signature from a decoded `Sign` response: `{:ok, bytes}`, or `{:error, :no_signature}`
  when the body carries no base64 `Signature`. The signer that asked checks the bytes.
  """
  @spec signature(term()) :: {:ok, binary()} | {:error, :no_signature}
  def signature(%{"Signature" => b64}) when is_binary(b64) do
    case Base.decode64(b64) do
      {:ok, bytes} -> {:ok, bytes}
      :error -> {:error, :no_signature}
    end
  end

  def signature(_body), do: {:error, :no_signature}

  @doc """
  The public key a signer takes, from a decoded `GetPublicKey` response or from its DER
  SubjectPublicKeyInfo: `{:ok, {:ml_dsa_87, public_key}}` (the 2,592 bytes `MLDSA87` and `COSE`
  take), `{:ok, {:ecdsa_p384, point}}` (the 97-byte point `ECDSAP384` takes), or
  `{:error, :unsupported_key}`.

  Read strictly: the SPKI must be exactly the one DER encoding of an id-ML-DSA-87 key (FIPS 204,
  RFC 9881: no parameters) or of an id-ecPublicKey on secp384r1 with an uncompressed point. A
  response whose `KeySpec` or `KeyUsage` says otherwise (`ML_DSA_87` or `ECC_NIST_P384`,
  `SIGN_VERIFY`) is refused too.
  """
  @spec public_key(binary() | map()) ::
          {:ok, {:ml_dsa_87, <<_::20_736>>} | {:ecdsa_p384, <<_::776>>}}
          | {:error, :unsupported_key}
  def public_key(%{"PublicKey" => b64} = response) when is_binary(b64) do
    with {:ok, der} <- decode(b64),
         {:ok, {kind, _key}} = found <- public_key(der),
         :ok <- usage(response, kind) do
      found
    end
  end

  def public_key(<<@mldsa87_spki_head, key::binary-size(2592)>>), do: {:ok, {:ml_dsa_87, key}}

  def public_key(<<@p384_spki_head, 4, point::binary-size(96)>>),
    do: {:ok, {:ecdsa_p384, <<4, point::binary>>}}

  def public_key(_other), do: {:error, :unsupported_key}

  defp decode(b64) do
    case Base.decode64(b64) do
      {:ok, der} -> {:ok, der}
      :error -> {:error, :unsupported_key}
    end
  end

  @specs %{ml_dsa_87: "ML_DSA_87", ecdsa_p384: "ECC_NIST_P384"}

  defp usage(response, kind) do
    spec = Map.get(response, "KeySpec", Map.fetch!(@specs, kind))
    use = Map.get(response, "KeyUsage", "SIGN_VERIFY")

    if spec == Map.fetch!(@specs, kind) and use == "SIGN_VERIFY",
      do: :ok,
      else: {:error, :unsupported_key}
  end
end
