# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.ECDSAP384 do
  @moduledoc """
  ECDSA over P-384 with SHA-384 (FIPS 186-5) over the canonical bytes: the signature a
  FIPS-validated module approves on a host where OTP's `:crypto` refuses EdDSA in FIPS mode,
  and the one a FIPS 140-3 Level 3 key service such as AWS KMS signs with today. The same seam
  as `BeamMCP.Signer.Ed25519`.

      Canonical.signature(graph, BeamMCP.Signer.ECDSAP384,
        remote: kms_sign, public_key: fn -> public_key end)

  **The key, in one of two places:**

    * `:private_key` -- the 48-byte private scalar, or a zero-arity function returning it,
      signed with here through `:crypto`;
    * `:remote` -- a one-argument function, the host's, that asks a KMS or an HSM to sign.
      It is called with `{:digest, sha384}`, the 48-byte SHA-384 of the bytes, computed here
      (AWS KMS: `MessageType` `DIGEST`, `SigningAlgorithm` `ECDSA_SHA_384`), and answers
      `{:ok, der}` with the signature in DER, KMS's form, or `{:error, reason}`. The bytes
      never leave the host. This module holds no credential, client or connection.

  `:public_key` is required either way: the 97-byte uncompressed point (`0x04 || x || y`;
  from AWS KMS, the last 97 bytes of `GetPublicKey`'s SubjectPublicKeyInfo), or a zero-arity
  function returning it. **Pass functions** for keys, for `BeamMCP.Signer.Ed25519`'s reason.

  **Every signature is checked before it is returned**, as `BeamMCP.Signer.MLDSA87` checks its
  own: it must verify under the public key over exactly the bytes given, and must not over
  bytes one bit away. A key and a public key that are not a pair, or a service that signs with
  another key, are caught on the first call.

  **What comes back** is 96 bytes, `r || s`, each 48 bytes big-endian: the fixed form COSE
  (ESP384, -51, RFC 9864's fully specified name for ECDSA with P-384 and SHA-384) and JOSE use. ECDSA signatures are not unique: `s` is not normalised (neither
  OpenSSL nor KMS makes it low), and `(r, n - s)` verifies too, so a signature's bytes are no
  identifier for what was signed. A DER signature is read strictly (minimal integers, nothing after
  them) and anything else is refused. A verifier holding DER rebuilds it from `r` and `s`.

  Measured against AWS KMS on 2026-11-29: an `ECDSA_SHA_384` signature over a local SHA-384
  digest verifies under `:crypto.verify(:ecdsa, :sha384, ...)` in FIPS mode on OpenSSL FIPS
  provider 3.5.9 (CMVP #5586).
  """

  @behaviour BeamMCP.Signer

  import Bitwise, only: [bxor: 2]

  @private_key_bytes 48
  @public_key_bytes 97
  @scalar_bytes 48
  # The order of the P-384 group (FIPS 186-5 / SP 800-186): r and s are in 1..n-1.
  @n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

  @typedoc "The 48-byte P-384 private scalar, or a zero-arity function returning it."
  @type private_key :: <<_::384>> | (-> <<_::384>>)

  @typedoc "The 97-byte uncompressed P-384 public point, or a zero-arity function returning it."
  @type public_key :: <<_::776>> | (-> <<_::776>>)

  @doc """
  Signs `canonical_bytes` with the key at `opts[:private_key]`, or through `opts[:remote]`,
  checked against `opts[:public_key]`.

  Returns `{:ok, signature}` (96 bytes, `r || s`) or `{:error, reason}`:

    * `:no_private_key`, `:no_public_key` -- absent (the private key, or `:remote`, is looked
      for first);
    * `:private_key_and_remote` -- both are given;
    * `{:private_key, :not_48_bytes}`, `{:public_key, :not_97_bytes}` -- not that size, or a
      function returning something else (a public key not starting `0x04` is not 97 bytes of
      an uncompressed point and is answered the same);
    * `{:private_key, :unreadable}`, `{:public_key, :unreadable}` -- a function that raises,
      throws or exits;
    * `{:public_key, :not_on_curve}` -- 97 bytes that are not a point of P-384, refused before
      the key is used or the service asked;
    * `{:remote, :not_a_function}`, `{:remote, {:error, reason}}`, `{:remote, :raised}`,
      `{:remote, :bad_answer}` -- as `BeamMCP.Signer.MLDSA87` answers them;
    * `{:remote, :not_der}` -- the service answered bytes that are not a strict DER ECDSA
      signature for P-384;
    * `:bad_arguments`, `:crypto_refused`, `{:public_key, :does_not_verify}`,
      `:self_check_failed` -- as `BeamMCP.Signer.MLDSA87` answers them.

  Answers, not raises; no answer carries a key byte. Every other option is the host's.
  """
  @impl BeamMCP.Signer
  @spec sign(binary(), keyword()) :: {:ok, <<_::768>>} | {:error, term()}
  def sign(canonical_bytes, opts) when is_binary(canonical_bytes) and is_list(opts) do
    with {:ok, source} <- fetch_source(opts),
         {:ok, public} <- fetch(opts, :public_key, :no_public_key),
         {:ok, source} <- read_source(source),
         {:ok, public} <- read_public(public),
         {:ok, der} <- produce(source, canonical_bytes),
         {:ok, signature} <- raw(der, source) do
      check(canonical_bytes, der, signature, public)
    end
  end

  def sign(_canonical_bytes, _opts), do: {:error, :bad_arguments}

  defp fetch_source(opts) do
    case {fetch(opts, :private_key, :no_private_key), find(opts, :remote)} do
      {{:ok, _key}, {:ok, _remote}} -> {:error, :private_key_and_remote}
      {{:ok, key}, :none} -> {:ok, {:key, key}}
      {{:error, :no_private_key}, {:ok, remote}} -> {:ok, {:remote, remote}}
      {{:error, reason}, _} -> {:error, reason}
    end
  end

  # The first `{name, value}` entry, walked for `BeamMCP.Signer.Ed25519`'s reason: `Keyword`
  # raises, key in view, on an improper list. `find/2` stops quietly at an improper tail.
  defp fetch([{name, value} | _], name, _missing), do: {:ok, value}
  defp fetch([_ | rest], name, missing), do: fetch(rest, name, missing)
  defp fetch([], _name, missing), do: {:error, missing}
  defp fetch(_improper_tail, _name, _missing), do: {:error, :bad_arguments}

  defp find([{name, value} | _], name), do: {:ok, value}
  defp find([_ | rest], name), do: find(rest, name)
  defp find(_end, _name), do: :none

  defp read_source({:key, key}) do
    case resolve(key) do
      {:ok, bytes} when is_binary(bytes) and byte_size(bytes) == @private_key_bytes ->
        {:ok, {:key, bytes}}

      {:ok, _other} ->
        {:error, {:private_key, :not_48_bytes}}

      :unreadable ->
        {:error, {:private_key, :unreadable}}
    end
  end

  defp read_source({:remote, remote}) when is_function(remote, 1), do: {:ok, {:remote, remote}}
  defp read_source({:remote, _other}), do: {:error, {:remote, :not_a_function}}

  defp read_public(public) do
    case resolve(public) do
      {:ok, <<4, _point::binary-size(@public_key_bytes - 1)>> = bytes} -> on_curve(bytes)
      {:ok, _other} -> {:error, {:public_key, :not_97_bytes}}
      :unreadable -> {:error, {:public_key, :unreadable}}
    end
  end

  # A point off P-384 is refused before any key is used or any service is asked (and billed):
  # a verify of a dummy signature answers false for a point on the curve and raises for one off
  # it (measured on OpenSSL 3.5.9, FIPS mode on provider 3.5.9 and off).
  @probe_der <<0x30, 6, 0x02, 1, 1, 0x02, 1, 1>>

  defp on_curve(point) do
    case :crypto.verify(:ecdsa, :sha384, <<>>, @probe_der, [point, :secp384r1]) do
      false -> {:ok, point}
      _true_cannot_happen -> {:error, {:public_key, :not_on_curve}}
    end
  catch
    _kind, _reason -> {:error, {:public_key, :not_on_curve}}
  end

  # A reference is called here, once per signature; what it raises, throws or exits is the
  # host's code reading the key: answered as unreadable, the reason dropped unread.
  defp resolve(key) when is_function(key, 0) do
    {:ok, key.()}
  catch
    _kind, _reason -> :unreadable
  end

  defp resolve(key), do: {:ok, key}

  # `:crypto` raises where OpenSSL will not sign (a FIPS provider without P-384, no `:crypto`),
  # with the key among the call's arguments: answered, the reason dropped unread.
  defp produce({:key, key}, bytes) do
    {:ok, :crypto.sign(:ecdsa, :sha384, bytes, [key, :secp384r1])}
  catch
    _kind, _reason -> {:error, :crypto_refused}
  end

  defp produce({:remote, remote}, bytes) do
    with {:ok, digest} <- sha384(bytes) do
      case call(remote, {:digest, digest}) do
        {:answered, {:ok, der}} when is_binary(der) -> {:ok, der}
        {:answered, {:error, reason}} -> {:error, {:remote, {:error, reason}}}
        {:answered, _other} -> {:error, {:remote, :bad_answer}}
        :raised -> {:error, {:remote, :raised}}
      end
    end
  end

  defp sha384(bytes) do
    {:ok, :crypto.hash(:sha384, bytes)}
  catch
    _kind, _reason -> {:error, :crypto_refused}
  end

  defp call(remote, request) do
    {:answered, remote.(request)}
  catch
    _kind, _reason -> :raised
  end

  # ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (RFC 3279), strictly: the short
  # length form (a P-384 signature is at most 104 bytes), each integer minimal and positive,
  # nothing after the sequence, r and s in 1..n-1.
  defp raw(der, source) do
    with <<0x30, len, body::binary-size(len)>> when len < 128 <- der,
         <<0x02, lr, r::binary-size(lr), 0x02, ls, s::binary-size(ls)>> <- body,
         {:ok, r} <- scalar(r),
         {:ok, s} <- scalar(s) do
      {:ok,
       <<r::unsigned-big-size(@scalar_bytes)-unit(8),
         s::unsigned-big-size(@scalar_bytes)-unit(8)>>}
    else
      _ -> {:error, not_der(source)}
    end
  end

  defp not_der({:remote, _}), do: {:remote, :not_der}
  defp not_der({:key, _}), do: :crypto_refused

  defp scalar(<<0, next, _::binary>>) when next < 0x80, do: :error
  defp scalar(<<first, _::binary>>) when first >= 0x80, do: :error

  defp scalar(bytes) when byte_size(bytes) >= 1 and byte_size(bytes) <= @scalar_bytes + 1 do
    case :binary.decode_unsigned(bytes) do
      v when v >= 1 and v < @n -> {:ok, v}
      _ -> :error
    end
  end

  defp scalar(_bytes), do: :error

  defp check(bytes, der, signature, public) do
    cond do
      not :crypto.verify(:ecdsa, :sha384, bytes, der, [public, :secp384r1]) ->
        {:error, {:public_key, :does_not_verify}}

      :crypto.verify(:ecdsa, :sha384, one_bit_away(bytes), der, [public, :secp384r1]) ->
        {:error, :self_check_failed}

      true ->
        {:ok, signature}
    end
  catch
    _kind, _reason -> {:error, :crypto_refused}
  end

  defp one_bit_away(<<first, rest::binary>>), do: <<bxor(first, 1), rest::binary>>
  defp one_bit_away(<<>>), do: <<0>>
end
