# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.MLDSA87 do
  @moduledoc """
  ML-DSA-87 (FIPS 204) over the canonical bytes, through OTP's `:crypto`: pure ML-DSA, the
  external interface, an empty context (the form RFC 9964 requires for COSE, algorithm -50).
  The same seam as `BeamMCP.Signer.Ed25519`, the same rules for the key, and one more option.

  The host hands in two keys on every call, in the options it passes to
  `BeamMCP.Connectome.Canonical.signature/3`, best as references:

      Canonical.signature(graph, BeamMCP.Signer.MLDSA87,
        private_key: fn -> seed end, public_key: fn -> public_key end, scheme: :mldsa87)

  `:private_key` is the 32-byte seed, RFC 9964's one private-key form. `:public_key` is the
  2,592-byte public key that seed derives. Both are required: `:crypto` signs from a seed but
  cannot derive the public key from one, so the host provisions the pair outside the VM and
  hands in both. Each is either the bytes or a zero-arity function returning them. **Pass
  functions**, for the reason `BeamMCP.Signer.Ed25519` gives: anything that prints the options
  prints the bytes of a key passed as bytes. Each function is called once per signature, and
  nothing is kept.

  This module reads those two options and nothing else: no environment variable, no file, no
  application config, no default key.

  **Every signature is checked before it is returned.** It must verify under the public key the
  host handed in, over exactly the bytes given, or the answer is
  `{:error, {:public_key, :does_not_verify}}` and no signature leaves this module: that is how a
  seed and a public key that are not a pair are caught, which `:crypto` cannot tell otherwise.
  And the same signature over the bytes with one bit flipped must not verify, or the answer is
  `{:error, :self_check_failed}`: a verifier that accepts anything would make the first check
  worthless. Two verifies per signature, the cost of returning only signatures that verify.

  **Hedged signing.** OpenSSL draws fresh randomness for every signature from its DRBG, and
  `:crypto` cannot select FIPS 204's deterministic variant: two signatures of the same bytes
  with the same key differ, and both verify. A byte-exact signature cannot be a test vector.

  The signature is 4,627 bytes. A verifier checks it with
  `:crypto.verify(:mldsa87, :none, canonical_bytes, signature, public_key)`, or with any
  FIPS 204 implementation, pure ML-DSA-87 with an empty context.

  **A key held elsewhere: `:remote`.** In place of `:private_key`, a host whose key lives in a
  KMS or an HSM passes `remote:`, a one-argument function that asks that service to sign. This
  module never sees the key and holds no credential, client or connection: the function is the
  host's, and it is called with one of

    * `{:raw, bytes}` -- sign `bytes` as FIPS 204's ML-DSA.Sign does (AWS KMS: `MessageType`
      `RAW`, `SigningAlgorithm` `ML_DSA_SHAKE_256`);
    * `{:external_mu, mu}` -- sign the 64-byte μ of FIPS 204 Algorithm 7, which this module
      computes as SHAKE256(SHAKE256(pk, 64) || 0x00 || 0x00 || M, 64): pure ML-DSA, the empty
      context (AWS KMS: `MessageType` `EXTERNAL_MU`). The message never leaves the host;

  and answers `{:ok, signature}` or `{:error, reason}`. `:mu` chooses: `:auto` (the default)
  sends `{:raw, bytes}` for 1 to 4,096 bytes, AWS KMS's limits for a raw message, and
  `{:external_mu, mu}` otherwise; `:always` sends μ every time (a key that takes only μ, or a
  host that sends no content out); `:never` sends the bytes every time, whatever their size,
  for a service without KMS's limit (AWS KMS itself refuses more than 4,096). The two forms give
  signatures that verify alike: measured against AWS KMS on 2026-11-29, both verify under
  `:crypto`'s pure ML-DSA-87 in FIPS mode. The answer is checked exactly as a local signature
  is, under `:public_key`, which is required here too, so a service that signs with another key
  or another context is caught on its first call.

  **Where it runs.** ML-DSA-87 needs an OTP whose `:crypto` is linked to OpenSSL 3.5 or later
  (OTP 28.1 and later; OTP 28.0 has none). Elsewhere every call is answered
  `{:error, :crypto_refused}`, as it is in FIPS mode under a provider that does not approve
  ML-DSA. In FIPS mode under one that does, OpenSSL's configuration must itself set
  `default_properties = fips=yes`; OTP's `fips_mode` alone leaves the signature unavailable.
  """

  @behaviour BeamMCP.Signer

  @private_key_bytes 32
  @public_key_bytes 2592
  @signature_bytes 4627
  @raw_limit 4096

  @typedoc "The 32-byte ML-DSA-87 seed, or a zero-arity function returning it."
  @type private_key :: <<_::256>> | (-> <<_::256>>)

  @typedoc "The 2,592-byte ML-DSA-87 public key, or a zero-arity function returning it."
  @type public_key :: <<_::20_736>> | (-> <<_::20_736>>)

  @doc """
  Signs `canonical_bytes` with the seed at `opts[:private_key]`, or through the function at
  `opts[:remote]`, checked against the public key at `opts[:public_key]`.

  Returns `{:ok, signature}` (4,627 bytes) or `{:error, reason}`:

    * `:no_private_key`, `:no_public_key` -- the option is absent (the private key is
      looked for first);
    * `{:private_key, :not_32_bytes}`, `{:public_key, :not_2592_bytes}` -- present, and not
      that size, or a function returning something else;
    * `{:private_key, :unreadable}`, `{:public_key, :unreadable}` -- a function that raises,
      throws or exits;
    * `:bad_arguments` -- `canonical_bytes` is not a binary, or `opts` is not a list, or is an
      improper list whose end is reached before both keys;
    * `:crypto_refused` -- `:crypto` will not sign or verify ML-DSA-87 here;
    * `{:public_key, :does_not_verify}` -- the signature does not verify under the public key:
      the two keys are not a pair;
    * `:self_check_failed` -- the signature also verifies over different bytes;
    * `:private_key_and_remote` -- both are given: one key, held in one place;
    * `{:remote, :not_a_function}` -- `:remote` is not a one-argument function;
    * `{:mu, :invalid}` -- with `:remote`, `:mu` is not `:auto`, `:always` or `:never` (with
      `:private_key` the option is not read);
    * `{:remote, {:error, reason}}` -- the function answered `{:error, reason}`. The reason is
      the host's, passed back as it came: this module does not read or clean it, so a host
      whose client errors carry request details or credentials drops them in its function;
    * `{:remote, :raised}` -- it raised, threw or exited (the reason dropped unread);
    * `{:remote, :bad_answer}` -- it answered anything but `{:ok, binary}` or `{:error, _}`;
    * `{:remote, :not_4627_bytes}` -- it answered a signature of another size.

  Answers, not raises, for `BeamMCP.Signer.Ed25519`'s reason: an exception is printed with the
  values it was raised over, and the options hold the keys. No answer carries a byte of either
  key. Every other option is the host's and is not read.
  """
  @impl BeamMCP.Signer
  @spec sign(binary(), keyword()) ::
          {:ok, binary()}
          | {:error,
             :no_private_key
             | :no_public_key
             | {:private_key, :not_32_bytes | :unreadable}
             | {:public_key, :not_2592_bytes | :unreadable | :does_not_verify}
             | :bad_arguments
             | :crypto_refused
             | :self_check_failed
             | :private_key_and_remote
             | {:mu, :invalid}
             | {:remote, term()}}
  def sign(canonical_bytes, opts) when is_binary(canonical_bytes) and is_list(opts) do
    with {:ok, source} <- fetch_source(opts),
         {:ok, public} <- fetch_key(opts, :public_key),
         {:ok, source} <- read_source(source, opts),
         {:ok, public} <- read(public, :public_key, @public_key_bytes, :not_2592_bytes) do
      sign_checked(canonical_bytes, source, public)
    end
  end

  def sign(_canonical_bytes, _opts), do: {:error, :bad_arguments}

  # The first `{name, key}` entry, walked here for the reason `BeamMCP.Signer.Ed25519` walks
  # its own: `Keyword.fetch/2` raises, key in view, on an improper list.
  # The key's source: a seed here, or a function that signs where the key is held. A list
  # naming neither is answered `:no_private_key`, as before `:remote` existed. The look for
  # `:remote` stops quietly at an improper tail, so a list `fetch_key/2` accepts is not
  # refused by it.
  defp fetch_source(opts) do
    case {fetch_key(opts, :private_key), find(opts, :remote)} do
      {{:ok, _seed}, {:ok, _remote}} -> {:error, :private_key_and_remote}
      {{:ok, seed}, :none} -> {:ok, {:seed, seed}}
      {{:error, :no_private_key}, {:ok, remote}} -> {:ok, {:remote, remote}}
      {{:error, reason}, _} -> {:error, reason}
    end
  end

  defp find([{name, value} | _], name), do: {:ok, value}
  defp find([_ | rest], name), do: find(rest, name)
  defp find(_end, _name), do: :none

  defp read_source({:seed, seed}, _opts) do
    with {:ok, seed} <- read(seed, :private_key, @private_key_bytes, :not_32_bytes),
         do: {:ok, {:seed, seed}}
  end

  defp read_source({:remote, remote}, opts) when is_function(remote, 1) do
    case find(opts, :mu) do
      :none -> {:ok, {:remote, remote, :auto}}
      {:ok, mode} when mode in [:auto, :always, :never] -> {:ok, {:remote, remote, mode}}
      {:ok, _other} -> {:error, {:mu, :invalid}}
    end
  end

  defp read_source({:remote, _not_a_function}, _opts), do: {:error, {:remote, :not_a_function}}

  defp fetch_key([{name, key} | _], name), do: {:ok, key}
  defp fetch_key([_ | rest], name), do: fetch_key(rest, name)
  defp fetch_key([], :private_key), do: {:error, :no_private_key}
  defp fetch_key([], :public_key), do: {:error, :no_public_key}
  defp fetch_key(_improper_tail, _name), do: {:error, :bad_arguments}

  # A reference is called here and nowhere else, once per signature; what it raises, throws or
  # exits is the host's code reading the key, and its report can print the key: answered as
  # unreadable, the reason dropped unread.
  defp read(key, name, size, wrong_size) do
    case resolve(key) do
      {:ok, bytes} when is_binary(bytes) and byte_size(bytes) == size -> {:ok, bytes}
      {:ok, _other} -> {:error, {name, wrong_size}}
      :unreadable -> {:error, {name, :unreadable}}
    end
  end

  defp resolve(key) when is_function(key, 0) do
    {:ok, key.()}
  catch
    _kind, _reason -> :unreadable
  end

  defp resolve(key), do: {:ok, key}

  # Sign, then verify: under the host's public key over these bytes (a pair), and not over
  # bytes one bit away (a verifier that means it). `:crypto` raises where OpenSSL will not sign
  # or verify ML-DSA-87 (an OpenSSL before 3.5, OTP 28.0, a FIPS provider without it), with the
  # call's arguments, the seed among them, in the report: answered, the reason dropped unread.
  # A remote signature is held to the same two verifies: the service is trusted for nothing.
  defp sign_checked(canonical_bytes, source, public) do
    with {:ok, signature} <- produce(source, canonical_bytes, public) do
      check(canonical_bytes, signature, public)
    end
  end

  defp produce({:seed, seed}, canonical_bytes, _public) do
    {:ok, :crypto.sign(:mldsa87, :none, canonical_bytes, {:seed, seed})}
  catch
    _kind, _reason -> {:error, :crypto_refused}
  end

  defp produce({:remote, remote, mode}, canonical_bytes, public) do
    with {:ok, request} <- request(mode, canonical_bytes, public) do
      case call(remote, request) do
        {:answered, {:ok, sig}} when is_binary(sig) and byte_size(sig) == @signature_bytes ->
          {:ok, sig}

        {:answered, {:ok, sig}} when is_binary(sig) ->
          {:error, {:remote, :not_4627_bytes}}

        {:answered, {:error, reason}} ->
          {:error, {:remote, {:error, reason}}}

        {:answered, _other} ->
          {:error, {:remote, :bad_answer}}

        :raised ->
          {:error, {:remote, :raised}}
      end
    end
  end

  # AWS KMS signs a raw message of 1 to 4,096 bytes; outside that only μ fits. `:never` is for a
  # service without that limit, and sends the bytes whatever their size.
  defp request(:never, bytes, _public), do: {:ok, {:raw, bytes}}

  defp request(:auto, bytes, _public)
       when byte_size(bytes) >= 1 and byte_size(bytes) <= @raw_limit,
       do: {:ok, {:raw, bytes}}

  defp request(_auto_or_always, bytes, public), do: external_mu(bytes, public)

  # FIPS 204 Algorithm 2 builds M' = 0x00 || len(ctx) || ctx || M; the context is empty
  # (RFC 9964), so M' = 0x00 0x00 || M. Algorithm 7 then takes tr = H(pk, 64) and
  # μ = H(tr || M', 64), H being SHAKE256. `:crypto.hash_xof/3` counts its length in bits.
  defp external_mu(bytes, public) do
    tr = :crypto.hash_xof(:shake256, public, 512)
    {:ok, {:external_mu, :crypto.hash_xof(:shake256, [tr, <<0, 0>>, bytes], 512)}}
  catch
    _kind, _reason -> {:error, :crypto_refused}
  end

  # What the host's function raises, throws or exits is its own code calling its service, and
  # its report can print the request: answered as raised, the reason dropped unread. The answer
  # is tagged so a function that answers `{:error, :raised}` is told apart from one that raised.
  defp call(remote, request) do
    {:answered, remote.(request)}
  catch
    _kind, _reason -> :raised
  end

  defp check(canonical_bytes, signature, public) do
    cond do
      not :crypto.verify(:mldsa87, :none, canonical_bytes, signature, public) ->
        {:error, {:public_key, :does_not_verify}}

      :crypto.verify(:mldsa87, :none, one_bit_away(canonical_bytes), signature, public) ->
        {:error, :self_check_failed}

      true ->
        {:ok, signature}
    end
  catch
    _kind, _reason -> {:error, :crypto_refused}
  end

  # The lowest bit of the first byte flipped; the empty message has no bit, so its neighbour is
  # one zero byte.
  defp one_bit_away(<<first, rest::binary>>), do: <<Bitwise.bxor(first, 1), rest::binary>>
  defp one_bit_away(<<>>), do: <<0>>
end
