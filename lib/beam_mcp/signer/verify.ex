# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.Verify do
  @moduledoc """
  Checks what this package signs: raw signatures over the same bytes, under a policy that
  names every algorithm that must verify, and the two carriers, `BeamMCP.Signer.COSE`'s
  statement and `BeamMCP.Signer.COSE.HashEnvelope`'s envelope.

      Verify.signatures(canonical_bytes,
        %{mldsa87: ml_dsa_signature, ecdsa_p384_sha384: p384_signature},
        require: [:mldsa87, :ecdsa_p384_sha384],
        keys: %{mldsa87: ml_dsa_public_key, ecdsa_p384_sha384: p384_public_key})

  **Why a policy, and why it is all-of.** A host that signs with two keys, one ML-DSA-87 and
  one ECDSA P-384, has readers who rely on different ones: one accepts only the post-quantum
  signature, one only the signature its validated module approves, one both. A verifier that
  accepts "whatever verifies" serves none of them: strip the signature a reader relies on and
  the other still passes. So the caller names, in `:require`, every scheme that must verify,
  and nothing else counts. There is no any-of: it cannot be written.

  The scheme names are beam_mcp's (`BeamMCP.Connectome.Canonical.scheme()`): `:mldsa87`
  (ML-DSA-87, FIPS 204, pure, empty context) and `:ecdsa_p384_sha384` (ECDSA over P-384 with
  SHA-384, FIPS 186-5, the 96-byte `r || s` form). `:ed25519` may appear among the signatures
  and is reported as unchecked, never required: OTP's `:crypto` refuses EdDSA in FIPS mode,
  and NIST IR 8547 deprecates it after 2030.

  **The key is the caller's to trust.** Every function here answers whether a signature
  verifies under the key it is given. Whether that key belongs to the party the caller thinks
  it does is the caller's key registry's question, as it is for every verifier.

  **The carriers** are judged under the N6 profile (v0.1, a draft, provisional), and a refusal
  is named by the profile's code (§9.4): the strict decode first (`:truncated`,
  `:noncanonical`, ...), then the carrier, the protected header (`:header_missing`,
  `:typ_unexpected`, `:kid_not_thumbprint`, ...), the signature (`:signature_invalid`), and,
  for a statement, its body. The bytes a carrier names by digest are checked last, so a
  carrier is never verified against bytes taken on trust: `cose/3` takes the canonical bytes,
  `hash_envelope/3` the artifact or its digest.

  Answers, not raises, as the signers answer; no answer carries a key byte. Nothing is read
  but the arguments: no environment variable, file, configuration or default.
  """

  alias BeamMCP.Signer.COSE.{CBOR, Decode, Keys, Text}

  @schemes [:mldsa87, :ecdsa_p384_sha384]
  @known @schemes ++ [:ed25519]

  @mldsa_public 2592
  @mldsa_signature 4627
  @p384_public 97
  # The order of the P-384 group (FIPS 186-5 / SP 800-186): r and s are in 1..n-1.
  @n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

  @single_schema 0xFFFF0003
  @alg -50

  @statement_schema 0x85000101
  @statement_typ "application/vnd.example.b85.connectome.v0+cose"
  @statement_media "application/json"
  @statement_labels [1, 4, 16]

  @envelope_required [1, 4, 16, 258, 259]
  @envelope_labels [1, 2, 4, 16, 258, 259, 260]
  @digests %{-43 => {:sha384, 48}, -44 => {:sha512, 64}}
  @media_type ~r/\A[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\z/
  @location ~r/\A[\x21-\x7e]{1,2048}\z/

  @typedoc "A scheme a policy may require."
  @type scheme :: :mldsa87 | :ecdsa_p384_sha384

  @typedoc "Why one required scheme did not verify."
  @type scheme_reason ::
          :no_signature
          | :no_key
          | :key_unreadable
          | :key_invalid
          | :signature_encoding
          | :signature_invalid

  @doc """
  Checks the signatures over `bytes` that `opts[:require]` names, each under its key.

  `signatures` is a map from scheme to signature bytes: `:mldsa87` 4,627 bytes;
  `:ecdsa_p384_sha384` 96 bytes, `r || s`, each 48 bytes big-endian and in 1..n-1 (a host
  holding DER rebuilds it from `r` and `s`); `:ed25519` accepted and never checked.

  Options, both required:

    * `:require` -- a non-empty list of distinct schemes, `[:mldsa87]`,
      `[:ecdsa_p384_sha384]` or both. Each must have a signature and a key, and verify.
    * `:keys` -- a map from scheme to public key, the bytes or a zero-arity function returning
      them: `:mldsa87` 2,592 bytes; `:ecdsa_p384_sha384` the 97-byte uncompressed point
      (`0x04 || x || y`), which must be on the curve.

  Returns `{:ok, %{verified: required, unchecked: others}}`, `others` the schemes present in
  `signatures` that the policy does not name, sorted; or `{:error, reason}`:

    * `{scheme, reason}` -- the first required scheme, in `:require`'s order, that did not
      verify: `:no_signature`, `:no_key`, `:key_unreadable` (a function that raised, threw or
      exited), `:key_invalid` (not that size, or not a point of P-384), `:signature_encoding`
      (not that size, or `r` or `s` out of range), `:signature_invalid`;
    * `{:require, :invalid}` -- absent, empty, not a list, repeated, or naming a scheme that
      cannot be required (`:ed25519` included);
    * `{:signatures, :invalid}`, `{:keys, :invalid}` -- not a map, or a key that names no
      scheme;
    * `:crypto_refused` -- `:crypto` will not verify that algorithm here (OTP 28.0, an
      OpenSSL before 3.5, a FIPS provider without it);
    * `:bad_arguments` -- `bytes` is not a binary, or `opts` is not a list.
  """
  @spec signatures(binary(), map(), keyword()) ::
          {:ok, %{verified: [scheme()], unchecked: [atom()]}} | {:error, term()}
  def signatures(bytes, signatures, opts) when is_binary(bytes) and is_list(opts) do
    with {:ok, require} <- Keys.fetch(opts, :require, {:require, :invalid}),
         {:ok, keys} <- Keys.fetch(opts, :keys, {:keys, :invalid}),
         :ok <- policy(require),
         :ok <- scheme_map(signatures, :signatures),
         :ok <- scheme_map(keys, :keys),
         :ok <- each(require, bytes, signatures, keys) do
      unchecked = signatures |> Map.keys() |> Enum.reject(&(&1 in require)) |> Enum.sort()
      {:ok, %{verified: require, unchecked: unchecked}}
    end
  end

  def signatures(_bytes, _signatures, _opts), do: {:error, :bad_arguments}

  # `proper?/1` first: Enum walks a list to its tail and raises on an improper one, and this
  # module answers rather than raises (a review lane: `require: [:mldsa87 | :x]`).
  defp policy(require) when is_list(require) and require != [] do
    if proper?(require) and Enum.all?(require, &(&1 in @schemes)) and
         Enum.uniq(require) == require,
       do: :ok,
       else: {:error, {:require, :invalid}}
  end

  defp policy(_require), do: {:error, {:require, :invalid}}

  defp proper?([]), do: true
  defp proper?([_ | tail]), do: proper?(tail)
  defp proper?(_tail), do: false

  defp scheme_map(map, name) when is_map(map) do
    if Enum.all?(Map.keys(map), &(&1 in @known)), do: :ok, else: {:error, {name, :invalid}}
  end

  defp scheme_map(_other, name), do: {:error, {name, :invalid}}

  defp each([], _bytes, _signatures, _keys), do: :ok

  defp each([scheme | rest], bytes, signatures, keys) do
    with {:ok, signature} <- present(signatures, scheme, :no_signature),
         {:ok, key} <- present(keys, scheme, :no_key),
         {:ok, key} <- public_key(scheme, key),
         {:ok, signature} <- signature(scheme, signature),
         :ok <- verified(scheme, bytes, signature, key) do
      each(rest, bytes, signatures, keys)
    end
  end

  defp present(map, scheme, missing) do
    case Map.fetch(map, scheme) do
      {:ok, value} -> {:ok, value}
      :error -> {:error, {scheme, missing}}
    end
  end

  defp public_key(scheme, key) do
    case resolve(key) do
      {:ok, bytes} when is_binary(bytes) -> public_bytes(scheme, bytes)
      {:ok, _other} -> {:error, {scheme, :key_invalid}}
      :unreadable -> {:error, {scheme, :key_unreadable}}
    end
  end

  defp public_bytes(:mldsa87, bytes) when byte_size(bytes) == @mldsa_public, do: {:ok, bytes}

  defp public_bytes(:ecdsa_p384_sha384, <<4, _::binary-size(@p384_public - 1)>> = point) do
    if on_curve?(point), do: {:ok, point}, else: {:error, {:ecdsa_p384_sha384, :key_invalid}}
  end

  defp public_bytes(scheme, _bytes), do: {:error, {scheme, :key_invalid}}

  # A key passed by reference is called here, once; what it raises, throws or exits is the
  # caller's code reading the key: answered as unreadable, the reason dropped unread.
  defp resolve(key) when is_function(key, 0) do
    {:ok, key.()}
  catch
    _kind, _reason -> :unreadable
  end

  defp resolve(key), do: {:ok, key}

  # A point off P-384 makes OpenSSL raise on a verify; one on it answers false for a dummy
  # signature (as `BeamMCP.Signer.ECDSAP384` probes it).
  @probe_der <<0x30, 6, 0x02, 1, 1, 0x02, 1, 1>>

  defp on_curve?(point) do
    :crypto.verify(:ecdsa, :sha384, <<>>, @probe_der, [point, :secp384r1]) == false
  catch
    _kind, _reason -> false
  end

  defp signature(:mldsa87, s) when is_binary(s) and byte_size(s) == @mldsa_signature,
    do: {:ok, s}

  defp signature(:ecdsa_p384_sha384, <<r::unsigned-big-384, s::unsigned-big-384>>)
       when r >= 1 and r < @n and s >= 1 and s < @n,
       do: {:ok, der(r, s)}

  defp signature(scheme, _s), do: {:error, {scheme, :signature_encoding}}

  # ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (RFC 3279), minimal and positive.
  defp der(r, s) do
    body = integer(r) <> integer(s)
    <<0x30, byte_size(body)>> <> body
  end

  defp integer(v) do
    bytes = :binary.encode_unsigned(v)
    bytes = if :binary.first(bytes) >= 0x80, do: <<0>> <> bytes, else: bytes
    <<0x02, byte_size(bytes)>> <> bytes
  end

  defp verified(scheme, bytes, signature, key) do
    if verify(scheme, bytes, signature, key),
      do: :ok,
      else: {:error, {scheme, :signature_invalid}}
  catch
    _kind, _reason -> {:error, :crypto_refused}
  end

  defp verify(:mldsa87, bytes, signature, key),
    do: :crypto.verify(:mldsa87, :none, bytes, signature, key)

  defp verify(:ecdsa_p384_sha384, bytes, der, point),
    do: :crypto.verify(:ecdsa, :sha384, bytes, der, [point, :secp384r1])

  @doc """
  Checks a statement carrier from `BeamMCP.Signer.COSE.sign/2` against the canonical bytes it
  names, under the ML-DSA-87 public key at `opts[:public_key]` (the bytes or a zero-arity
  function returning them).

  In the profile's order: the strict decode; the carrier `{0: 0xFFFF0003, 1: body,
  2: [protected, {}, null, signature]}`; the protected header, exactly `{1: -50, 4: kid,
  16: typ}` with `typ` the statement's; `kid` the RFC 9679 thumbprint of the key given; the
  signature over `["Signature1", protected, h'', body]`; the body, `{0: 0x85000101,
  1: issuer, 2: {0: [-43, digest], 1: length, 2: "application/json"}}`, checked by the
  profile's body steps (B2 to B8, an unissued schema number `:unknown_schema`); and last
  `canonical_bytes` against that SHA-384 and length.

  Returns `{:ok, %{verdict: :claim, issuer: issuer, typ: typ}}`, `issuer` text or
  `{:bytes, binary}` as it was signed; or `{:error, code}` with the profile's code. A body
  defect is found after the signature verifies: the key signed bytes the profile refuses.
  The issuer is N6's: text of 1 to 255 bytes, each a printable ASCII character other than the
  space (0x21 to 0x7E), or `{:bytes, binary}` of 1 to 64 bytes. Text outside that is such a
  defect, `:text_grammar_mismatch`, and bytes outside it `:value_out_of_range` (from 1.1.0;
  until then any one line of Unicode text, and bytes up to 65,536, verified; the signer
  refuses to write either). So two text issuers that differ never print alike, and none drives
  a terminal; compare issuers as bytes all the same. A byte-string issuer is any bytes its
  signer chose, a line feed or an escape among them, and the tag is what says so: print one as
  hex (`Base.encode16/1`), never as the text it may spell.
  Canonical bytes that are not the ones named are
  `{:error, {:attachment, "2", :foreign_digest_mismatch}}`, the profile's attachment finding
  for body key 2: the statement verified, and it is about other bytes. Also `:no_public_key`, `{:public_key, :not_2592_bytes | :unreadable}`, `:crypto_refused`
  and `:bad_arguments`.
  """
  @spec cose(binary(), binary(), keyword()) ::
          {:ok, %{verdict: :claim, issuer: String.t() | {:bytes, binary()}, typ: String.t()}}
          | {:error, term()}
  def cose(carrier, canonical_bytes, opts)
      when is_binary(carrier) and is_binary(canonical_bytes) and is_list(opts) do
    with {:ok, public} <- mldsa_key(opts),
         {:ok, c} <- carrier(carrier),
         {:ok, header} <- header(c.protected, &statement_typ/1, &statement_label/2),
         :ok <- kid(header[4], public),
         :ok <- sign1(c.protected, c.payload, c.signature, public),
         {:ok, body} <- body(c.payload),
         :ok <- foreign(body, canonical_bytes) do
      {:ok, %{verdict: :claim, issuer: body[1], typ: header[16]}}
    end
  end

  def cose(_carrier, _canonical_bytes, _opts), do: {:error, :bad_arguments}

  @doc """
  Checks a hash envelope from `BeamMCP.Signer.COSE.HashEnvelope` against the artifact it
  names, under the ML-DSA-87 public key at `opts[:public_key]`.

  `preimage` is the artifact: an `Enumerable` of binaries (a file streamed in chunks, say),
  hashed here with the algorithm the protected header names, or `{:digest, bytes}`, its digest
  computed by the caller with that algorithm. The carrier is judged in full, signature
  included, before the first chunk is read.

  Options:

    * `:public_key` -- required, as for `cose/3`;
    * `:typ` -- required: the statement kind the caller expects, a string or a list of them.
      A hash envelope has no body, so its `typ` alone says what it is, and a verifier that does
      not know which kinds it accepts cannot tell one from another.

  In the profile's order: the strict decode; the carrier; the protected header (`typ` among
  those given; labels {1, 4, 16, 258, 259}, 2 as exactly `[258]`, 260 optional; 258 -43 or
  -44; 259 a media type or a content-format number; 260 1 to 2,048 printable ASCII bytes;
  label 3 refused); the payload's length against 258's; the kid; the signature; then the
  preimage's digest against the payload.

  Returns `{:ok, %{verdict: :verified_nonclaimed, typ:, payload_hash:, preimage_type:,
  location:}}` (`location` nil when absent: a hint, signed, never trusted), or
  `{:error, code}` with the profile's code; `:preimage_digest_mismatch` for an artifact
  that is not the one signed (this verifier's own check: the profile judges an envelope's
  format and signature only, and has no code for it); `{:stream, :not_binary | :unreadable}` for a stream that yields
  a non-binary or raises; `{:typ, :invalid}` for a `:typ` option that is absent or not text;
  and `cose/3`'s other answers.
  """
  @spec hash_envelope(binary(), Enumerable.t() | {:digest, binary()}, keyword()) ::
          {:ok,
           %{
             verdict: :verified_nonclaimed,
             typ: String.t(),
             payload_hash: -43 | -44,
             preimage_type: String.t() | non_neg_integer(),
             location: String.t() | nil
           }}
          | {:error, term()}
  def hash_envelope(carrier, preimage, opts) when is_binary(carrier) and is_list(opts) do
    with :ok <- preimage(preimage),
         {:ok, typs} <- typs(opts),
         {:ok, public} <- mldsa_key(opts),
         {:ok, c} <- carrier(carrier),
         {:ok, header} <-
           header(c.protected, &envelope_typ(&1, typs), &envelope_label/2, @envelope_required),
         :ok <- payload_length(c.payload, header[258]),
         :ok <- kid(header[4], public),
         :ok <- sign1(c.protected, c.payload, c.signature, public),
         :ok <- preimage_digest(preimage, header[258], c.payload) do
      {:ok,
       %{
         verdict: :verified_nonclaimed,
         typ: header[16],
         payload_hash: header[258],
         preimage_type: header[259],
         location: header[260]
       }}
    end
  end

  def hash_envelope(_carrier, _preimage, _opts), do: {:error, :bad_arguments}

  defp preimage({:digest, d}) when is_binary(d), do: :ok
  defp preimage(f) when is_function(f), do: if(is_function(f, 2), do: :ok, else: bad())
  defp preimage(other), do: if(Enumerable.impl_for(other), do: :ok, else: bad())

  defp bad, do: {:error, :bad_arguments}

  defp typs(opts) do
    case Keys.fetch(opts, :typ, {:typ, :invalid}) do
      {:ok, typ} when is_binary(typ) ->
        {:ok, [typ]}

      {:ok, [_ | _] = typs} ->
        if proper?(typs) and Enum.all?(typs, &is_binary/1),
          do: {:ok, typs},
          else: {:error, {:typ, :invalid}}

      {:ok, _other} ->
        {:error, {:typ, :invalid}}

      error ->
        error
    end
  end

  defp mldsa_key(opts) do
    with {:ok, public} <- Keys.fetch(opts, :public_key, :no_public_key) do
      Keys.read(public, :public_key)
    end
  end

  # The single-signer carrier (§5.4) and its Sign1 (§5.3 C2, C4, C8).
  defp carrier(bytes) do
    case Decode.decode(bytes) do
      {:ok, %{0 => @single_schema, 1 => {:bytes, payload}, 2 => sign1} = c}
      when map_size(c) == 3 ->
        sign1_parts(sign1, payload)

      {:ok, _other} ->
        {:error, :carrier_malformed}

      {:error, code} ->
        {:error, code}
    end
  end

  defp sign1_parts([{:bytes, protected}, unprotected, nil, signature], payload)
       when is_map(unprotected) do
    with :ok <- unprotected(unprotected) do
      case signature do
        {:bytes, s} when byte_size(s) == @mldsa_signature ->
          {:ok, %{protected: protected, payload: payload, signature: s}}

        _ ->
          {:error, :signature_encoding}
      end
    end
  end

  defp sign1_parts(_sign1, _payload), do: {:error, :carrier_malformed}

  defp unprotected(u) when map_size(u) == 0, do: :ok

  defp unprotected(u) do
    labels = Map.keys(u)

    cond do
      Enum.any?(labels, &(&1 in [1, 4, 16])) -> {:error, :header_not_protected}
      Enum.any?(labels, &(&1 in [7, 9, 11, 12])) -> {:error, :countersignature_forbidden}
      true -> {:error, :unprotected_forbidden}
    end
  end

  # H1 to H4 (§5.6): decode, a map, `typ` first since it selects the label set, then the scan
  # over the labels present and required, ascending, 16 skipped; the first failure is the code.
  defp header(protected, typ_check, label_check, required \\ @statement_labels) do
    with {:ok, h} <- header_map(protected),
         :ok <- header_typ(h, typ_check) do
      labels = (Map.keys(h) ++ required) |> Enum.uniq() |> Enum.sort() |> List.delete(16)
      with :ok <- scan(h, labels, required, label_check), do: {:ok, h}
    end
  end

  defp header_map(<<>>), do: {:ok, %{}}

  defp header_map(protected) do
    case Decode.decode(protected) do
      {:ok, h} when is_map(h) -> {:ok, h}
      {:ok, _not_a_map} -> {:error, :header_noncanonical}
      {:error, :key_not_uint} -> {:error, :header_label_forbidden}
      {:error, _code} -> {:error, :header_noncanonical}
    end
  end

  defp header_typ(%{16 => typ}, typ_check) when is_binary(typ) do
    if typ_check.(typ), do: :ok, else: {:error, :typ_unexpected}
  end

  defp header_typ(%{16 => _not_text}, _typ_check), do: {:error, :typ_unexpected}
  defp header_typ(_h, _typ_check), do: {:error, :header_missing}

  defp scan(_h, [], _required, _check), do: :ok

  defp scan(h, [label | rest], required, check) do
    result =
      case Map.fetch(h, label) do
        :error -> if label in required, do: {:error, :header_missing}, else: :ok
        {:ok, _} when label == 3 -> {:error, :content_type_forbidden}
        {:ok, value} -> check.(label, value)
      end

    with :ok <- result, do: scan(h, rest, required, check)
  end

  defp statement_typ(typ), do: typ == @statement_typ

  defp statement_label(label, value) when label in @statement_labels, do: common(label, value)
  defp statement_label(_label, _value), do: {:error, :header_label_forbidden}

  # The kinds the caller accepts, never the statement's: that kind is signed in full.
  defp envelope_typ(typ, typs), do: typ in typs and typ != @statement_typ

  defp envelope_label(label, _value) when label not in @envelope_labels,
    do: {:error, :header_label_forbidden}

  defp envelope_label(2, [258]), do: :ok
  defp envelope_label(258, alg) when is_map_key(@digests, alg), do: :ok
  defp envelope_label(258, alg) when is_integer(alg), do: {:error, :digest_alg_not_permitted}
  defp envelope_label(259, n) when is_integer(n) and n >= 0 and n <= 0xFFFF, do: :ok
  defp envelope_label(259, t) when is_binary(t), do: grammar(t =~ @media_type)
  defp envelope_label(260, t) when is_binary(t), do: grammar(t =~ @location)
  defp envelope_label(label, value) when label in [1, 4], do: common(label, value)
  defp envelope_label(_label, _value), do: {:error, :header_value_invalid}

  defp common(1, @alg), do: :ok
  defp common(1, alg) when is_integer(alg), do: {:error, :alg_not_permitted}
  defp common(4, {:bytes, kid}) when byte_size(kid) == 48, do: :ok
  defp common(_label, _value), do: {:error, :header_value_invalid}

  defp grammar(true), do: :ok
  defp grammar(false), do: {:error, :header_value_invalid}

  defp payload_length(payload, alg) do
    {_hash, length} = Map.fetch!(@digests, alg)
    if byte_size(payload) == length, do: :ok, else: {:error, :digest_length_mismatch}
  end

  # K3: the kid is recomputed from the key given, never taken from the header.
  defp kid({:bytes, kid}, public) do
    case Keys.kid(public) do
      {:ok, ^kid} -> :ok
      {:ok, _other} -> {:error, :kid_not_thumbprint}
      error -> error
    end
  end

  # The ToBeSigned built here from the bytes as received (C9), external_aad empty (C7).
  defp sign1(protected, payload, signature, public) do
    {:ok, tbs} =
      CBOR.encode(["Signature1", {:bytes, protected}, {:bytes, ""}, {:bytes, payload}])

    if :crypto.verify(:mldsa87, :none, tbs, signature, public),
      do: :ok,
      else: {:error, :signature_invalid}
  catch
    _kind, _reason -> {:error, :crypto_refused}
  end

  # B1 to B8 (§3.6) for the statement's one schema, in the profile's order.
  defp body(payload) do
    case Decode.decode(payload) do
      {:ok, body} when is_map(body) -> statement(body)
      {:ok, _not_a_map} -> {:error, :body_not_map}
      {:error, code} -> {:error, code}
    end
  end

  # B2 to B6: the schema number, the profile's value refusals in order. B7 (typ against schema)
  # cannot fire: the statement's typ has one schema and it is the only number issued here.
  defp statement(body) do
    case Map.fetch(body, 0) do
      :error -> {:error, :schema_version_missing}
      {:ok, n} when not is_integer(n) or n < 0 -> {:error, :key_not_uint}
      {:ok, n} when n in 0xFFFF0000..0xFFFFFFFF -> {:error, :schema_reserved}
      {:ok, n} when n in 0x80000000..0x80FFFFFF -> {:error, :test_schema_outside_test_mode}
      {:ok, @statement_schema} -> fields(body)
      {:ok, _not_issued} -> {:error, :unknown_schema}
    end
  end

  # B8: over the keys present and required, ascending; the first failure is the code.
  defp fields(body) do
    keys = (Map.keys(body) ++ [1, 2]) |> Enum.uniq() |> Enum.sort() |> List.delete(0)

    Enum.reduce_while(keys, {:ok, body}, fn key, ok ->
      case field(key, Map.fetch(body, key)) do
        :ok -> {:cont, ok}
        error -> {:halt, error}
      end
    end)
  end

  defp field(1, :error), do: {:error, :issuer_missing}
  defp field(2, :error), do: {:error, :field_missing}

  # N6's issuer, as the signer holds it (from 1.1.0, G-200): text of 1 to 255 bytes of 0x21 to
  # 0x7E, or bytes of 1 to 64 (`Text.issuer?/1`, the signer's check too). The host prints what
  # this returns, and no two issuers that differ print alike.
  defp field(1, {:ok, t}) when is_binary(t),
    do: if(Text.issuer?(t), do: :ok, else: {:error, :text_grammar_mismatch})

  defp field(1, {:ok, {:bytes, b}}) when byte_size(b) in 1..64, do: :ok
  defp field(1, {:ok, {:bytes, _b}}), do: {:error, :value_out_of_range}
  defp field(1, {:ok, _other}), do: {:error, :field_type_mismatch}
  defp field(2, {:ok, ref}), do: foreign_ref(ref)
  defp field(_key, {:ok, _value}), do: {:error, :unknown_key}

  # A ForeignRef (§4): {0: Digest, 1: uint, 2: media type, ? 3: locator}, the same ascending scan.
  # The statement's schema narrows 2 to the canonical bytes' one type.
  defp foreign_ref(ref) when is_map(ref) do
    keys = (Map.keys(ref) ++ [0, 1, 2]) |> Enum.uniq() |> Enum.sort()

    Enum.reduce_while(keys, :ok, fn key, :ok ->
      case ref_field(key, Map.fetch(ref, key)) do
        :ok -> {:cont, :ok}
        error -> {:halt, error}
      end
    end)
  end

  defp foreign_ref(_not_a_map), do: {:error, :field_type_mismatch}

  defp ref_field(key, :error) when key in [0, 1, 2], do: {:error, :field_missing}
  defp ref_field(0, {:ok, d}), do: digest(d)
  defp ref_field(1, {:ok, n}) when is_integer(n) and n >= 0, do: :ok
  defp ref_field(2, {:ok, t}) when is_binary(t) and byte_size(t) in 1..255, do: media(t)
  defp ref_field(3, {:ok, t}) when is_binary(t) and byte_size(t) in 1..2048, do: locator(t)

  defp ref_field(key, {:ok, t}) when key in [2, 3] and is_binary(t),
    do: {:error, :value_out_of_range}

  defp ref_field(key, {:ok, _other}) when key in [0, 1, 2, 3], do: {:error, :field_type_mismatch}
  defp ref_field(_key, {:ok, _value}), do: {:error, :unknown_key}

  # A Digest (§4): the shape, then the algorithm, then the length.
  defp digest([alg, {:bytes, value}]) when is_integer(alg) do
    cond do
      alg != -43 -> {:error, :digest_alg_not_permitted}
      byte_size(value) != 48 -> {:error, :digest_length_mismatch}
      true -> :ok
    end
  end

  defp digest(_other), do: {:error, :field_type_mismatch}

  defp media(t) do
    if t =~ @media_type and t == @statement_media,
      do: :ok,
      else: {:error, :text_grammar_mismatch}
  end

  defp locator(t), do: if(t =~ @location, do: :ok, else: {:error, :text_grammar_mismatch})

  # §4.1: the canonical bytes are an attachment, not signed. A mismatch leaves the statement's
  # own verification standing; it is reported as the profile reports it, for body key 2.
  defp foreign(%{2 => %{0 => [-43, {:bytes, digest}], 1 => len}}, bytes) do
    case sha384(bytes) do
      {:ok, ^digest} when byte_size(bytes) == len -> :ok
      {:ok, _other} -> {:error, {:attachment, "2", :foreign_digest_mismatch}}
      error -> error
    end
  end

  # The artifact against the envelope's digest: this verifier's own check. The profile judges a
  # hash envelope's format and signature only (§5.5), so it has no code for this.
  defp preimage_digest({:digest, d}, _alg, payload) do
    if d == payload, do: :ok, else: {:error, :preimage_digest_mismatch}
  end

  defp preimage_digest(chunks, alg, payload) do
    {hash, _length} = Map.fetch!(@digests, alg)

    case stream(chunks, hash) do
      {:ok, ^payload} -> :ok
      {:ok, _other} -> {:error, :preimage_digest_mismatch}
      error -> error
    end
  end

  # The enumerable is the caller's code, a file read among it: what it raises, throws or exits
  # is answered as unreadable, the reason dropped unread.
  defp stream(chunks, hash) do
    chunks
    |> Enum.reduce_while(:crypto.hash_init(hash), fn
      chunk, state when is_binary(chunk) -> {:cont, :crypto.hash_update(state, chunk)}
      _other, _state -> {:halt, :not_binary}
    end)
    |> case do
      :not_binary -> {:error, {:stream, :not_binary}}
      state -> {:ok, :crypto.hash_final(state)}
    end
  catch
    _kind, _reason -> {:error, {:stream, :unreadable}}
  end

  defp sha384(bytes) do
    {:ok, :crypto.hash(:sha384, bytes)}
  catch
    _kind, _reason -> {:error, :crypto_refused}
  end
end
