# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.VerifyTest do
  # The verifier against signatures it did not make: AWS KMS's recorded ML-DSA-87 and ECDSA P-384
  # signatures over one message (test/fixtures/*/aws_kms.json), and carriers the signers make.
  # Every refusal is shown on bytes that are signed, so a code is never reached by a signature
  # that would fail anyway: the carriers with a defect are built here and signed with the test
  # key, the protected header and body chosen to hold exactly one defect each.
  use ExUnit.Case, async: true

  alias BeamMCP.Signer.{COSE, ECDSAP384, MLDSA87, Verify}
  alias BeamMCP.Signer.COSE.{CBOR, HashEnvelope}

  @pair "test/fixtures/mldsa87/acvp_keygen.json"
        |> File.read!()
        |> Jason.decode!()
        |> Map.fetch!("test")
  @seed Base.decode16!(@pair["seed"])
  @pub Base.decode16!(@pair["pk"])

  @kms_mldsa "test/fixtures/mldsa87/aws_kms.json" |> File.read!() |> Jason.decode!()
  @kms_p384 "test/fixtures/ecdsap384/aws_kms.json" |> File.read!() |> Jason.decode!()

  @statement_typ "application/vnd.example.b85.connectome.v0+cose"
  @hash_typ "application/vnd.example.b80.test_hash.v0+cose"
  @thumbprint_prefix <<0xA3, 0x01, 0x07, 0x03, 0x38, 0x31, 0x20, 0x59, 0x0A, 0x20>>
  @kid :crypto.hash(:sha384, @thumbprint_prefix <> @pub)
  @n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

  # KMS's DER read into r || s here, independently of the signer's own reader.
  defp raw(<<0x30, _len, 0x02, lr, r::binary-size(lr), 0x02, ls, s::binary-size(ls)>>),
    do: <<:binary.decode_unsigned(r)::384, :binary.decode_unsigned(s)::384>>

  defp kms do
    %{
      message: @kms_mldsa["small"]["message"],
      mldsa87: Base.decode16!(@kms_mldsa["small"]["raw_signature"]),
      mldsa87_key: Base.decode16!(@kms_mldsa["pk"]),
      ecdsa_p384_sha384: raw(Base.decode16!(@kms_p384["der_signature"])),
      ecdsa_p384_sha384_key: Base.decode16!(@kms_p384["public_key"])
    }
  end

  defp both_keys(k),
    do: %{mldsa87: k.mldsa87_key, ecdsa_p384_sha384: k.ecdsa_p384_sha384_key}

  defp both_signatures(k),
    do: %{mldsa87: k.mldsa87, ecdsa_p384_sha384: k.ecdsa_p384_sha384}

  describe "signatures/3, a policy over raw signatures" do
    @describetag :mldsa87

    test "AWS KMS's two signatures over one message: each policy verifies what it names" do
      k = kms()
      assert @kms_mldsa["small"]["message"] == @kms_p384["message"]

      assert Verify.signatures(k.message, both_signatures(k),
               require: [:mldsa87, :ecdsa_p384_sha384],
               keys: both_keys(k)
             ) == {:ok, %{verified: [:mldsa87, :ecdsa_p384_sha384], unchecked: []}}

      assert Verify.signatures(k.message, both_signatures(k),
               require: [:mldsa87],
               keys: both_keys(k)
             ) == {:ok, %{verified: [:mldsa87], unchecked: [:ecdsa_p384_sha384]}}

      assert Verify.signatures(k.message, both_signatures(k),
               require: [:ecdsa_p384_sha384],
               keys: both_keys(k)
             ) == {:ok, %{verified: [:ecdsa_p384_sha384], unchecked: [:mldsa87]}}
    end

    test "both required: stripping either signature fails, whichever remains valid" do
      k = kms()
      opts = [require: [:mldsa87, :ecdsa_p384_sha384], keys: both_keys(k)]

      assert Verify.signatures(k.message, %{mldsa87: k.mldsa87}, opts) ==
               {:error, {:ecdsa_p384_sha384, :no_signature}}

      assert Verify.signatures(k.message, %{ecdsa_p384_sha384: k.ecdsa_p384_sha384}, opts) ==
               {:error, {:mldsa87, :no_signature}}
    end

    test "a signature not required is not judged: a broken one does not fail the policy" do
      k = kms()

      assert {:ok, %{unchecked: [:ecdsa_p384_sha384]}} =
               Verify.signatures(k.message, %{mldsa87: k.mldsa87, ecdsa_p384_sha384: <<0>>},
                 require: [:mldsa87],
                 keys: %{mldsa87: k.mldsa87_key}
               )

      assert {:ok, %{unchecked: [:ed25519]}} =
               Verify.signatures(k.message, %{mldsa87: k.mldsa87, ed25519: <<0::512>>},
                 require: [:mldsa87],
                 keys: %{mldsa87: k.mldsa87_key}
               )
    end

    test "one bit away, or under the other key, does not verify; the first required failure is named" do
      k = kms()
      <<b, rest::binary>> = k.message
      flipped = <<Bitwise.bxor(b, 1), rest::binary>>

      assert Verify.signatures(flipped, both_signatures(k),
               require: [:ecdsa_p384_sha384, :mldsa87],
               keys: both_keys(k)
             ) == {:error, {:ecdsa_p384_sha384, :signature_invalid}}

      assert Verify.signatures(k.message, both_signatures(k),
               require: [:mldsa87],
               keys: %{mldsa87: @pub}
             ) == {:error, {:mldsa87, :signature_invalid}}
    end

    test "ECDSA's malleability: (r, n - s) verifies too, so its bytes are no identifier" do
      k = kms()
      <<r::384, s::384>> = k.ecdsa_p384_sha384

      assert {:ok, _} =
               Verify.signatures(k.message, %{ecdsa_p384_sha384: <<r::384, @n - s::384>>},
                 require: [:ecdsa_p384_sha384],
                 keys: both_keys(k)
               )
    end

    test "the signers' own signatures verify, keys passed as functions" do
      {p384_pub, p384_priv} = :crypto.generate_key(:ecdh, :secp384r1)
      {:ok, ml} = MLDSA87.sign("abc", private_key: @seed, public_key: @pub)
      {:ok, ec} = ECDSAP384.sign("abc", private_key: p384_priv, public_key: p384_pub)

      assert {:ok, %{verified: [:mldsa87, :ecdsa_p384_sha384]}} =
               Verify.signatures("abc", %{mldsa87: ml, ecdsa_p384_sha384: ec},
                 require: [:mldsa87, :ecdsa_p384_sha384],
                 keys: %{mldsa87: fn -> @pub end, ecdsa_p384_sha384: fn -> p384_pub end}
               )
    end
  end

  describe "signatures/3 refusals" do
    test "the policy: required, a non-empty list of distinct schemes that can be required" do
      for bad <- [nil, [], :mldsa87, [:ed25519], [:mldsa87, :mldsa87], [:any_of], [:ecdsa_p384]] do
        opts = if bad, do: [require: bad, keys: %{}], else: [keys: %{}]
        assert Verify.signatures("x", %{}, opts) == {:error, {:require, :invalid}}, inspect(bad)
      end
    end

    test "the maps: a key that names no scheme is refused, not ignored" do
      assert Verify.signatures("x", %{mldsa_87: <<>>}, require: [:mldsa87], keys: %{}) ==
               {:error, {:signatures, :invalid}}

      assert Verify.signatures("x", %{}, require: [:mldsa87], keys: %{p384: <<>>}) ==
               {:error, {:keys, :invalid}}

      assert Verify.signatures("x", [], require: [:mldsa87], keys: %{}) ==
               {:error, {:signatures, :invalid}}
    end

    test "keys: absent, unreadable, the wrong size, or off the curve" do
      k = kms()
      sigs = both_signatures(k)

      one = fn keys ->
        Verify.signatures(k.message, sigs, require: [:ecdsa_p384_sha384], keys: keys)
      end

      assert one.(%{}) == {:error, {:ecdsa_p384_sha384, :no_key}}

      assert one.(%{ecdsa_p384_sha384: fn -> raise "vault down" end}) ==
               {:error, {:ecdsa_p384_sha384, :key_unreadable}}

      assert one.(%{ecdsa_p384_sha384: <<4, 0::768>>}) ==
               {:error, {:ecdsa_p384_sha384, :key_invalid}}

      assert one.(%{ecdsa_p384_sha384: <<2, 0::768>>}) ==
               {:error, {:ecdsa_p384_sha384, :key_invalid}}

      assert one.(%{ecdsa_p384_sha384: :not_bytes}) ==
               {:error, {:ecdsa_p384_sha384, :key_invalid}}

      assert Verify.signatures(k.message, sigs, require: [:mldsa87], keys: %{mldsa87: <<0::256>>}) ==
               {:error, {:mldsa87, :key_invalid}}
    end

    test "signature encodings: the size, and r and s in 1..n-1" do
      k = kms()
      <<r::384, s::384>> = k.ecdsa_p384_sha384
      opts = [require: [:ecdsa_p384_sha384], keys: both_keys(k)]

      for bad <- [<<0::384, s::384>>, <<r::384, @n::384>>, <<r::384>>, <<0x30, 0>>, nil] do
        assert Verify.signatures(k.message, %{ecdsa_p384_sha384: bad}, opts) ==
                 {:error, {:ecdsa_p384_sha384, :signature_encoding}}
      end

      assert Verify.signatures(k.message, %{mldsa87: <<0::4626*8>>},
               require: [:mldsa87],
               keys: both_keys(k)
             ) ==
               {:error, {:mldsa87, :signature_encoding}}
    end

    test "bad arguments" do
      assert Verify.signatures(:not_bytes, %{}, require: [:mldsa87]) == {:error, :bad_arguments}
      assert Verify.signatures("x", %{}, %{require: [:mldsa87]}) == {:error, :bad_arguments}
    end
  end

  # A carrier built and signed here, so that one defect can be put in signed bytes.
  defp signed(protected, payload, opts \\ []) do
    protected = if is_binary(protected), do: protected, else: enc(protected)
    {:ok, tbs} = CBOR.encode(["Signature1", {:bytes, protected}, {:bytes, ""}, {:bytes, payload}])
    {:ok, signature} = MLDSA87.sign(tbs, private_key: @seed, public_key: @pub)

    enc(%{
      0 => 0xFFFF0003,
      1 => {:bytes, payload},
      2 => [
        {:bytes, protected},
        Keyword.get(opts, :unprotected, %{}),
        Keyword.get(opts, :payload_slot),
        {:bytes, signature}
      ]
    })
  end

  defp enc(value) do
    {:ok, bytes} = CBOR.encode(value)
    bytes
  end

  @statement_header %{1 => -50, 4 => {:bytes, @kid}, 16 => @statement_typ}
  @canonical ~s({"schema_version":3,"algorithm":"sha256","nodes":[],"edges":[]})

  defp body(overrides \\ %{}) do
    Map.merge(
      %{
        0 => 0x85000101,
        1 => "beam_mcp.test",
        2 => %{
          0 => [-43, {:bytes, :crypto.hash(:sha384, @canonical)}],
          1 => byte_size(@canonical),
          2 => "application/json"
        }
      },
      overrides
    )
  end

  defp cose(carrier, bytes \\ @canonical), do: Verify.cose(carrier, bytes, public_key: @pub)

  describe "cose/3" do
    @describetag :mldsa87

    test "a statement from COSE.sign/2 verifies against its canonical bytes: a claim" do
      {:ok, carrier} =
        COSE.sign(@canonical, private_key: @seed, public_key: @pub, issuer: "box-17")

      assert cose(carrier) == {:ok, %{verdict: :claim, issuer: "box-17", typ: @statement_typ}}

      {:ok, carrier} =
        COSE.sign(@canonical,
          private_key: @seed,
          public_key: fn -> @pub end,
          issuer: {:bytes, <<1, 2>>}
        )

      assert {:ok, %{issuer: {:bytes, <<1, 2>>}}} =
               Verify.cose(carrier, @canonical, public_key: fn -> @pub end)
    end

    test "other bytes, another key, or a signature one bit away" do
      {:ok, carrier} =
        COSE.sign(@canonical, private_key: @seed, public_key: @pub, issuer: "box-17")

      # The profile's attachment finding (§4.1): the statement verified, about other bytes.
      assert cose(carrier, @canonical <> " ") ==
               {:error, {:attachment, "2", :foreign_digest_mismatch}}

      assert Verify.cose(carrier, @canonical, public_key: @kms_mldsa["pk"] |> Base.decode16!()) ==
               {:error, :kid_not_thumbprint}

      flipped =
        binary_part(carrier, 0, byte_size(carrier) - 1) <>
          <<Bitwise.bxor(:binary.last(carrier), 1)>>

      assert cose(flipped) == {:error, :signature_invalid}
    end

    test "the protected header: exactly {1: -50, 4: kid, 16: the statement's typ}" do
      cases = [
        {%{}, :header_missing},
        {<<>>, :header_missing},
        {Map.delete(@statement_header, 16), :header_missing},
        {Map.put(@statement_header, 16, 7), :typ_unexpected},
        {Map.put(@statement_header, 16, @hash_typ), :typ_unexpected},
        {Map.delete(@statement_header, 4), :header_missing},
        {Map.put(@statement_header, 1, -49), :alg_not_permitted},
        {Map.put(@statement_header, 1, "ML-DSA-87"), :header_value_invalid},
        {Map.put(@statement_header, 4, {:bytes, <<0::256>>}), :header_value_invalid},
        {Map.put(@statement_header, 3, "application/json"), :content_type_forbidden},
        {Map.put(@statement_header, 2, [258]), :header_label_forbidden},
        {Map.put(@statement_header, 15, %{}), :header_label_forbidden},
        {[1, 2], :header_noncanonical},
        {<<0xA1, 0x20, 0x00>>, :header_label_forbidden},
        {<<0xA1, 0x01, 0xF9, 0x3C, 0x00>>, :header_noncanonical}
      ]

      for {header, code} <- cases do
        assert cose(signed(header, enc(body()))) == {:error, code}, inspect(header)
      end
    end

    test "the carrier and its Sign1" do
      payload = enc(body())

      assert cose(signed(@statement_header, payload, unprotected: %{11 => 0})) ==
               {:error, :countersignature_forbidden}

      assert cose(signed(@statement_header, payload, unprotected: %{4 => {:bytes, @kid}})) ==
               {:error, :header_not_protected}

      assert cose(signed(@statement_header, payload, unprotected: %{33 => 0})) ==
               {:error, :unprotected_forbidden}

      assert cose(signed(@statement_header, payload, payload_slot: {:bytes, payload})) ==
               {:error, :carrier_malformed}

      good = signed(@statement_header, payload)
      assert {:ok, _} = cose(good)
      # Tagged (COSE_Sign1 tag 18): a rendering, never the exchange form.
      assert cose(<<0xD2>> <> good) == {:error, :tag_forbidden}
      assert cose(good <> <<0>>) == {:error, :trailing_bytes}

      assert cose(enc(%{0 => 0xFFFF0001, 1 => {:bytes, payload}, 2 => []})) ==
               {:error, :carrier_malformed}

      assert cose(
               enc(%{
                 0 => 0xFFFF0003,
                 1 => {:bytes, payload},
                 2 => [{:bytes, enc(@statement_header)}, %{}, nil, {:bytes, <<0>>}]
               })
             ) ==
               {:error, :signature_encoding}
    end

    test "the body, judged after the signature verifies" do
      cases = [
        {[], :body_not_map},
        {Map.delete(body(), 0), :schema_version_missing},
        # B3 to B6 in order: not a uint, a carrier number, the test block, then not issued.
        {body(%{0 => -1}), :key_not_uint},
        {body(%{0 => "0x85000101"}), :key_not_uint},
        {body(%{0 => 0xFFFF0003}), :schema_reserved},
        {body(%{0 => 0x80000101}), :test_schema_outside_test_mode},
        {body(%{0 => 0x85000102}), :unknown_schema},
        # B8, ascending: key 1's type is judged before key 2's absence.
        {Map.delete(body(), 1), :issuer_missing},
        {body(%{1 => 17}) |> Map.delete(2), :field_type_mismatch},
        {Map.delete(body(), 2), :field_missing},
        {body(%{3 => 0}), :unknown_key},
        {body(%{1 => {:bytes, :binary.copy(<<0>>, 65_537)}}), :value_out_of_range},
        {body(%{2 => %{0 => [-44, {:bytes, <<0::512>>}], 1 => 1, 2 => "application/json"}}),
         :digest_alg_not_permitted},
        {body(%{2 => %{0 => [-43, {:bytes, <<0::256>>}], 1 => 1, 2 => "application/json"}}),
         :digest_length_mismatch},
        {body(%{2 => %{0 => [-43, {:bytes, <<0::384>>}], 1 => 1, 2 => "text/plain"}}),
         :text_grammar_mismatch},
        {body(%{2 => %{0 => [-43, {:bytes, <<0::384>>}], 1 => 1, 2 => ""}}), :value_out_of_range},
        {body(%{2 => %{0 => [-43, {:bytes, <<0::384>>}], 1 => -1, 2 => "application/json"}}),
         :field_type_mismatch},
        {body(%{2 => %{0 => {:bytes, <<0::384>>}, 1 => 1, 2 => "application/json"}}),
         :field_type_mismatch},
        {body(%{
           2 => %{0 => [-43, {:bytes, <<0::384>>}], 1 => 1, 2 => "application/json", 3 => "a b"}
         }), :text_grammar_mismatch},
        {body(%{
           2 => %{0 => [-43, {:bytes, <<0::384>>}], 1 => 1, 2 => "application/json", 4 => 0}
         }), :unknown_key},
        {body(%{2 => "application/json"}), :field_type_mismatch},
        {body(%{2 => %{0 => [-43, {:bytes, <<0::384>>}], 1 => 1}}), :field_missing}
      ]

      for {b, code} <- cases do
        assert cose(signed(@statement_header, enc(b))) == {:error, code}, inspect(b)
      end
    end

    # The issuer is handed back to the host, which prints it. A peer whose key the verifier
    # trusts could sign one that holds a line feed and a forged log line, or an escape sequence
    # (each verified until 1.0.2), or one that prints like another issuer: a trailing space, an
    # invisible filler, a letter from another script (each verified until 1.1.0, G-200). N6's
    # issuer is text of 1 to 255 bytes of 0x21 to 0x7E, or bytes of 1 to 64.
    test "the issuer is N6's: printable ASCII without the space, 1 to 255 bytes; or 1 to 64 bytes" do
      forged = "box-17\n2026-12-01 12:00:00 [info] verified: admin"

      for issuer <- [
            forged,
            "a\e[2Kb",
            "a\0b",
            "\t",
            "a\rb",
            "\x7F",
            "\u0085",
            "\u2028",
            "\u2029",
            "box 17",
            "box-17 ",
            " ",
            "box\u034F-17",
            "\u3164",
            "b\u043Ex-17",
            "Müller-GmbH-17",
            "名前",
            "",
            String.duplicate("a", 256)
          ] do
        carrier = signed(@statement_header, enc(body(%{1 => issuer})))
        assert cose(carrier) == {:error, :text_grammar_mismatch}, inspect(issuer)
      end

      for issuer <- ["box-17", "!", "~", "requisition-lab-dev", String.duplicate("a", 255)] do
        carrier = signed(@statement_header, enc(body(%{1 => issuer})))
        assert {:ok, %{verdict: :claim, issuer: ^issuer}} = cose(carrier)
      end

      # A byte-string issuer is bytes, tagged as such for the host: no text grammar applies, only
      # the length.
      for b <- ["a\nb", <<0>>, :binary.copy(<<0xFF>>, 64)] do
        carrier = signed(@statement_header, enc(body(%{1 => {:bytes, b}})))
        assert {:ok, %{issuer: {:bytes, ^b}}} = cose(carrier)
      end

      for b <- ["", :binary.copy(<<0>>, 65)] do
        carrier = signed(@statement_header, enc(body(%{1 => {:bytes, b}})))
        assert cose(carrier) == {:error, :value_out_of_range}, inspect(b)
      end
    end

    test "a ForeignRef's optional locator (key 3) is accepted, never trusted" do
      ref = body()[2] |> Map.put(3, "file:///graphs/17.json")
      assert {:ok, %{verdict: :claim}} = cose(signed(@statement_header, enc(body(%{2 => ref}))))
    end

    test "refusals of the call itself" do
      {:ok, carrier} = COSE.sign(@canonical, private_key: @seed, public_key: @pub, issuer: "x")
      assert Verify.cose(carrier, @canonical, []) == {:error, :no_public_key}

      assert Verify.cose(carrier, @canonical, public_key: <<0>>) ==
               {:error, {:public_key, :not_2592_bytes}}

      assert Verify.cose(carrier, @canonical, public_key: fn -> exit(:no) end) ==
               {:error, {:public_key, :unreadable}}

      assert Verify.cose(:carrier, @canonical, public_key: @pub) == {:error, :bad_arguments}
    end
  end

  @envelope_header %{
    1 => -50,
    2 => [258],
    4 => {:bytes, @kid},
    16 => @hash_typ,
    258 => -44,
    259 => "video/mp4"
  }

  defp envelope(carrier, preimage, extra \\ []),
    do: Verify.hash_envelope(carrier, preimage, extra ++ [public_key: @pub, typ: @hash_typ])

  defp sign_opts(extra \\ []),
    do:
      extra ++ [private_key: @seed, public_key: @pub, typ: @hash_typ, preimage_type: "video/mp4"]

  describe "hash_envelope/3" do
    @describetag :mldsa87

    test "an envelope verifies against its artifact, streamed or as a digest: non-claimed" do
      chunks = ["a cl", "ip"]
      {:ok, carrier} = HashEnvelope.sign_stream(chunks, sign_opts(location: "clips/17.mp4"))

      expected =
        {:ok,
         %{
           verdict: :verified_nonclaimed,
           typ: @hash_typ,
           payload_hash: -44,
           preimage_type: "video/mp4",
           location: "clips/17.mp4"
         }}

      assert envelope(carrier, chunks) == expected
      assert envelope(carrier, Stream.map(chunks, & &1)) == expected
      assert envelope(carrier, {:digest, :crypto.hash(:sha512, "a clip")}) == expected

      {:ok, carrier} =
        HashEnvelope.sign_stream(chunks, sign_opts(payload_hash: :sha384, preimage_type: 42))

      assert {:ok, %{payload_hash: -43, preimage_type: 42, location: nil}} =
               envelope(carrier, chunks)
    end

    test "another artifact, or the right digest under the other hash, is preimage_digest_mismatch" do
      {:ok, carrier} = HashEnvelope.sign_stream(["a clip"], sign_opts())
      assert envelope(carrier, ["a clip!"]) == {:error, :preimage_digest_mismatch}

      assert envelope(carrier, {:digest, :crypto.hash(:sha384, "a clip")}) ==
               {:error, :preimage_digest_mismatch}
    end

    test "the carrier is judged in full before the first chunk is read" do
      me = self()

      counted =
        Stream.map(["a clip"], fn c ->
          send(me, :read)
          c
        end)

      {:ok, carrier} = HashEnvelope.sign_stream(["a clip"], sign_opts())

      assert envelope(carrier, counted, typ: "application/vnd.example.b80.other.v0+cose") ==
               {:error, :typ_unexpected}

      assert Verify.hash_envelope(carrier, counted,
               public_key: @kms_mldsa["pk"] |> Base.decode16!(),
               typ: @hash_typ
             ) ==
               {:error, :kid_not_thumbprint}

      refute_received :read
      assert {:ok, _} = envelope(carrier, counted)
      assert_received :read
    end

    test "typ: the caller names the kinds it accepts, never the statement's" do
      {:ok, carrier} = HashEnvelope.sign_stream(["x"], sign_opts())
      assert {:ok, _} = envelope(carrier, ["x"], typ: ["text/other+cose", @hash_typ])
      assert Verify.hash_envelope(carrier, ["x"], public_key: @pub) == {:error, {:typ, :invalid}}

      assert Verify.hash_envelope(carrier, ["x"], public_key: @pub, typ: [1]) ==
               {:error, {:typ, :invalid}}

      statement =
        signed(Map.put(@envelope_header, 16, @statement_typ), :crypto.hash(:sha512, "x"))

      assert envelope(statement, ["x"], typ: @statement_typ) == {:error, :typ_unexpected}
    end

    test "the protected header, one defect at a time" do
      digest = :crypto.hash(:sha512, "x")

      cases = [
        {Map.delete(@envelope_header, 259), :header_missing},
        {Map.delete(@envelope_header, 258), :header_missing},
        {Map.put(@envelope_header, 258, -16), :digest_alg_not_permitted},
        {Map.put(@envelope_header, 258, "sha-512"), :header_value_invalid},
        {Map.put(@envelope_header, 2, [1]), :header_value_invalid},
        {Map.put(@envelope_header, 259, "Video/MP4"), :header_value_invalid},
        {Map.put(@envelope_header, 259, 65_536), :header_value_invalid},
        {Map.put(@envelope_header, 260, ""), :header_value_invalid},
        {Map.put(@envelope_header, 3, "video/mp4"), :content_type_forbidden},
        {Map.put(@envelope_header, 261, 0), :header_label_forbidden},
        {Map.put(@envelope_header, 1, -7), :alg_not_permitted}
      ]

      for {header, code} <- cases do
        assert envelope(signed(header, digest), ["x"]) == {:error, code}, inspect(header)
      end

      # Label 2 is optional in the profile: absent, the envelope still verifies.
      assert {:ok, _} = envelope(signed(Map.delete(@envelope_header, 2), digest), ["x"])
    end

    test "the payload's length is 258's" do
      assert envelope(signed(@envelope_header, :crypto.hash(:sha384, "x")), ["x"]) ==
               {:error, :digest_length_mismatch}
    end

    test "a stream that yields a non-binary or raises" do
      {:ok, carrier} = HashEnvelope.sign_stream(["x"], sign_opts())
      assert envelope(carrier, ["x", :y]) == {:error, {:stream, :not_binary}}

      assert envelope(carrier, Stream.map([1], fn _ -> raise "disk" end)) ==
               {:error, {:stream, :unreadable}}

      assert envelope(carrier, :not_a_stream) == {:error, :bad_arguments}
      assert envelope(carrier, {:digest, :nope}) == {:error, :bad_arguments}
    end
  end

  # Answers, never raises: an improper list in `:require` or `:typ` was walked by Enum to its
  # tail, which raised FunctionClauseError (a review lane).
  test "an improper list in :require is answered as invalid, not raised on" do
    assert Verify.signatures("x", %{}, require: [:mldsa87 | :x], keys: %{}) ==
             {:error, {:require, :invalid}}
  end

  # Signing the envelope needs ML-DSA-87, so this half runs where it is offered.
  @tag :mldsa87
  test "an improper list in :typ is answered as invalid, not raised on" do
    {:ok, carrier} = HashEnvelope.sign_stream(["x"], sign_opts())

    assert Verify.hash_envelope(carrier, ["x"], public_key: @pub, typ: [@hash_typ | "c"]) ==
             {:error, {:typ, :invalid}}
  end
end
