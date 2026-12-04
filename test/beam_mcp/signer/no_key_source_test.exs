# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.NoKeySourceTest do
  # The census: each signer's keys come through its options and from nowhere else. Two layers,
  # the text under lib/ and the compiled beams' calls, so a spelling the regex misses is still
  # a call the beam shows.
  use ExUnit.Case, async: true

  alias BeamMCP.Signer.{COSE, ECDSAP384, Ed25519, KMS, MLDSA87, Verify}
  alias BeamMCP.Signer.COSE.{CBOR, Decode, HashEnvelope, Keys, Text, Unicode}

  @lib Path.wildcard(Path.expand("../../../lib/**/*.ex", __DIR__))
  @source %{
    Ed25519 => "ed25519.ex",
    ECDSAP384 => "ecdsap384.ex",
    KMS => "kms.ex",
    MLDSA87 => "mldsa87.ex",
    COSE => "cose.ex",
    CBOR => "cbor.ex",
    Keys => "keys.ex",
    HashEnvelope => "hash_envelope.ex",
    Text => "text.ex",
    Unicode => "unicode.ex",
    Decode => "decode.ex",
    Verify => "verify.ex"
  }

  @key_source ~r/System\.(get_env|fetch_env!?|cmd)|:os\.(getenv|cmd)|Application\.(get_env|fetch_env!?|get_all_env)|File\.|Path\.expand|~\/|\.ssh|HEX_API_KEY|_KEY"|:persistent_term|:ets\.|Process\.(get|put)|Code\.eval|:init\.get_argument/

  @erlang [
    :byte_size,
    :is_binary,
    :is_list,
    # the guard on a key passed by reference: a zero-arity function, called in the module
    :is_function,
    :error,
    :==,
    :"=:=",
    :andalso,
    :and,
    :get_module_info
  ]

  # What each module may call outside itself, per remote module: the beams' whole truth, held to
  # a list. `:crypto.sign/4` and `:crypto.verify/5` are the arities with no options argument,
  # so no context string (RFC 9964: empty for ML-DSA) and no other option can reach OpenSSL.
  @allowed_calls %{
    Ed25519 => %{crypto: [sign: 4], erlang: @erlang},
    # hash/2 is the SHA-384 a remote key signs (KMS's DIGEST); `:binary` reads r and s.
    ECDSAP384 => %{
      crypto: [sign: 4, verify: 5, hash: 2],
      binary: [decode_unsigned: 1],
      erlang: @erlang ++ [:<, :>=, :bxor]
    },
    # hash_xof/3 is μ for a remote key (FIPS 204 Algorithm 7): SHAKE256, 64 bytes, nothing else.
    MLDSA87 => %{crypto: [sign: 4, verify: 5, hash_xof: 3], erlang: @erlang}
  }

  # The first two arguments of every `:crypto` sign and verify, as literals: the algorithm, and
  # the digest type `:none`. Any other digest type makes `:crypto` sign a digest of the bytes,
  # which for ML-DSA is not HashML-DSA but pure ML-DSA over the digest. `hash_xof/3` (μ for a
  # remote key) is held to SHAKE256 and 512 bits.
  @crypto_args %{
    Ed25519 => {:eddsa, :none},
    ECDSAP384 => {:ecdsa, :sha384},
    MLDSA87 => {:mldsa87, :none}
  }

  test "the package is the four signer modules, the KMS shapes, the hash envelope, the encoder and decoder, the text rule, the key helpers and the verifier, and no line under lib/ names an environment, file, config or store read" do
    assert @lib |> Enum.map(&Path.basename/1) |> Enum.sort() ==
             @source |> Map.values() |> Enum.sort()

    for path <- @lib,
        {line, n} <- File.read!(path) |> String.split("\n") |> Enum.with_index(1),
        not String.match?(line, ~r/^\s*#/),
        Regex.match?(@key_source, line) do
      flunk("#{Path.relative_to_cwd(path)}:#{n}: #{String.trim(line)}")
    end
  end

  for module <- [Ed25519, ECDSAP384, MLDSA87] do
    test "#{inspect(module)} calls only its list outside itself, :crypto with literal algorithm and :none" do
      module = unquote(module)
      forms = forms(module)

      calls =
        forms
        |> collect_remote_calls()
        |> Enum.reject(fn {m, _f, _a} -> m == module end)
        |> Enum.uniq()
        |> Enum.sort()

      unexpected =
        Enum.reject(calls, fn {m, f, a} ->
          allowed = get_in(@allowed_calls, [module, m]) || []
          if m == :erlang, do: f in allowed, else: {f, a} in allowed
        end)

      assert unexpected == [], "calls outside the list: #{inspect(unexpected)}"
      assert {:crypto, :sign, 4} in calls

      refute Enum.any?(calls, fn {m, _, _} ->
               m in [System, File, Application, Path, :os, :file, :ets, :persistent_term]
             end)

      {algorithm, digest} = @crypto_args[module]
      crypto_calls = collect_crypto_args(forms)
      assert crypto_calls != []

      for {function, args} <- crypto_calls do
        case function do
          :hash_xof -> assert [{:atom, _, :shake256}, _data, {:integer, _, 512}] = args
          :hash -> assert [{:atom, _, :sha384}, _data] = args
          _sign_or_verify -> assert [{:atom, _, ^algorithm}, {:atom, _, ^digest} | _] = args
        end
      end
    end
  end

  # The COSE module signs nothing itself: its one `:crypto` call is SHA-384 (the digest of the
  # canonical bytes), the kid is Keys' (SHA-384 too), and the signature is MLDSA87's, checked
  # there. Its encoder calls no `:crypto` and nothing outside the VM. Both lists are the beams'
  # whole truth.
  test "BeamMCP.Signer.COSE: SHA-384, the encoder, the key helpers and MLDSA87.sign/2, and no signing primitive of its own" do
    assert remote_calls(COSE) == [
             {CBOR, :encode, 1},
             {Keys, :fetch, 3},
             {Keys, :kid, 1},
             {Keys, :read, 2},
             {Keys, :remote_opts, 2},
             {Keys, :signing_key, 1},
             {Text, :issuer?, 1},
             {MLDSA87, :sign, 2},
             {:crypto, :hash, 2},
             {:erlang, :byte_size, 1},
             {:erlang, :get_module_info, 2},
             {:erlang, :is_binary, 1},
             {:erlang, :is_integer, 1},
             {:erlang, :is_list, 1}
           ]

    for module <- [COSE, Keys], {_function, args} <- collect_crypto_args(forms(module)) do
      assert [{:atom, _, :sha384} | _] = args
    end

    assert remote_calls(Keys) == [
             {:crypto, :hash, 2},
             {:erlang, :byte_size, 1},
             {:erlang, :get_module_info, 2},
             {:erlang, :is_binary, 1},
             {:erlang, :is_function, 2}
           ]
  end

  # The hash envelope signs nothing itself either: its `:crypto` calls hash the stream and ask
  # whether ML-DSA-87 is offered, and the signature is MLDSA87's. Held to what it may reach rather
  # than to an exact list, since the regex and map syntax compile to different helper calls
  # across the Elixir lines CI runs.
  test "BeamMCP.Signer.COSE.HashEnvelope: hashing, the encoder, the key helpers and MLDSA87.sign/2, no I/O" do
    calls = remote_calls(HashEnvelope)

    assert for({:crypto, f, a} <- calls, do: {f, a}) == [
             hash_final: 1,
             hash_init: 1,
             hash_update: 2,
             verify: 5
           ]

    assert {MLDSA87, :sign, 2} in calls
    assert {CBOR, :encode, 1} in calls

    assert for({BeamMCP.Signer.COSE.Keys, f, a} <- calls, do: {f, a}) == [
             fetch: 3,
             kid: 1,
             read: 2,
             remote_opts: 2,
             signing_key: 1
           ]

    refute Enum.any?(calls, fn {m, _, _} -> m in [Ed25519, COSE] end)

    refute Enum.any?(calls, fn {m, _, _} ->
             m in [
               System,
               File,
               Application,
               Path,
               Process,
               Code,
               :os,
               :file,
               :ets,
               :persistent_term
             ]
           end)
  end

  # The calls a beam-level census could miss in a module held to a reach rather than an exact
  # list: the process dictionary, ports, node registration and decoding terms from bytes.
  test "no module under lib/ keeps state in the process dictionary, opens a port or decodes a term" do
    barred = [:put, :get, :erase, :open_port, :binary_to_term, :register, :spawn, :spawn_link]

    for module <- [
          Ed25519,
          ECDSAP384,
          MLDSA87,
          KMS,
          COSE,
          CBOR,
          Keys,
          HashEnvelope,
          Text,
          Unicode,
          Decode,
          Verify
        ] do
      assert for({:erlang, f, _a} <- remote_calls(module), f in barred, do: f) == [],
             inspect(module)
    end
  end

  # The verifier verifies and hashes; it never signs, and it reads only its arguments. Its
  # decoder is pure: no :crypto, no I/O, text judged by the text rule, and the round trip (D18)
  # through the encoder.
  test "BeamMCP.Signer.Verify: :crypto.verify/5 and hashing only, never a signing call; the decoder pure" do
    calls = remote_calls(Verify)

    assert for({:crypto, f, a} <- calls, do: {f, a}) == [
             hash: 2,
             hash_final: 1,
             hash_init: 1,
             hash_update: 2,
             verify: 5
           ]

    for {:verify, args} <- collect_crypto_args(forms(Verify)) do
      assert [{:atom, _, alg}, {:atom, _, digest} | _] = args
      assert {alg, digest} in [mldsa87: :none, ecdsa: :sha384]
    end

    refute Enum.any?(calls, fn {m, f, _} ->
             m in [MLDSA87, ECDSAP384, Ed25519, COSE, HashEnvelope] or f == :sign
           end)

    refute Enum.any?(calls, fn {m, _, _} ->
             m in [
               System,
               File,
               Application,
               Path,
               Process,
               Code,
               :os,
               :file,
               :ets,
               :persistent_term
             ]
           end)

    decode = remote_calls(Decode)
    # Held to a reach, not an exact list: map syntax compiles to :maps calls on newer Elixirs.
    assert decode
           |> Enum.map(&elem(&1, 0))
           |> Enum.uniq()
           |> Enum.reject(&(&1 in [CBOR, Text, Enum, :erlang, :maps])) == []

    assert {Text, :check, 1} in decode
    # The canonical check re-encodes what was just decoded, text already put to the rule.
    assert {CBOR, :encode_decoded, 1} in decode
  end

  test "BeamMCP.Signer.COSE.CBOR: pure encoding, no :crypto, no I/O; text judged by the text rule" do
    calls = remote_calls(CBOR)
    assert Enum.map(calls, &elem(&1, 0)) |> Enum.uniq() |> Enum.sort() == [Text, Enum, :erlang]
    assert {Text, :check, 1} in calls
  end

  # Profile v0.1 §2.4: "No encoder or decoder calls a Unicode normalisation routine on input",
  # and the tables are the pinned 15.0.0 ones, never the runtime's.
  test "the text rule reads only its own Unicode 15.0.0 tables, and nothing under lib/ calls a normaliser" do
    calls = remote_calls(Text)

    assert Enum.map(calls, &elem(&1, 0)) |> Enum.uniq() |> Enum.sort() == [
             Unicode,
             String,
             :erlang
           ]

    assert {String, :valid?, 1} in calls
    assert Enum.reject(remote_calls(Unicode), &match?({:erlang, :get_module_info, _}, &1)) == []

    for module <- [
          Ed25519,
          ECDSAP384,
          MLDSA87,
          KMS,
          COSE,
          CBOR,
          Keys,
          HashEnvelope,
          Text,
          Unicode,
          Decode,
          Verify
        ],
        {m, f, _a} <- remote_calls(module) do
      refute m == :unicode or m == :unicode_util or
               (m == String and f in [:normalize, :to_charlist]),
             "#{inspect(module)} calls #{inspect(m)}.#{f}"
    end
  end

  test "Ed25519: the private key is 32 bytes, given directly or by a zero-arity reference, and the seed length is a module constant" do
    src = source(Ed25519)
    assert src =~ "@private_key_bytes 32"
    assert src =~ "byte_size(key) == @private_key_bytes"
    assert src =~ ~r/resolve\(key\) when is_function\(key, 0\) do\s+\{:ok, key\.\(\)\}/
    refute src =~ ~r/private_key:\s*<</, "a literal key under lib/"
  end

  test "MLDSA87: a 32-byte seed and a 2,592-byte public key, each given directly or by a zero-arity reference" do
    src = source(MLDSA87)
    assert src =~ "@private_key_bytes 32"
    assert src =~ "@public_key_bytes 2592"
    assert src =~ "read(seed, :private_key, @private_key_bytes, :not_32_bytes)"
    assert src =~ "read(public, :public_key, @public_key_bytes, :not_2592_bytes)"
    assert src =~ ~r/resolve\(key\) when is_function\(key, 0\) do\s+\{:ok, key\.\(\)\}/
    refute src =~ ~r/(private|public)_key:\s*<</, "a literal key under lib/"
    assert src =~ "{:seed, seed}", "signs from the seed, never from a stored expanded key"
  end

  defp remote_calls(module) do
    module
    |> forms()
    |> collect_remote_calls()
    |> Enum.reject(fn {m, _f, _a} -> m == module end)
    |> Enum.uniq()
    |> Enum.sort()
  end

  defp source(module), do: File.read!(Enum.find(@lib, &(Path.basename(&1) == @source[module])))

  defp forms(module) do
    {:ok, {^module, [abstract_code: {:raw_abstract_v1, forms}]}} =
      :beam_lib.chunks(:code.which(module), [:abstract_code])

    forms
  end

  defp collect_crypto_args(forms) do
    walk = fn
      {:call, _, {:remote, _, {:atom, _, :crypto}, {:atom, _, function}}, args}, acc, rec ->
        Enum.reduce(args, [{function, args} | acc], fn a, acc -> rec.(a, acc, rec) end)

      t, acc, rec when is_tuple(t) ->
        Enum.reduce(Tuple.to_list(t), acc, fn a, acc -> rec.(a, acc, rec) end)

      l, acc, rec when is_list(l) ->
        Enum.reduce(l, acc, fn a, acc -> rec.(a, acc, rec) end)

      _, acc, _ ->
        acc
    end

    walk.(forms, [], walk)
  end

  defp collect_remote_calls(forms) do
    walk = fn
      {:call, _, {:remote, _, {:atom, _, m}, {:atom, _, f}}, args}, acc, rec ->
        Enum.reduce(args, [{m, f, length(args)} | acc], fn a, acc -> rec.(a, acc, rec) end)

      t, acc, rec when is_tuple(t) ->
        Enum.reduce(Tuple.to_list(t), acc, fn a, acc -> rec.(a, acc, rec) end)

      l, acc, rec when is_list(l) ->
        Enum.reduce(l, acc, fn a, acc -> rec.(a, acc, rec) end)

      _, acc, _ ->
        acc
    end

    walk.(forms, [], walk)
  end
end
