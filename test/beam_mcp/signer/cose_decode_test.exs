# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.COSE.DecodeTest do
  # The verifier's strict decoder against N6 profile v0.1 §2.2, the inputs written here from the
  # profile's own text (its D0 to D18 table and the worked examples in its notes), and against
  # the test-only decoder (test/support/strict_cbor.exs), written separately: both must accept
  # exactly what the encoder writes, and agree on whether any input is canonical.
  #
  # With N6_VECTORS set to a checkout's vectors/n6 directory, the encoding/ directory of the
  # shared vector set runs too: every positive decodes, every negative gives its expected code.
  use ExUnit.Case, async: true

  alias BeamMCP.Signer.COSE.{CBOR, Decode}
  alias BeamMCP.Signer.Test.StrictCBOR

  defp hex(h), do: h |> String.replace(" ", "") |> Base.decode16!(case: :lower)

  describe "the profile's worked examples (§2.2 notes)" do
    test "a head whose declared size cannot be satisfied is truncated, R counted from after it" do
      assert Decode.decode(hex("8301f7")) == {:error, :truncated}
      assert Decode.decode(hex("a120")) == {:error, :truncated}
      # R runs to the end of the whole input, so this passes both fit checks.
      assert Decode.decode(hex("82 83 00 00 f7")) == {:error, :simple_forbidden}
    end

    test "heads of 2^63 or more are truncated" do
      for h <- ["bb 8000000000000000", "9b ffffffffffffffff", "5b ffffffffffffffff"] do
        assert Decode.decode(hex(h)) == {:error, :truncated}, h
      end
    end

    test "16 nested arrays decode, 17 are too deep, also when nothing follows the heads" do
      assert {:ok, _} = Decode.decode(:binary.copy(<<0x81>>, 15) <> <<0x80>>)
      assert Decode.decode(:binary.copy(<<0x81>>, 16) <> <<0x80>>) == {:error, :too_deep}
      assert Decode.decode(:binary.copy(<<0x81>>, 17)) == {:error, :too_deep}
    end

    test "65,535 array elements decode (65,536 items); 65,536 are refused at the head" do
      assert {:ok, list} = Decode.decode(<<0x99, 0xFF, 0xFF>> <> :binary.copy(<<0>>, 65_535))
      assert length(list) == 65_535

      assert Decode.decode(<<0x9A, 0, 1, 0, 0>> <> :binary.copy(<<0>>, 65_536)) ==
               {:error, :too_many_items}

      # A count that cannot fit is truncated before the item limit is consulted.
      assert Decode.decode(<<0x9A, 0, 1, 0, 0>>) == {:error, :truncated}
    end

    test "the input's size: 1,048,576 bytes is the ceiling" do
      at = <<0x5A, 0x00, 0x0F, 0xFF, 0xFB>> <> :binary.copy(<<0>>, 1_048_571)
      assert byte_size(at) == 1_048_576
      assert {:ok, {:bytes, _}} = Decode.decode(at)
      assert Decode.decode(at <> <<0>>) == {:error, :too_large}
    end

    test "a text of 65,536 bytes decodes; one longer is text_too_long, or truncated if short" do
      assert {:ok, _} = Decode.decode(<<0x79, 0xFF, 0xFF>> <> :binary.copy("a", 65_535))
      assert {:ok, _} = Decode.decode(<<0x7A, 0, 1, 0, 0>> <> :binary.copy("a", 65_536))

      assert Decode.decode(<<0x7A, 0, 1, 0, 1>> <> :binary.copy("a", 65_537)) ==
               {:error, :text_too_long}

      assert Decode.decode(<<0x7A, 0, 1, 0, 1>> <> "a") == {:error, :truncated}
    end
  end

  describe "each step's code (§2.2 table)" do
    test "D1 to D5: no head, ill-formed heads, indefinite lengths, short arguments" do
      assert Decode.decode(<<>>) == {:error, :truncated}

      for h <- ["1c", "3d", "fe", "1f", "3f", "df", "ff", "f8 00", "f8 1f"] do
        assert Decode.decode(hex(h)) == {:error, :not_well_formed}, h
      end

      for h <- ["5f", "7f", "9f", "bf"],
          do: assert(Decode.decode(hex(h)) == {:error, :indefinite_length})

      for h <- ["18", "19 00", "1a 0000", "1b 00000000000000"],
          do: assert(Decode.decode(hex(h)) == {:error, :truncated})
    end

    test "D6 before D7: anything but an unsigned integer in key position is key_not_uint" do
      for key <- ["6161", "4101", "80", "20", "f93c00", "c000", "f5"] do
        assert Decode.decode(hex("a2 00 00 " <> key <> " 00")) == {:error, :key_not_uint}, key
      end
    end

    test "D7: tags, floats and simple values other than false, true and null" do
      assert Decode.decode(hex("c0 00")) == {:error, :tag_forbidden}

      for h <- ["f93c00", "fa3f800000", "fb3ff0000000000000"],
          do: assert(Decode.decode(hex(h)) == {:error, :float_forbidden})

      for h <- ["f7", "e0", "f8 20", "f8 ff"],
          do: assert(Decode.decode(hex(h)) == {:error, :simple_forbidden})

      assert Decode.decode(hex("83 f4 f5 f6")) == {:ok, [false, true, nil]}
    end

    test "D8: every argument in shortest form, values and lengths alike" do
      for h <- [
            "18 17",
            "19 00ff",
            "1a 0000ffff",
            "1b 00000000ffffffff",
            "38 00",
            "58 01 00",
            "98 01 00"
          ] do
        assert Decode.decode(hex(h)) == {:error, :noncanonical}, h
      end

      assert Decode.decode(hex("18 18")) == {:ok, 24}
    end

    test "D9, D10: keys below 2^32, ascending, distinct; a non-shortest duplicate is noncanonical" do
      assert Decode.decode(hex("a1 1b 0000000100000000 00")) == {:error, :key_not_uint}
      assert {:ok, %{0xFFFFFFFF => 0}} = Decode.decode(hex("a1 1a ffffffff 00"))
      assert Decode.decode(hex("a2 00 00 00 00")) == {:error, :duplicate_key}
      assert Decode.decode(hex("a2 01 00 00 00")) == {:error, :noncanonical}
      assert Decode.decode(hex("a2 00 00 18 00 00")) == {:error, :noncanonical}
    end

    test "D11: integers down to -2^63 and up to 2^64-1" do
      assert Decode.decode(hex("3b 7fffffffffffffff")) == {:ok, -9_223_372_036_854_775_808}
      assert Decode.decode(hex("3b 8000000000000000")) == {:error, :int_out_of_range}
      assert Decode.decode(hex("1b ffffffffffffffff")) == {:ok, 18_446_744_073_709_551_615}
    end

    test "D15, D16: UTF-8 over the whole string first, then the text rule" do
      assert Decode.decode(<<0x63, 0xE2, 0x80, 0x8B>>) == {:error, :text_format_control}
      assert Decode.decode(<<0x62, 0xED, 0xA0>>) == {:error, :invalid_utf8}
      # U+200B, then a lone continuation byte: invalid_utf8 wins (D15 before D16).
      assert Decode.decode(<<0x64, 0xE2, 0x80, 0x8B, 0x80>>) == {:error, :invalid_utf8}
      # "e" + U+0301: the NFC quick check says MAYBE.
      assert Decode.decode(<<0x63, ?e, 0xCC, 0x81>>) == {:error, :nfc_maybe}
    end

    test "D17: nothing after the top-level item" do
      assert Decode.decode(hex("00 00")) == {:error, :trailing_bytes}
    end
  end

  describe "what a decode costs" do
    # The text rule is the costly step of a decode (five table lookups for each code point
    # that is not ASCII), and it runs before any signature is checked. Until 1.0.2 a decode
    # ran it twice: reading, and again in the round trip that checks the encoding is the
    # canonical one. Nothing held it to once, so a return to twice would have passed the suite
    # (a review of the 1.0.2 candidate). Every call of the rule in one decode is traced here.
    test "each text string is put to the text rule once" do
      texts = for i <- 1..15, do: String.duplicate("\u00E9", 100 + i)
      {:ok, bytes} = CBOR.encode(texts)
      rule = {BeamMCP.Signer.COSE.Text, :check, 1}
      parent = self()

      pid =
        spawn(fn ->
          receive do
            :go -> send(parent, {:decoded, Decode.decode(bytes)})
          end
        end)

      :erlang.trace_pattern(rule, true, [:local])
      :erlang.trace(pid, true, [:call])
      send(pid, :go)
      assert_receive {:decoded, {:ok, ^texts}}, 5_000
      ref = :erlang.trace_delivered(pid)
      assert_receive {:trace_delivered, ^pid, ^ref}, 5_000
      :erlang.trace_pattern(rule, false, [:local])

      checked = calls(pid, [])
      assert Enum.sort(checked) == Enum.sort(texts), "#{length(checked)} calls for 15 strings"
    end

    defp calls(pid, acc) do
      receive do
        {:trace, ^pid, :call, {_module, :check, [text]}} -> calls(pid, [text | acc])
      after
        0 -> acc
      end
    end
  end

  describe "agreement with the encoder and with the separate decoder" do
    test "everything the encoder writes decodes to the same value, under both decoders" do
      :rand.seed(:exsss, {71, 5, 0})

      for _ <- 1..2_000 do
        value = random_value(3)
        {:ok, bytes} = CBOR.encode(value)
        assert Decode.decode(bytes) == {:ok, value}
        assert StrictCBOR.decode(bytes) == {:ok, value}
      end
    end

    test "on mutated inputs the two decoders agree on what is canonical" do
      :rand.seed(:exsss, {71, 5, 1})

      for _ <- 1..5_000 do
        {:ok, bytes} = CBOR.encode(random_value(3))
        mutated = mutate(bytes)

        assert match?({:ok, _}, Decode.decode(mutated)) ==
                 match?({:ok, _}, StrictCBOR.decode(mutated)),
               Base.encode16(mutated, case: :lower)
      end
    end
  end

  if dir = System.get_env("N6_VECTORS") do
    describe "the shared vector set's encoding/ directory (N6_VECTORS)" do
      test "positives decode; negatives give their expected code" do
        positives = Path.wildcard(Path.join(unquote(dir), "encoding/positive/*.cbor"))
        negatives = Path.wildcard(Path.join(unquote(dir), "encoding/negative/*/*.cbor"))
        assert positives != [] and negatives != []

        for path <- positives do
          assert {:ok, _} = Decode.decode(File.read!(path)), path
        end

        for path <- negatives do
          expect = File.read!(Path.rootname(path) <> ".expect")
          [_, code] = Regex.run(~r/verdict_code: (\w+)/, expect)
          assert Decode.decode(File.read!(path)) == {:error, String.to_atom(code)}, path
        end
      end
    end
  end

  defp random_value(0), do: random_scalar()

  defp random_value(depth) do
    case :rand.uniform(4) do
      1 -> for _ <- 1..:rand.uniform(4), do: random_value(depth - 1)
      2 -> Map.new(1..:rand.uniform(4), fn _ -> {random_key(), random_value(depth - 1)} end)
      _ -> random_scalar()
    end
  end

  defp random_key, do: Enum.random([0, 1, 23, 24, 255, 256, 65_535, 65_536, 0xFFFFFFFF])

  defp random_scalar do
    Enum.random([
      Enum.random([0, 23, 24, 255, 256, 65_535, 65_536, 0xFFFFFFFF, 0x100000000]),
      -Enum.random([1, 24, 25, 256, 257, 65_536, 65_537, 0x100000000, 0x8000000000000000]),
      {:bytes, :crypto.strong_rand_bytes(Enum.random([0, 1, 23, 24, 300]))},
      Enum.random(["", "a", "κόσμε", "日本語", String.duplicate("x", 24)]),
      true,
      false,
      nil
    ])
  end

  defp mutate(bytes) do
    case :rand.uniform(3) do
      1 ->
        i = :rand.uniform(byte_size(bytes)) - 1
        b = :binary.at(bytes, i)
        flipped = Bitwise.bxor(b, Bitwise.bsl(1, :rand.uniform(8) - 1))

        binary_part(bytes, 0, i) <>
          <<flipped>> <> binary_part(bytes, i + 1, byte_size(bytes) - i - 1)

      2 ->
        binary_part(bytes, 0, :rand.uniform(byte_size(bytes)) - 1)

      3 ->
        bytes <> <<:rand.uniform(256) - 1>>
    end
  end
end
