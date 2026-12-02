# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.COSE.Decode do
  @moduledoc false
  # N6's strict decoder (profile v0.1 §2.2), for `BeamMCP.Signer.Verify`: one left-to-right,
  # depth-first scan, and the code of the first failing check met, in the profile's order --
  # D0 once; D1 to D16 at every head; D17, then D18 (the re-encoding under `COSE.CBOR`,
  # byte-compared with the input) at the end. Values come back in the encoder's own form:
  # integers, `{:bytes, b}`, text as a binary, lists, maps, true, false, nil. Nothing is
  # returned from an input that fails, and nothing is reserved for a declared count or length
  # before its fit check passes (D12, D13): the allocation guard.
  #
  # Untrusted input reaches this module, so it never raises on bytes: every failure is a code.

  import Bitwise

  alias BeamMCP.Signer.COSE.{CBOR, Text}

  @max_size 1_048_576
  @max_depth 16
  @max_items 65_536

  @type code ::
          :too_large
          | :truncated
          | :not_well_formed
          | :indefinite_length
          | :key_not_uint
          | :tag_forbidden
          | :float_forbidden
          | :simple_forbidden
          | :noncanonical
          | :duplicate_key
          | :int_out_of_range
          | :too_deep
          | :too_many_items
          | Text.reason()
          | :trailing_bytes

  @spec decode(binary()) :: {:ok, CBOR.value()} | {:error, code()}
  def decode(input) when is_binary(input) and byte_size(input) > @max_size,
    do: {:error, :too_large}

  def decode(input) when is_binary(input) do
    {value, rest, _items} = item(input, :value, 0, 1)

    cond do
      rest != <<>> -> {:error, :trailing_bytes}
      CBOR.encode_decoded(value) != {:ok, input} -> {:error, :noncanonical}
      true -> {:ok, value}
    end
  catch
    {:refused, code} -> {:error, code}
  end

  # D1
  defp item(<<>>, _position, _depth, _items), do: refuse(:truncated)

  defp item(<<major::3, info::5, rest::binary>>, position, depth, items) do
    well_formed(major, info)
    {arg, rest} = argument(info, rest)
    # D5: a two-byte simple value below 32 is not well-formed CBOR (RFC 8949 §3.3).
    if major == 7 and info == 24 and arg < 32, do: refuse(:not_well_formed)
    # D6: in key position only an unsigned integer, whatever else the head would be.
    if position == :key and major != 0, do: refuse(:key_not_uint)
    allowed(major, info)
    if major <= 5, do: shortest(info, arg)
    # D9
    if position == :key and arg > 0xFFFFFFFF, do: refuse(:key_not_uint)
    value(major, arg, rest, depth, items)
  end

  # D2, D3
  defp well_formed(_major, info) when info in 28..30, do: refuse(:not_well_formed)
  defp well_formed(major, 31) when major in [0, 1, 6, 7], do: refuse(:not_well_formed)
  defp well_formed(_major, 31), do: refuse(:indefinite_length)
  defp well_formed(_major, _info), do: :ok

  # D4
  defp argument(info, rest) when info < 24, do: {info, rest}
  defp argument(24, <<n, rest::binary>>), do: {n, rest}
  defp argument(25, <<n::16, rest::binary>>), do: {n, rest}
  defp argument(26, <<n::32, rest::binary>>), do: {n, rest}
  defp argument(27, <<n::64, rest::binary>>), do: {n, rest}
  defp argument(_info, _rest), do: refuse(:truncated)

  # D7: no tags, no floats, and of the simple values only false, true and null.
  defp allowed(6, _info), do: refuse(:tag_forbidden)
  defp allowed(7, info) when info in 25..27, do: refuse(:float_forbidden)
  defp allowed(7, info) when info in 20..22, do: :ok
  defp allowed(7, _info), do: refuse(:simple_forbidden)
  defp allowed(_major, _info), do: :ok

  # D8
  defp shortest(24, arg) when arg < 24, do: refuse(:noncanonical)
  defp shortest(25, arg) when arg < 0x100, do: refuse(:noncanonical)
  defp shortest(26, arg) when arg < 0x10000, do: refuse(:noncanonical)
  defp shortest(27, arg) when arg < 0x100000000, do: refuse(:noncanonical)
  defp shortest(_info, _arg), do: :ok

  defp value(0, n, rest, _depth, items), do: {n, rest, items}
  # D11
  defp value(1, n, _rest, _depth, _items) when n >= 1 <<< 63, do: refuse(:int_out_of_range)
  defp value(1, n, rest, _depth, items), do: {-1 - n, rest, items}

  defp value(2, n, rest, _depth, items) do
    {b, rest} = take(rest, n)
    {{:bytes, b}, rest, items}
  end

  defp value(3, n, rest, _depth, items) do
    # D13 before D14: a head that cannot be satisfied is truncated, whatever its length.
    {t, rest} = take(rest, n)

    # D14 to D16: the length, then UTF-8 over the whole string, then the text rule.
    case Text.check(t) do
      :ok -> {t, rest, items}
      {:error, code} -> refuse(code)
    end
  end

  defp value(4, n, rest, depth, items) do
    items = container(n, 1, rest, depth, items)
    array(n, rest, depth + 1, items, [])
  end

  defp value(5, n, rest, depth, items) do
    items = container(n, 2, rest, depth, items)
    map(n, rest, depth + 1, items, nil, %{})
  end

  defp value(7, 20, rest, _depth, items), do: {false, rest, items}
  defp value(7, 21, rest, _depth, items), do: {true, rest, items}
  defp value(7, 22, rest, _depth, items), do: {nil, rest, items}

  # D12: depth, then the fit check, then the item count, all at the head. Each contained item
  # takes at least one byte, so n items need n bytes and n pairs 2n: the count is compared with
  # R divided by that size (R from after this head to the end of the whole input), never
  # multiplied first, and only a count that fits is counted.
  defp container(n, per_item, rest, depth, items) do
    cond do
      depth + 1 > @max_depth -> refuse(:too_deep)
      n > div(byte_size(rest), per_item) -> refuse(:truncated)
      items + n * per_item > @max_items -> refuse(:too_many_items)
      true -> items + n * per_item
    end
  end

  # D13: L > R, R the bytes from after the head to the end of the whole input.
  defp take(rest, n) when n > byte_size(rest), do: refuse(:truncated)
  defp take(rest, n), do: {binary_part(rest, 0, n), binary_part(rest, n, byte_size(rest) - n)}

  defp array(0, rest, _depth, items, acc), do: {Enum.reverse(acc), rest, items}

  defp array(n, rest, depth, items, acc) do
    {v, rest, items} = item(rest, :value, depth, items)
    array(n - 1, rest, depth, items, [v | acc])
  end

  defp map(0, rest, _depth, items, _last, acc), do: {acc, rest, items}

  defp map(n, rest, depth, items, last, acc) do
    {key, after_key, items} = item(rest, :key, depth, items)
    key_bytes = binary_part(rest, 0, byte_size(rest) - byte_size(after_key))
    # D10: shortest unsigned heads order bytewise as their values do.
    ordered(last, key_bytes)
    {v, rest, items} = item(after_key, :value, depth, items)
    map(n - 1, rest, depth, items, key_bytes, Map.put(acc, key, v))
  end

  defp ordered(nil, _key), do: :ok
  defp ordered(last, last), do: refuse(:duplicate_key)
  defp ordered(last, key) when last < key, do: :ok
  defp ordered(_last, _key), do: refuse(:noncanonical)

  defp refuse(code), do: throw({:refused, code})
end
