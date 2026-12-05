# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.AssuranceCaseTest do
  @moduledoc """
  The assurance case's rows on a quantum adversary name the tests behind them. A citation is a
  test file's path in backticks followed by test names in straight double quotes; each name
  must be a `test "..."` in that file.
  """
  use ExUnit.Case, async: true

  @root Path.expand("../../..", __DIR__)

  test "the rows on a quantum adversary are three, and each test they cite is in the tree by name" do
    rows =
      @root
      |> Path.join("docs/assurance-case.md")
      |> File.read!()
      |> String.split("\n")
      |> Enum.filter(&String.starts_with?(&1, "| A quantum adversary"))

    assert length(rows) == 3

    for row <- rows do
      cited = citations(row)
      assert cited != [], "a row cites no test: #{row}"

      for {path, names} <- cited do
        source = @root |> Path.join(path) |> File.read!()
        assert names != [], "#{path} is cited without a test name"

        for name <- names,
            do: assert(source =~ ~s(test "#{name}"), "#{path} has no test #{inspect(name)}")
      end
    end
  end

  test "the reader pairs each name with the last path before it" do
    assert citations(
             ~s(prose "not a name" `test/a_test.exs` "one" "two"; `test/b_test.exs` "three")
           ) ==
             [{"test/a_test.exs", ["one", "two"]}, {"test/b_test.exs", ["three"]}]
  end

  defp citations(row) do
    case Regex.split(~r/(?=`test\/[^`]+_test\.exs`)/, row, parts: 2) do
      [_prose, from_path] ->
        ~r/`(test\/[^`]+_test\.exs)`|"([^"]+)"/
        |> Regex.scan(from_path)
        |> Enum.reduce([], fn
          [_, path], acc when path != "" -> [{path, []} | acc]
          [_, "", name], [{path, names} | rest] -> [{path, names ++ [name]} | rest]
        end)
        |> Enum.reverse()

      [_no_path] ->
        []
    end
  end
end
