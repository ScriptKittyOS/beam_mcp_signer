# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.PublicationTest do
  # The owner's rule (2026-11-30): nothing about the company's compliance work (controlled
  # information, protected environments) on any public surface. 0.4.0 shipped such a notice at the
  # top of the README; it is removed, and this keeps it removed. The words are built from pieces so
  # this file does not carry them itself.
  use ExUnit.Case, async: true

  # A function, not an attribute: OTP 28 regexes are references and cannot be escaped into one.
  defp compliance_terms do
    [~r/\bC#{"UI"}\b/, ~r/Controlled #{"Unclassified"}/i, ~r/encl#{"ave"}/i]
  end

  test "no tracked file names the company's compliance work" do
    {out, 0} = System.cmd("git", ["ls-files", "-z"])

    hits =
      for file <- String.split(out, <<0>>, trim: true),
          {line, n} <- file |> File.read!() |> String.split("\n") |> Enum.with_index(1),
          Enum.any?(compliance_terms(), &Regex.match?(&1, line)),
          do: "#{file}:#{n}"

    assert hits == [], "compliance-program text in: #{inspect(hits)}"
  end
end
