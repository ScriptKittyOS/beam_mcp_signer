# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.COSE.HashEnvelopeTenGBTest do
  # A 10 GiB file signed in constant memory, and verified holding only the digest and the
  # signature. The file is sparse (no disk is written, the kernel reads it back as zeros), so
  # the test costs one SHA-512 pass in the VM and one in `sha512sum`, an implementation outside
  # it. Excluded by default; run with `mix test --only ten_gb` (CI's box leg runs it).
  use ExUnit.Case, async: false

  alias BeamMCP.Signer.COSE.HashEnvelope
  alias BeamMCP.Signer.Test.HashEnvelopeVerifier
  alias BeamMCP.Signer.TestTmp

  @moduletag :ten_gb
  @moduletag :mldsa87
  @moduletag timeout: 900_000

  @pair "test/fixtures/mldsa87/acvp_keygen.json"
        |> File.read!()
        |> Jason.decode!()
        |> Map.fetch!("test")
  @seed Base.decode16!(@pair["seed"])
  @pub Base.decode16!(@pair["pk"])

  @size 10 * 1024 * 1024 * 1024
  @chunk 1_048_576
  @growth_limit 64 * 1_048_576

  setup do
    dir = TestTmp.dir!("hash-envelope-10g")
    path = Path.join(dir, "clip")
    {:ok, fd} = :file.open(path, [:write, :raw])
    {:ok, @size} = :file.position(fd, @size)
    :ok = :file.truncate(fd)
    :ok = :file.close(fd)
    on_exit(fn -> File.rm_rf(dir) end)
    %{path: path}
  end

  # The OS's view, with no sampling gap: Linux resets the process's peak resident set (VmHWM) to
  # its current one on "5" written to clear_refs (proc(5)), so VmHWM after the stream is the
  # peak during it. Where that is unavailable the line says so and only the sampled bound holds.
  defp reset_peak_rss, do: File.write("/proc/self/clear_refs", "5") == :ok

  defp status_kb(field) do
    with {:ok, status} <- File.read("/proc/self/status"),
         [_, kb] <- Regex.run(~r/^#{field}:\s+(\d+) kB$/m, status) do
      String.to_integer(kb) * 1024
    else
      _ -> nil
    end
  end

  # The VM's total memory, sampled every 50 ms until told to stop: the peak comes back.
  defp sample(peak) do
    receive do
      {:stop, from} -> send(from, {:peak, peak})
    after
      50 -> sample(max(peak, :erlang.memory(:total)))
    end
  end

  test "10 GiB through sign_stream/2: memory stays flat, and the digest is sha512sum's", %{
    path: path
  } do
    assert File.stat!(path).size == @size
    :erlang.garbage_collect()
    rss_measured? = reset_peak_rss()
    rss_start = status_kb("VmRSS")
    start = :erlang.memory(:total)
    sampler = spawn_link(fn -> sample(start) end)

    {micros, result} =
      :timer.tc(fn ->
        HashEnvelope.sign_stream(File.stream!(path, @chunk),
          private_key: @seed,
          public_key: @pub,
          typ: "application/vnd.example.b80.test_hash.v0+cose",
          preimage_type: "application/octet-stream"
        )
      end)

    send(sampler, {:stop, self()})
    assert_receive {:peak, peak}, 1_000
    assert {:ok, carrier} = result

    growth = peak - start
    rss_peak = if rss_measured?, do: status_kb("VmHWM")

    IO.puts(
      "\n10 GiB: #{div(micros, 1000)} ms; VM memory at start #{start} B, peak #{peak} B, " <>
        "growth #{growth} B (limit #{@growth_limit}); carrier #{byte_size(carrier)} B"
    )

    assert growth < @growth_limit

    if rss_peak && rss_start do
      IO.puts(
        "RSS (VmHWM, no sampling gap): start #{rss_start} B, peak #{rss_peak} B, growth #{rss_peak - rss_start} B"
      )

      assert rss_peak - rss_start < @growth_limit
    else
      IO.puts("RSS: NOT MEASURED (no /proc/self/clear_refs here); the sampled bound alone holds")
    end

    # The verifier holds the carrier and the public key, never the file.
    assert {:ok, %{digest: digest, payload_hash: -44}} =
             HashEnvelopeVerifier.verify(carrier, @pub)

    {out, 0} = System.cmd("sha512sum", [path])
    [hex | _] = String.split(out)
    assert Base.encode16(digest, case: :lower) == hex
  end
end
