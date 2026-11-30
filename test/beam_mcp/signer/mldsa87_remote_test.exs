# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.MLDSA87RemoteTest do
  # `remote:`, the key held in a KMS or an HSM. Two kinds of remote here:
  #
  #   * a local stand-in that signs `{:raw, bytes}` with ACVP's keyGen pair through `:crypto`;
  #   * AWS KMS itself, replayed: test/fixtures/mldsa87/aws_kms.json holds signatures an
  #     ML_DSA_87 key in KMS made on 2026-11-29, RAW and EXTERNAL_MU. The replay answers with the
  #     recorded signature only when it is asked exactly what KMS was asked, so the μ this module
  #     computes is held to the μ KMS signed, and each recorded signature verifies over the full
  #     message under pure ML-DSA-87 (the module's own check), which is what makes that μ right.
  use ExUnit.Case, async: true

  alias BeamMCP.Signer.MLDSA87

  @moduletag :mldsa87

  @pair "test/fixtures/mldsa87/acvp_keygen.json"
        |> File.read!()
        |> Jason.decode!()
        |> Map.fetch!("test")
  @seed Base.decode16!(@pair["seed"])
  @pub Base.decode16!(@pair["pk"])

  @kms "test/fixtures/mldsa87/aws_kms.json" |> File.read!() |> Jason.decode!()
  @kms_pub Base.decode16!(@kms["pk"])
  @small @kms["small"]["message"]
  @large :binary.copy("b", 10_000)

  defp hex(section, field), do: Base.decode16!(@kms[section][field])

  # A stand-in remote: signs raw bytes with the ACVP seed, and reports each request.
  defp local_remote(test_pid) do
    fn request ->
      send(test_pid, {:asked, request})

      case request do
        {:raw, bytes} -> {:ok, :crypto.sign(:mldsa87, :none, bytes, {:seed, @seed})}
        {:external_mu, _mu} -> {:error, :this_stand_in_signs_raw_only}
      end
    end
  end

  # AWS KMS, replayed: one recorded request and its recorded answer.
  defp kms_replay(test_pid, expected_request, signature) do
    fn request ->
      send(test_pid, {:asked, request})

      if request == expected_request,
        do: {:ok, signature},
        else: {:error, :not_what_kms_was_asked}
    end
  end

  defp verify(bytes, sig, pub), do: :crypto.verify(:mldsa87, :none, bytes, sig, pub)

  describe "the request it sends" do
    test "at most 4,096 bytes: the bytes themselves, and the signature verifies" do
      bytes = :binary.copy("a", 4096)
      assert {:ok, sig} = MLDSA87.sign(bytes, remote: local_remote(self()), public_key: @pub)
      assert_received {:asked, {:raw, ^bytes}}
      assert verify(bytes, sig, @pub)
    end

    test "AWS KMS, RAW: the recorded signature over the small message is accepted" do
      remote = kms_replay(self(), {:raw, @small}, hex("small", "raw_signature"))
      assert {:ok, sig} = MLDSA87.sign(@small, remote: remote, public_key: @kms_pub)
      assert sig == hex("small", "raw_signature")
    end

    test "above 4,096 bytes: μ, exactly the μ AWS KMS signed, and never the message" do
      mu = hex("large", "mu")
      remote = kms_replay(self(), {:external_mu, mu}, hex("large", "mu_signature"))
      assert {:ok, sig} = MLDSA87.sign(@large, remote: remote, public_key: @kms_pub)
      assert_received {:asked, {:external_mu, ^mu}}
      refute_received {:asked, {:raw, _}}
      assert byte_size(mu) == 64
      assert verify(@large, sig, @kms_pub)
    end

    test "mu: :always sends μ for a small message too, and KMS's μ signature verifies over it" do
      mu = hex("small", "mu")
      remote = kms_replay(self(), {:external_mu, mu}, hex("small", "mu_signature"))

      assert {:ok, sig} =
               MLDSA87.sign(@small, remote: remote, public_key: @kms_pub, mu: :always)

      assert verify(@small, sig, @kms_pub)
    end

    test "4,097 bytes go as μ; and the empty message too, which KMS cannot take raw (1 to 4,096)" do
      for bytes <- [:binary.copy("a", 4097), ""] do
        assert {:error, {:remote, {:error, :this_stand_in_signs_raw_only}}} =
                 MLDSA87.sign(bytes, remote: local_remote(self()), public_key: @pub)

        assert_received {:asked, {:external_mu, <<_::binary-size(64)>>}}
      end
    end

    test "mu: :never sends the bytes, however many" do
      assert {:ok, sig} =
               MLDSA87.sign(@large, remote: local_remote(self()), public_key: @pub, mu: :never)

      assert_received {:asked, {:raw, @large}}
      assert verify(@large, sig, @pub)
    end

    test "the function is called once per signature" do
      assert {:ok, _} = MLDSA87.sign("x", remote: local_remote(self()), public_key: @pub)
      assert_received {:asked, _}
      refute_received {:asked, _}
    end
  end

  describe "what it refuses" do
    test "both a seed and a remote: one key, held in one place" do
      assert {:error, :private_key_and_remote} =
               MLDSA87.sign("x",
                 private_key: @seed,
                 remote: local_remote(self()),
                 public_key: @pub
               )

      refute_received {:asked, _}
    end

    test "a remote that is not a one-argument function" do
      for bad <- [fn -> :ok end, :kms, "arn:aws:kms:..."] do
        assert {:error, {:remote, :not_a_function}} =
                 MLDSA87.sign("x", remote: bad, public_key: @pub)
      end
    end

    test "an unknown :mu" do
      assert {:error, {:mu, :invalid}} =
               MLDSA87.sign("x", remote: local_remote(self()), public_key: @pub, mu: :sometimes)

      refute_received {:asked, _}
    end

    test "the public key is still required, and is read before the service is asked" do
      assert {:error, :no_public_key} = MLDSA87.sign("x", remote: local_remote(self()))

      assert {:error, {:public_key, :not_2592_bytes}} =
               MLDSA87.sign("x", remote: local_remote(self()), public_key: "short")

      refute_received {:asked, _}
    end

    test "the service's own refusal comes back as its reason" do
      remote = fn _ -> {:error, {:throttled, "Rate exceeded"}} end

      assert {:error, {:remote, {:error, {:throttled, "Rate exceeded"}}}} =
               MLDSA87.sign("x", remote: remote, public_key: @pub)

      # A host that answers {:error, :raised} is told apart from one that raised.
      assert {:error, {:remote, {:error, :raised}}} =
               MLDSA87.sign("x", remote: fn _ -> {:error, :raised} end, public_key: @pub)
    end

    test "a function that raises, throws or exits: answered, its reason dropped" do
      for remote <- [
            fn _ -> raise "credentials expired for key 1234" end,
            fn _ -> throw(:boom) end,
            fn _ -> exit(:boom) end
          ] do
        assert {:error, {:remote, :raised}} = MLDSA87.sign("x", remote: remote, public_key: @pub)
      end
    end

    test "an answer that is not {:ok, binary} or {:error, _}, or a signature of another size" do
      assert {:error, {:remote, :bad_answer}} =
               MLDSA87.sign("x", remote: fn _ -> :ok end, public_key: @pub)

      assert {:error, {:remote, :bad_answer}} =
               MLDSA87.sign("x", remote: fn _ -> {:ok, 4627} end, public_key: @pub)

      assert {:error, {:remote, :not_4627_bytes}} =
               MLDSA87.sign("x", remote: fn _ -> {:ok, "sig"} end, public_key: @pub)
    end

    test "a service that signs with another key: caught by the check, nothing returned" do
      assert {:error, {:public_key, :does_not_verify}} =
               MLDSA87.sign("x", remote: local_remote(self()), public_key: @kms_pub)
    end

    test "a signature over other bytes (a service answering for the wrong request)" do
      other = :crypto.sign(:mldsa87, :none, "y", {:seed, @seed})

      assert {:error, {:public_key, :does_not_verify}} =
               MLDSA87.sign("x", remote: fn _ -> {:ok, other} end, public_key: @pub)
    end
  end
end
