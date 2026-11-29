defmodule Minicrypt.PqTest do
  # Sections 5.5 and 5.6 through the NIF: SLH-DSA with the context string `MC1`, and the hybrid
  # exchange of X25519 and ML-KEM-768. This is core/tests/pq.rs.
  #
  # Both are checked against a second implementation. The key exchange is compared with
  # model/kex_vectors.json, from OpenSSL. The signatures are compared with
  # model/sig_vectors.json, from the `openssl` command: the same key pair from the same seed,
  # and the same signature byte for byte, deterministic and hedged.
  use ExUnit.Case, async: true

  import Minicrypt.Test.Vectors
  alias Minicrypt.Core
  alias Minicrypt.Core.Wire

  defp keypair(sig_alg) do
    seed = if sig_alg == 1, do: fill("seed", 96), else: fill("seed", 48)
    %{signing_key: sk, public_key: pk} = ok!(Core.sig_keygen(sig_alg, seed))
    {sk, pk}
  end

  defp flip(bytes, at) do
    <<before::binary-size(^at), byte, rest::binary>> = bytes
    <<before::binary, Bitwise.bxor(byte, 1), rest::binary>>
  end

  # ------------------------------------------------------------------ 5.5: signatures

  test "signature and key sizes are those of 5.5" do
    for {sig_alg, pk_len, sig_len} <- [{1, 64, 29_792}, {2, 32, 7_856}, {3, 32, 17_088}] do
      {sk, pk} = keypair(sig_alg)
      sig = ok!(Core.sign(sig_alg, sk, "message", nil))
      assert Core.verify(sig_alg, pk, "message", sig) == :ok
      assert {byte_size(pk), byte_size(sig)} == {pk_len, sig_len}, "sig_alg #{sig_alg}"
      assert {Wire.sig_pk_len(sig_alg), Wire.sig_len(sig_alg)} == {{:ok, pk_len}, {:ok, sig_len}}
    end

    assert {:error, {:malformed, _}} = Wire.sig_len(4)
    assert {:error, {:malformed, _}} = Wire.sig_pk_len(0)
  end

  test "signatures verify only for their message and key" do
    # the fast set, so the test is quick
    sig_alg = 3
    {sk, pk} = keypair(sig_alg)
    sig = ok!(Core.sign(sig_alg, sk, "message", nil))
    assert Core.verify(sig_alg, pk, "message", sig) == :ok
    assert Core.verify(sig_alg, pk, "massage", sig) == {:error, :signature}
    assert Core.verify(sig_alg, pk, "message", flip(sig, 100)) == {:error, :signature}

    assert Core.verify(sig_alg, pk, "message", binary_part(sig, 0, byte_size(sig) - 1)) ==
             {:error, :signature}

    assert Core.verify(2, pk, "message", sig) == {:error, :signature}, "read as another parameter set"
    %{public_key: other_pk} = ok!(Core.sig_keygen(sig_alg, fill("another", 48)))
    assert Core.verify(sig_alg, other_pk, "message", sig) == {:error, :signature}
    # the arguments are in the order of the core: a key and a message exchanged do not verify
    assert Core.verify(sig_alg, "message", pk, sig) == {:error, :signature}

    # deterministic without added randomness, different with it
    assert Core.sign(sig_alg, sk, "message", nil) == {:ok, sig}
    hedged = ok!(Core.sign(sig_alg, sk, "message", :binary.copy(<<7>>, 16)))
    assert hedged != sig
    assert Core.verify(sig_alg, pk, "message", hedged) == :ok

    # wrong seed lengths and unknown algorithms
    assert Core.sig_keygen(1, <<0::48*8>>) == {:error, :signature}
    assert Core.sig_keygen(2, <<0::96*8>>) == {:error, :signature}
    assert Core.sig_keygen(4, <<0::48*8>>) == {:error, :signature}
    assert Core.sign(0, sk, "m", nil) == {:error, :signature}
    assert Core.verify(4, pk, "m", sig) == {:error, :signature}
  end

  # 5.5 against OpenSSL: the key pair a seed gives, and the signature a key, a message, the
  # context string `MC1` and given randomness give. FIPS 205 fixes all of them. A signature
  # OpenSSL made under another context string, or under none, is refused.
  test "signatures match a second implementation" do
    doc = load("sig_vectors.json")
    assert hex(doc["context"]) == "MC1"

    results =
      for c <- doc["cases"] do
        sig_alg = c["sig_alg"]
        %{signing_key: sk, public_key: pk} = ok!(Core.sig_keygen(sig_alg, hex(c["seed"])))
        assert sk == hex(c["signing_key"]), "sig_alg #{sig_alg}: the signing key from the same seed"
        assert pk == hex(c["public_key"]), "sig_alg #{sig_alg}: the public key from the same seed"

        matched =
          for s <- c["signatures"] do
            {msg, theirs} = {hex(s["message"]), hex(s["signature"])}
            opt_rand = s["opt_rand"] && hex(s["opt_rand"])
            assert opt_rand != nil == (s["variant"] == "hedged")

            assert Core.sign(sig_alg, sk, msg, opt_rand) == {:ok, theirs},
                   "sig_alg #{sig_alg}, #{s["variant"]}: the two signatures differ"

            # their public key and their signature, with nothing of ours between them
            assert Core.verify(sig_alg, hex(c["public_key"]), msg, theirs) == :ok
          end

        refused =
          for s <- c["refused"] do
            {msg, sig} = {hex(s["message"]), hex(s["signature"])}
            assert {:ok, byte_size(sig)} == Wire.sig_len(sig_alg)
            assert Core.verify(sig_alg, pk, msg, sig) == {:error, :signature}, s["why"]
          end

        {sig_alg, length(matched), length(refused)}
      end

    assert Enum.sort(for {sig_alg, _, _} <- results, do: sig_alg) == [1, 2, 3],
           "one key pair for each sig_alg"

    matched = Enum.sum(for {_, m, _} <- results, do: m)
    refused = Enum.sum(for {_, _, r} <- results, do: r)
    assert {matched, refused} == {6, 2}, "a deterministic and a hedged signature for each, and two to refuse"

    IO.puts(
      "\nsig_vectors.json: #{matched} signatures and 3 key pairs equal to OpenSSL's, byte for byte, and #{refused} refused"
    )
  end

  test "hedged signing takes n bytes of randomness" do
    for {sig_alg, n} <- [{1, 32}, {2, 16}, {3, 16}] do
      {sk, pk} = keypair(sig_alg)

      for wrong <- [0, n - 1, n + 1, 48 - n] do
        assert Core.sign(sig_alg, sk, "m", :binary.copy(<<7>>, wrong)) == {:error, :signature},
               "sig_alg #{sig_alg}, #{wrong} bytes"
      end

      if sig_alg == 3 do
        one = ok!(Core.sign(sig_alg, sk, "m", :binary.copy(<<1>>, n)))
        two = ok!(Core.sign(sig_alg, sk, "m", :binary.copy(<<2>>, n)))
        assert one != two, "fresh randomness, another signature"
        assert Core.verify(sig_alg, pk, "m", one) == :ok and Core.verify(sig_alg, pk, "m", two) == :ok
      end
    end
  end

  # ------------------------------------------------------------------ 5.6: the hybrid key exchange

  test "the hybrid exchange agrees and has the sizes of 5.6" do
    {dx, kem} = {fill("dx", 32), fill("kem", 64)}
    share = ok!(Core.device_start(dx, kem))
    assert byte_size(share) == 32 + 1184

    %{site_share: site_share, y_x: y_x, y_m: y_m} =
      ok!(Core.site_respond(share, fill("sx", 32), fill("m", 32)))

    assert byte_size(site_share) == 32 + 1088
    assert Core.device_finish(dx, kem, site_share) == {:ok, %{y_x: y_x, y_m: y_m}}
    assert y_x != y_m

    # a share altered in either half gives the two sides different outputs
    for i <- [0, 40] do
      got = ok!(Core.device_finish(dx, kem, flip(site_share, i)))
      assert got.y_x != y_x or got.y_m != y_m, "byte #{i}"
    end

    # and so does either of the device's secrets, if it is not the one it started with
    assert ok!(Core.device_finish(fill("other", 32), kem, site_share)).y_x != y_x
    assert ok!(Core.device_finish(dx, fill("other", 64), site_share)).y_m != y_m
  end

  test "the hybrid exchange refuses what 5.6 says to refuse" do
    {dx, kem} = {fill("dx", 32), fill("kem", 64)}
    share = ok!(Core.device_start(dx, kem))
    respond = fn share -> Core.site_respond(share, fill("sx", 32), fill("m", 32)) end
    assert {:ok, _} = respond.(share)

    # FIPS 203 section 7.2, the modulus check: a coefficient of 4095 is not below q = 3329
    <<x::binary-size(32), _, b33, rest::binary>> = share
    bad = <<x::binary, 0xFF, Bitwise.bor(b33, 0x0F), rest::binary>>
    assert respond.(bad) == {:error, :kex}, "an encapsulation key with a coefficient out of range"
    assert respond.(binary_part(share, 0, 1215)) == {:error, :kex}, "a short share"
    assert respond.(share <> <<0>>) == {:error, :kex}, "a long share"

    # an all-zero X25519 output: the peer sent a point of small order
    <<_::binary-size(32), ek::binary>> = share
    assert respond.(<<0::256, ek::binary>>) == {:error, :kex}, "an all-zero X25519 public key at the site"
    %{site_share: <<_::binary-size(32), ct::binary>> = site_share} = ok!(respond.(share))
    assert Core.device_finish(dx, kem, <<0::256, ct::binary>>) == {:error, :kex}, "the same at the device"

    assert Core.device_finish(dx, kem, binary_part(site_share, 0, 1119)) == {:error, :kex},
           "a short site share"
  end

  test "the hybrid exchange matches a second implementation" do
    cases = load("kex_vectors.json")["cases"]
    assert length(cases) >= 4

    for c <- cases do
      b = fn key -> hex(Map.fetch!(c, key)) end
      {dx, kem} = {b.("device_x_secret"), b.("device_kem_seed")}

      assert Core.device_start(dx, kem) == {:ok, b.("device_share")},
             "the device's share from the same secrets"

      assert Core.device_finish(dx, kem, b.("site_share")) == {:ok, %{y_x: b.("y_x"), y_m: b.("y_m")}}
      # and in the other direction: our encapsulation to their key is one they could open,
      # which shows here as our own decapsulation agreeing
      site = ok!(Core.site_respond(b.("device_share"), b.("site_x_secret"), fill("m", 32)))

      assert binary_part(site.site_share, 0, 32) == binary_part(b.("site_share"), 0, 32),
             "the site's X25519 public key from the same secret"

      assert site.y_x == b.("y_x")
      assert ok!(Core.device_finish(dx, kem, site.site_share)).y_m == site.y_m
    end

    IO.puts("\nkex_vectors.json: #{length(cases)} exchanges equal to OpenSSL's")
  end

  # ------------------------------------------------------------------ where they meet the structures

  # 6.10 and 12.5: a `SiteComponentRequest` signed by an online key. 7,937 bytes with `sig_alg`
  # 2 and 17,169 with `sig_alg` 3.
  test "a site component request with a real signature" do
    for {sig_alg, size} <- [{3, 17_169}, {2, 7_937}] do
      {online_sk, online_pk} = keypair(sig_alg)

      request = %{
        centre_id: 1,
        site_id: fill("site", 16),
        cert_id: fill("cert", 16),
        nonce: fill("nonce", 32),
        sent_at: 1_800_000_000,
        sig_alg: sig_alg,
        signature: <<>>
      }

      message = ok!(Core.site_comp_message(ok!(Wire.before_signature(request))))
      request = %{request | signature: ok!(Core.sign(sig_alg, online_sk, message, fill("hedge", 16)))}
      bytes = ok!(Wire.encode(:site_component_request, request))
      assert byte_size(bytes) == size, "sig_alg #{sig_alg}"

      got = ok!(Wire.decode(:site_component_request, bytes))
      before = ok!(Wire.before_signature(got))
      assert before == binary_part(bytes, 0, 81)
      assert Core.verify(got.sig_alg, online_pk, ok!(Core.site_comp_message(before)), got.signature) == :ok
      # the signature covers the time and the nonce, under a label of its own (5.5)
      later = ok!(Wire.before_signature(%{got | sent_at: got.sent_at + 1}))

      assert Core.verify(sig_alg, online_pk, ok!(Core.site_comp_message(later)), got.signature) ==
               {:error, :signature}

      assert Core.verify(sig_alg, online_pk, before, got.signature) == {:error, :signature},
             "the same bytes without the label"

      assert Core.verify(sig_alg, online_pk, ok!(Core.fc_sig_message(before, "")), got.signature) ==
               {:error, :signature}
    end
  end

  defp claim(level), do: %{level: level, lineages: 1, kex_alts: 0b10}

  # Section 7.5 in hybrid mode, in the structures of 12.7 and with a real signature, at the
  # points where the key exchange and the signature meet the rest: the device checks the
  # signature before it uses the site's share. Then the refresh of 8.4 for the same pairing.
  test "a hybrid first contact with a real signature" do
    {site_id, bind, identity_hash} = {fill("site", 16), fill("bind", 32), fill("idh", 32)}

    ticket = %{
      centre_id: 1,
      site_id: site_id,
      g: 1,
      E: 500_000,
      ticket_id: fill("tid", 16),
      sealed: fill("ticket sealed", 108)
    }

    contribution = fill("k_c", 32)

    new_pairing = %{
      profile: 2,
      min_centres: 1,
      tolerance: 0,
      min_assurance: 1,
      max_age_days: 0,
      refresh_of: <<0::128>>,
      base: 0,
      ar_hash: <<0::256>>
    }

    # device: a new pairing in hybrid mode is mode 1, hybrid_flag 1, kex_bit 1, with a share
    {dx, kem} = {fill("dx", 32), fill("kem", 64)}
    device_share = ok!(Core.device_start(dx, kem))

    fc = %{
      site_id: site_id,
      bind: bind,
      profile: 2,
      mode: 1,
      hybrid_flag: 1,
      kex_bit: 1,
      tickets: [ticket],
      device_nonce: fill("dn", 32),
      device_share: device_share,
      sealed: <<0::78*8>>
    }

    context = fn fc ->
      ok!(
        Core.pair_context(%{
          site_id: site_id,
          bind: bind,
          profile: fc.profile,
          mode: fc.mode,
          identity_hash: identity_hash,
          centre_ids: ok!(Wire.centre_ids(fc)),
          tickets: ok!(Wire.tickets_bytes(fc)),
          hybrid_flag: fc.hybrid_flag,
          kex_bit: fc.kex_bit
        })
      )
    end

    seal_inner = fn fc, k_c, inner ->
      plaintext = ok!(Wire.encode(:fc_inner, inner))

      %{
        fc
        | sealed:
            ok!(Core.seal(ok!(Core.k_fc_req(k_c)), Core.z12(), ok!(Wire.head(:first_contact, fc)), plaintext))
      }
    end

    ctx = context.(fc)
    k_c = ok!(Core.k_c(ctx, [{1, contribution}]))
    fc = seal_inner.(fc, k_c, new_pairing)
    request = ok!(Wire.encode(:first_contact, fc))
    fc_head = ok!(Wire.head(:first_contact, fc))
    assert {byte_size(fc_head), byte_size(request)} == {91 + 156 + 1_216, 91 + 156 + 1_216 + 78}
    assert fc_head == binary_part(request, 0, byte_size(fc_head))
    assert Wire.tickets_bytes(fc) == {:ok, ok!(Wire.encode(:ticket, ticket))}
    assert Wire.head(:ticket, ticket) == {:ok, binary_part(ok!(Wire.encode(:ticket, ticket)), 0, 48)}

    record = fn pairing_id, fc ->
      ok!(
        Wire.encode(:assurance_record, %{
          pairing_id: pairing_id,
          profile: 2,
          mode: fc.mode,
          tolerance: 0,
          min_centres: 1,
          min_assurance: 1,
          max_age_days: 0,
          identity_hash: identity_hash,
          established_at: 1_800_000_000,
          hybrid_flag: fc.hybrid_flag,
          kex_bit: fc.kex_bit,
          centres: [
            %{centre_id: 1, g: 1, E: 500_000, E_eff: 499_990, device_claim: claim(1), site_claim: claim(1)}
          ]
        })
      )
    end

    # 12.7: with one ticket and a share the response is 18,455 bytes with sig_alg 3, the
    # default for online keys, and 9,223 with sig_alg 2
    for {sig_alg, size} <- [{3, 18_455}, {2, 9_223}] do
      {online_sk, online_pk} = keypair(sig_alg)

      # site
      got_fc = ok!(Wire.decode(:first_contact, request))
      assert got_fc == fc
      ctx_site = context.(got_fc)
      k_c_site = ok!(Core.k_c(ctx_site, [{1, contribution}]))
      got_head = ok!(Wire.head(:first_contact, got_fc))

      inner =
        ok!(
          Wire.decode(
            :fc_inner,
            ok!(Core.open(ok!(Core.k_fc_req(k_c_site)), Core.z12(), got_head, got_fc.sealed))
          )
        )

      assert inner.profile == got_fc.profile, "7.5, step 6: the sealed profile is the profile in the head"
      site = ok!(Core.site_respond(got_fc.device_share, fill("sx", 32), fill("m", 32)))

      k_0_site =
        ok!(
          Core.k_0_hybrid(ctx_site, got_fc.device_share, site.site_share, bind, k_c_site, site.y_x, site.y_m)
        )

      pairing_id = fill("pid", 16)
      ar = record.(pairing_id, got_fc)
      assert byte_size(ar) == 72 + 22

      resp = %{
        pairing_id: pairing_id,
        site_nonce: fill("sn", 32),
        fc_hash: ok!(Core.h(request)),
        cert_id: fill("cert", 16),
        site_share: site.site_share,
        sealed_AR: <<>>,
        sig_alg: sig_alg,
        signature: <<>>
      }

      resp_head = ok!(Wire.head(:first_contact_response, resp))
      resp = %{resp | sealed_AR: ok!(Core.seal(ok!(Core.k_fc_resp(k_0_site)), Core.z12(), resp_head, ar))}
      assert byte_size(resp.sealed_AR) == 88 + 22
      # 5.5: the hedged variant
      resp = %{
        resp
        | signature:
            ok!(Core.sign(sig_alg, online_sk, ok!(Core.fc_sig_message(resp_head, ar)), fill("hedge", 16)))
      }

      bytes = ok!(Wire.encode(:first_contact_response, resp))
      assert byte_size(resp_head) == 134 + 1_120
      assert byte_size(bytes) == size, "sig_alg #{sig_alg}"

      # device: the request hash, then the signature over the head and the record it expects,
      # and only then the key exchange. It knows that it asked for a share (12.1).
      got = ok!(Wire.decode_first_contact_response(bytes, fc.hybrid_flag == 1))
      assert {:error, {:malformed, _}} = Wire.decode_first_contact_response(bytes, false)
      assert got.fc_hash == ok!(Core.h(request))
      ar = record.(got.pairing_id, fc)
      got_resp_head = ok!(Wire.head(:first_contact_response, got))

      assert Core.verify(got.sig_alg, online_pk, ok!(Core.fc_sig_message(got_resp_head, ar)), got.signature) ==
               :ok

      out = ok!(Core.device_finish(dx, kem, got.site_share))
      k_0_dev = ok!(Core.k_0_hybrid(ctx, device_share, got.site_share, bind, k_c, out.y_x, out.y_m))
      assert k_0_dev == k_0_site
      assert Core.open(ok!(Core.k_fc_resp(k_0_dev)), Core.z12(), got_resp_head, got.sealed_AR) == {:ok, ar}
      assert k_0_dev != k_c, "the pair root is not the contribution root in hybrid mode"

      # a centre that swaps the site's share: the signature fails before the share is used
      swapped = %{got | site_share: flip(got.site_share, 5)}
      swapped_message = ok!(Core.fc_sig_message(ok!(Wire.head(:first_contact_response, swapped)), ar))
      assert Core.verify(sig_alg, online_pk, swapped_message, swapped.signature) == {:error, :signature}
      # a response made for another request: the hash under the signature is not this request's
      other = %{got | fc_hash: ok!(Core.h("another request"))}
      other_message = ok!(Core.fc_sig_message(ok!(Wire.head(:first_contact_response, other)), ar))
      assert Core.verify(sig_alg, online_pk, other_message, other.signature) == {:error, :signature}
      # a different record at the device: the signature fails, as section 7.7 says
      short = ok!(Core.fc_sig_message(got_resp_head, binary_part(ar, 0, 93)))
      assert Core.verify(sig_alg, online_pk, short, got.signature) == {:error, :signature}
    end

    # ---- 8.4: a refresh of this pairing has no hybrid input, and names the mode the pairing
    # was made in, which is hybrid: mode 1, hybrid_flag 0, kex_bit 255, no share.
    pairing_id = fill("pid", 16)
    refresh = %{fc | hybrid_flag: 0, kex_bit: 255, device_nonce: fill("dn2", 32)} |> Map.delete(:device_share)
    assert refresh.mode == 1
    ar2 = record.(pairing_id, refresh)
    decoded = ok!(Wire.decode(:assurance_record, ar2))
    assert {decoded.mode, decoded.hybrid_flag, decoded.kex_bit} == {1, 0, 255}, "9.4: a refresh record"
    inner = %{new_pairing | refresh_of: pairing_id, base: 1, ar_hash: ok!(Core.half_hash(ar2))}
    ctx2 = context.(refresh)
    assert ctx2 != ctx, "the context of a refresh differs from the first contact's in hybrid_flag and kex_bit"
    k_c2 = ok!(Core.k_c(ctx2, [{1, contribution}]))
    refresh = seal_inner.(refresh, k_c2, inner)
    content = ok!(Wire.encode(:record_content, {:refresh, refresh}))
    assert byte_size(content) == 1 + 91 + 156 + 78
    assert {:ok, {:refresh, got}} = Wire.decode(:record_content, content)
    assert {got.mode, got.hybrid_flag, got.kex_bit, Map.has_key?(got, :device_share)} == {1, 0, 255, false}
    pk = fill("the pair key at generation 1", 32)
    refreshed = ok!(Wire.encode(:first_contact, got))
    assert {:ok, <<_::256>>} = Core.refresh(pairing_id, 2, refreshed, ar2, pk, ok!(Core.refresh_root(k_c2)))
    # a refresh that carried the share again is refused by the decoder of the record
    assert {:error, {:malformed, _}} = Wire.encode(:record_content, {:refresh, fc})
  end
end
