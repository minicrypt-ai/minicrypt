defmodule Minicrypt.TraceVectorsTest do
  # Every derivation the Python model made in one run of layers 1 to 3, recomputed through the
  # NIF. This is core/tests/model_trace.rs, entry for entry.
  #
  # The vectors are model/trace_vectors.json. The bytes are the model's messages, whose layouts
  # are not section 12's. That does not matter to a derivation: each formula takes bytes.
  use ExUnit.Case, async: true

  import Minicrypt.Test.Vectors
  alias Minicrypt.Core

  test "every derivation of the model matches" do
    trace = load("trace_vectors.json")["trace"]
    stub = ok!(Core.label("STUB SIGNATURE"))

    {compared, seen} =
      trace
      |> Enum.with_index()
      |> Enum.reduce({0, %{}}, fn {e, entry}, {compared, seen} ->
        fun = e["fn"]
        got = derived(fun, e["args"], stub)
        want = Map.new(e["out"], fn {name, v} -> {name, hex(v)} end)

        # every value the model recorded for this entry is compared
        assert Enum.sort(Map.keys(got)) == Enum.sort(Map.keys(want)),
               "entry #{entry} (#{fun}): an output was not compared"

        for {name, value} <- want do
          assert got[name] == value,
                 "entry #{entry} (#{fun}), #{name}: model #{Base.encode16(value, case: :lower)} " <>
                   "here #{Base.encode16(got[name], case: :lower)}"
        end

        {compared + map_size(want), Map.update(seen, fun, 1, &(&1 + 1))}
      end)

    IO.puts("\ntrace_vectors.json: #{length(trace)} entries, #{compared} values compared: #{inspect(seen)}")
    assert {length(trace), compared} == {70, 158}
  end

  defp b(a, key), do: hex(Map.fetch!(a, key))
  defp n(a, key), do: Map.fetch!(a, key)

  defp derived("activation", a, _) do
    {s, cid, enrol} = {b(a, "s"), n(a, "centre_id"), b(a, "enrol_id")}
    {req, resp} = {b(a, "request_before_tag"), b(a, "response_before_tag")}
    ak = ok!(Core.activation_key(s, cid, enrol))
    tag1 = ok!(Core.act1(ak, req))
    t = req <> tag1 <> resp

    %{
      "ak" => ak,
      "tag1" => tag1,
      "tag2" => ok!(Core.act2(ak, t)),
      "ck_0" => ok!(Core.chain_0(s, t)),
      "revoke_commit" => ok!(Core.revoke_commit(b(a, "r")))
    }
  end

  defp derived("exchange", a, _) do
    ck = b(a, "ck")

    %{
      "request_sealed" =>
        ok!(Core.seal(ok!(Core.k_req(ck)), Core.z12(), b(a, "request_head"), b(a, "request_body"))),
      "response_body" =>
        ok!(Core.open(ok!(Core.k_resp(ck)), Core.z12(), b(a, "response_head"), b(a, "response_sealed"))),
      "ck_next" => ok!(Core.ratchet(ck))
    }
  end

  defp derived("add_component", a, _) do
    {s, cid, enrol} = {b(a, "s"), n(a, "centre_id"), b(a, "enrol_id")}
    {acct, counter, ck} = {b(a, "account_id"), n(a, "n"), b(a, "ck")}
    {req, resp} = {b(a, "add_request"), b(a, "add_response_before_tag")}
    ak = ok!(Core.activation_key(s, cid, enrol))
    t_add = ok!(Core.t_add(cid, acct, counter, req, resp))

    %{
      "tag1" => ok!(Core.add1(ak, cid, acct, counter, binary_part(req, 0, 51))),
      "tag2" => ok!(Core.add2(ak, t_add)),
      "ck_next" => ok!(Core.chain_after_add(t_add, acct, ok!(Core.ratchet(ck)), enrol, s))
    }
  end

  defp derived("site_comp_signature", a, stub) do
    m = stub <> ok!(Core.site_comp_message(b(a, "preceding")))
    %{"stub_signature" => ok!(Core.mac(b(a, "stub_key"), m))}
  end

  defp derived(fun, a, _) when fun in ["site_first", "site_later"] do
    {sk, cid} = {b(a, "sk"), n(a, "centre_id")}
    {site, comp} = {b(a, "site_id"), b(a, "component_id")}
    {req, resp} = {b(a, "request_before_tag"), b(a, "response_before_tag")}
    g = n(a, "g")
    ak = ok!(Core.site_activation_key(sk, cid, site, comp))
    tag1 = ok!(Core.act1(ak, req))
    t = req <> tag1 <> resp
    common = %{"ak" => ak, "tag1" => tag1, "tag2" => ok!(Core.act2(ak, t))}

    if fun == "site_first" do
      sc = ok!(Core.site_chain_first(sk, t))
      # a first component has no chain to authenticate with: the model's site_auth is zero
      Map.merge(common, %{"site_auth" => <<0::256>>, "sc" => sc, "tk" => ok!(Core.ticket_key(sc, g))})
    else
      sc_e = b(a, "sc_e")
      m = ok!(Core.site_mix(sc_e, comp))
      sc = ok!(Core.site_chain_later(t, site, m, comp, sk))

      Map.merge(common, %{
        "site_auth" => ok!(Core.site_auth(sc_e, b(a, "request_before_site_auth"))),
        "m" => m,
        "sc_next_epoch" => ok!(Core.site_epoch(sc_e)),
        "sc_at_e_eff" => sc,
        "tk" => ok!(Core.ticket_key(sc, g))
      })
    end
  end

  defp derived("ticket", a, _) do
    k = ok!(Core.k_tkt(b(a, "tk"), b(a, "ticket_id")))
    %{"sealed" => ok!(Core.seal(k, Core.z12(), b(a, "ticket_head"), b(a, "ticket_body")))}
  end

  defp derived("pair_context", a, _) do
    ctx =
      Core.pair_context(%{
        site_id: b(a, "site_id"),
        bind: b(a, "bind"),
        profile: n(a, "profile"),
        mode: n(a, "mode"),
        identity_hash: b(a, "identity_hash"),
        centre_ids: n(a, "centre_ids"),
        tickets: b(a, "tickets"),
        hybrid_flag: n(a, "hybrid_flag"),
        kex_bit: n(a, "kex_bit")
      })

    %{"ctx_pair" => ok!(ctx)}
  end

  defp derived("pair_root", a, _) do
    contributions = for [centre_id, key] <- n(a, "contributions"), do: {centre_id, hex(key)}
    k_c = ok!(Core.k_c(b(a, "ctx_pair"), contributions))

    %{
      "k_c" => k_c,
      "fc_sealed" => ok!(Core.seal(ok!(Core.k_fc_req(k_c)), Core.z12(), b(a, "fc_head"), b(a, "fc_inner")))
    }
  end

  defp derived("combine", a, _) do
    inputs = for [kind, id, key] <- n(a, "inputs"), do: {kind, hex(id), hex(key)}
    %{"out" => ok!(Core.combine(b(a, "ctx"), inputs))}
  end

  defp derived("fc_response", a, stub) do
    {k_0, head, ar} = {b(a, "k_0"), b(a, "fc_resp_head"), b(a, "ar")}
    m = stub <> ok!(Core.fc_sig_message(head, ar))

    %{
      "sealed_ar" => ok!(Core.seal(ok!(Core.k_fc_resp(k_0)), Core.z12(), head, ar)),
      "stub_signature" => ok!(Core.mac(b(a, "stub_key"), m)),
      "pk_0" => ok!(Core.pk_0(k_0, b(a, "pairing_id"), ar))
    }
  end

  defp derived("session", a, _) do
    {pk, pid} = {b(a, "pk"), b(a, "pairing_id")}
    {open, nonce} = {b(a, "session_open"), b(a, "site_nonce")}
    s = ok!(Core.session(open, nonce, pid, pk))
    record_nonce = ok!(Core.record_nonce(n(a, "record_seq")))

    %{
      "sid" => ok!(Core.sid(pk)),
      "accept_tag" => ok!(Core.accept_tag(s.k_acc, open, nonce)),
      "k_d2s" => s.k_d2s,
      "k_s2d" => s.k_s2d,
      "sess_id" => s.sess_id,
      "record_sealed" => ok!(Core.seal(s.k_d2s, record_nonce, b(a, "record_head"), b(a, "record_content")))
    }
  end

  defp derived("record", a, _) do
    nonce = ok!(Core.record_nonce(n(a, "seq")))
    %{"record_sealed" => ok!(Core.seal(b(a, "k"), nonce, b(a, "record_head"), b(a, "record_content")))}
  end

  defp derived("advance", a, _) do
    %{"pk_next" => ok!(Core.advance(b(a, "pk"), b(a, "pairing_id"), n(a, "next")))}
  end

  defp derived("refresh", a, _) do
    {fc, ar} = {b(a, "first_contact"), b(a, "ar")}
    root = ok!(Core.refresh_root(b(a, "k_c")))

    %{
      "pk_next" => ok!(Core.refresh(b(a, "pairing_id"), n(a, "next"), fc, ar, b(a, "pk"), root)),
      "ar_hash" => ok!(Core.half_hash(ar))
    }
  end

  defp derived("derive", a, _), do: %{"out" => ok!(Core.derive(b(a, "k"), b(a, "info"), n(a, "length")))}
  defp derived("mac", a, _), do: %{"out" => ok!(Core.mac(b(a, "k"), b(a, "x")))}
  defp derived("h", a, _), do: %{"out" => ok!(Core.h(b(a, "x")))}

  defp derived("seal", a, _) do
    {k, nonce} = {b(a, "k"), b(a, "nonce")}
    ct = ok!(Core.seal(k, nonce, b(a, "aad"), b(a, "pt")))
    assert Core.open(k, nonce, b(a, "aad"), ct) == {:ok, b(a, "pt")}
    %{"out" => ct}
  end
end
