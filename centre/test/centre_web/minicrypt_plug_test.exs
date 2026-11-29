defmodule CentreWeb.MinicryptPlugTest do
  @moduledoc """
  The centre's HTTP endpoint (*Minicrypt over HTTP*, Draft 0.2): what a client sees,
  whatever the centre decided, and what layer 5 publishes to a `GET` (section 7.1).
  """
  use CentreWeb.ConnCase, async: false

  import Centre.Test.Peer
  import ExUnit.CaptureLog

  alias Centre.Layer5
  alias Centre.Layer5.TestGovernance
  alias Centre.Repo
  alias Minicrypt.Core
  alias Minicrypt.Core.Wire

  @path "/.well-known/minicrypt"
  @media "application/vnd.minicrypt"

  defp send_message(conn, body, headers \\ []) do
    headers
    |> Enum.reduce(put_req_header(conn, "content-type", @media), fn {k, v}, conn ->
      put_req_header(conn, k, v)
    end)
    |> post(@path, body)
  end

  defp carrier(settings) do
    old = Application.get_env(:centre, Centre.Carrier)
    Application.put_env(:centre, Centre.Carrier, settings)
    on_exit(fn -> Application.put_env(:centre, Centre.Carrier, old) end)
  end

  defp assert_minicrypt(conn, body) do
    assert conn.status == 200
    assert get_resp_header(conn, "content-type") == [@media]
    assert get_resp_header(conn, "cache-control") == ["no-store"]
    assert get_resp_header(conn, "set-cookie") == []
    assert conn.resp_body == body
    conn
  end

  test "a device activates and makes an exchange over HTTP", %{conn: conn} do
    env = Centre.Runtime.env()
    rand = peer_rand()
    {enrol_id, seed} = issue(env, rand)
    {bytes, act} = activate_request(rand, enrol_id, seed)

    conn1 = send_message(conn, bytes)
    assert byte_size(conn1.resp_body) == 160
    assert_minicrypt(conn1, conn1.resp_body)
    assoc = activate_finish(act, conn1.resp_body)

    conn2 =
      send_message(conn, request(assoc, {:ping, %{}}), [{"content-type", @media <> "; v=1"}])

    assert {0, {:empty, %{}}, _} = response(assoc, conn2.resp_body, 0)
  end

  test "every refusal is the same six bytes, with the same status and headers", %{conn: conn} do
    env = Centre.Runtime.env()
    rand = peer_rand()
    {enrol_id, seed} = issue(env, rand)
    {bytes, _} = activate_request(rand, enrol_id, seed)
    {unknown, _} = activate_request(rand, rand.(16), rand.(32))
    {other_centre, _} = activate_request(rand, enrol_id, seed, centre_id: 2)
    size = byte_size(bytes) - 1
    <<head::binary-size(^size), last>> = bytes

    refusals = [
      # a wrong tag, an unknown entry, another centre, a wrong observed value,
      head <> <<Bitwise.bxor(last, 1)>>,
      unknown,
      other_centre,
      elem(activate_request(rand, enrol_id, seed, observed: {2, 2, 255}), 0),
      # an unknown account, a message this party does not serve, bytes that are no message,
      request(%{account_id: <<1::128>>, n: 0, ck: <<2::256>>}, {:ping, %{}}),
      refused(),
      "not a message",
      "",
      # a request for a secret over a connection that may not carry one,
      ok!(Wire.encode(:component_request, %{centre_id: 1})),
      # a registration whose signature is another key's, and a withdrawal of nothing.
      registration(1, identity("someone else"), record("example.com", identity("example.com"))),
      withdrawal(identity("example.com"), <<1::128>>, <<2::256>>, 5)
    ]

    carrier(proxy_kex_header: "x-kex", plain: :refuse)

    for body <- refusals do
      conn |> send_message(body) |> assert_minicrypt(refused())
    end

    assert byte_size(refused()) == 6
  end

  test "a registration the centre takes is answered with nothing", %{conn: conn} do
    identity = identity("example.com")
    Application.put_env(:centre, :validator, fn _record -> %{method: 1} end)
    on_exit(fn -> Application.delete_env(:centre, :validator) end)

    record = record("example.com", identity, issued_at: Centre.Runtime.now())
    conn |> send_message(registration(1, identity, record)) |> assert_minicrypt("")
    assert Repo.get!(Centre.Store.Site, ok!(Core.site_id("example.com"))).record_version == 1
  end

  test "a revocation is answered with nothing, whatever it held", %{conn: conn} do
    assoc = enrol(Centre.Runtime.env(), peer_rand())

    wrong =
      ok!(
        Wire.encode(:revoke_request, %{centre_id: 1, account_id: assoc.account_id, r: <<0::256>>})
      )

    right =
      ok!(Wire.encode(:revoke_request, %{centre_id: 1, account_id: assoc.account_id, r: assoc.r}))

    revoke = fn fields ->
      ok!(
        Wire.encode(
          :revoke_request,
          Map.merge(%{centre_id: 1, account_id: assoc.account_id, r: assoc.r}, fields)
        )
      )
    end

    # Section 8 of the profile: 200 with an empty body, in every case. A wrong secret, an
    # account the centre never held, another centre's number, and a body that does not decode.
    conn |> send_message(wrong) |> assert_minicrypt("")
    conn |> send_message(revoke.(%{account_id: <<5::128>>})) |> assert_minicrypt("")
    conn |> send_message(revoke.(%{centre_id: 2})) |> assert_minicrypt("")
    conn |> send_message(right <> <<0>>) |> assert_minicrypt("")
    conn |> send_message(binary_part(right, 0, byte_size(right) - 1)) |> assert_minicrypt("")
    assert Repo.get!(Centre.Store.Account, assoc.account_id).status == "pending"
    # The right secret, the same request again, and a wrong secret for a closed account.
    conn |> send_message(right) |> assert_minicrypt("")
    assert Repo.get!(Centre.Store.Account, assoc.account_id).status == "revoked"
    conn |> send_message(right) |> assert_minicrypt("")
    conn |> send_message(wrong) |> assert_minicrypt("")
    conn |> send_message(right <> <<0>>) |> assert_minicrypt("")
  end

  test "a revocation the store could not look at is not answered 200", %{conn: conn} do
    assoc = enrol(Centre.Runtime.env(), peer_rand())

    right =
      ok!(Wire.encode(:revoke_request, %{centre_id: 1, account_id: assoc.account_id, r: assoc.r}))

    Repo.query!("ALTER TABLE accounts RENAME TO accounts_away")
    answer = send_message(conn, right)
    Repo.query!("ALTER TABLE accounts_away RENAME TO accounts")

    assert {answer.status, answer.resp_body} == {503, ""}
    assert Repo.get!(Centre.Store.Account, assoc.account_id).status == "pending"
    conn |> send_message(right) |> assert_minicrypt("")
    assert Repo.get!(Centre.Store.Account, assoc.account_id).status == "revoked"
  end

  test "a component request is answered over TLS, with the group the proxy names", %{
    conn: conn
  } do
    carrier(proxy_kex_header: "x-kex", plain: :refuse)
    request = ok!(Wire.encode(:component_request, %{centre_id: 1}))
    conn = send_message(conn, request, [{"x-kex", "4588"}])
    assert_minicrypt(conn, conn.resp_body)
    assert {:ok, %{enrol_id: enrol_id}} = Wire.decode(:component_reply, conn.resp_body)
    assert %{kex_bit: 1, channel: 3} = Repo.get!(Centre.Store.Enrolment, enrol_id)
  end

  test "a component request is refused where the proxy could not name the exchange", %{
    conn: conn
  } do
    carrier(proxy_kex_header: "x-kex", plain: :refuse)
    request = ok!(Wire.encode(:component_request, %{centre_id: 1}))
    conn |> send_message(request, [{"x-kex", "unknown"}]) |> assert_minicrypt(refused())
    assert Repo.aggregate(Centre.Store.Enrolment, :count) == 0
  end

  test "the proxy's header is not taken from a request that did not come through the proxy", %{
    conn: conn
  } do
    carrier(proxy_kex_header: "x-kex", plain: :refuse)
    request = ok!(Wire.encode(:component_request, %{centre_id: 1}))

    %{conn | remote_ip: {203, 0, 113, 9}}
    |> send_message(request, [{"x-kex", "4588"}])
    |> assert_minicrypt(refused())

    assert Repo.aggregate(Centre.Store.Enrolment, :count) == 0
  end

  test "another method is 405", %{conn: conn} do
    for method <- [:put, :delete, :head, :patch] do
      conn =
        conn |> put_req_header("content-type", @media) |> dispatch(@endpoint, method, @path, "")

      assert conn.status == 405
      assert get_resp_header(conn, "allow") == ["GET, POST"]
      assert get_resp_header(conn, "cache-control") == ["no-store"]
    end

    # Below the URL there is nothing to send a message to.
    for method <- [:post, :put, :delete] do
      conn =
        conn
        |> put_req_header("content-type", @media)
        |> dispatch(@endpoint, method, @path <> "/snapshot", "")

      assert conn.status == 405
      assert get_resp_header(conn, "allow") == ["GET"]
    end
  end

  describe "what layer 5 publishes (profile, section 7.1)" do
    setup do
      env = Centre.Runtime.env()
      :ok = TestGovernance.install()
      site = site(env, peer_rand())
      {:ok, env: env, site: site}
    end

    defp fetched(conn, below) do
      conn = get(conn, @path <> below)
      assert get_resp_header(conn, "set-cookie") == []
      assert get_resp_header(conn, "cache-control") == ["no-store"]
      conn
    end

    defp assert_structure(conn, below, kind, key) do
      conn = fetched(conn, below)
      assert conn.status == 200
      assert get_resp_header(conn, "content-type") == [@media]
      # The same bytes as the fetch of the centre channel (12.6).
      assert {:ok, conn.resp_body} == Centre.Service.fetch(kind, key)
      conn.resp_body
    end

    defp assert_nothing(conn, below) do
      conn = fetched(conn, below)
      assert {conn.status, conn.resp_body} == {404, ""}
    end

    test "each path gives the structure, the same bytes as a fetch", ctx do
      %{conn: conn, env: env, site: site} = ctx
      {:ok, 1} = Layer5.publish(env)
      hex = &Base.encode16(&1, case: :lower)

      manifest = assert_structure(conn, "/manifest/1", 6, <<1::32>>)
      assert manifest == Layer5.manifest_message(1)
      assert assert_structure(conn, "/policy", 4, <<>>) == Layer5.policy_message()
      assert assert_structure(conn, "/snapshot", 5, <<>>) == Layer5.snapshot_message()

      answer = assert_structure(conn, "/site/" <> hex.(site.site_id), 3, site.site_id)
      assert %{present: 1, seq: 1} = ok!(Wire.decode(:site_answer, answer))

      absent = assert_structure(conn, "/site/" <> hex.(<<7::128>>), 3, <<7::128>>)
      assert %{present: 0} = ok!(Wire.decode(:site_answer, absent))

      assert assert_structure(conn, "/cert/" <> hex.(site.cert_id), 2, site.cert_id) ==
               site.certificate
    end

    test "what the centre does not hold is 404 with an empty body", ctx do
      %{conn: conn, site: site} = ctx
      hex = Base.encode16(site.site_id, case: :lower)

      # No snapshot yet.
      assert_nothing(conn, "/snapshot")
      assert_nothing(conn, "/site/" <> hex)
      # A version and a certificate it does not hold.
      assert_nothing(conn, "/manifest/2")
      assert_nothing(conn, "/cert/" <> String.duplicate("0", 32))
      # A centre has no record of its own at the URL itself.
      assert_nothing(conn, "")
    end

    test "a suspended site's certificate and answer are served as before (10.7)", ctx do
      %{conn: conn, env: env, site: site} = ctx
      {:ok, 1} = Layer5.publish(env)
      hex = &Base.encode16(&1, case: :lower)
      answer = assert_structure(conn, "/site/" <> hex.(site.site_id), 3, site.site_id)
      :ok = Centre.Registry.set_status(site.site_id, 2)

      assert assert_structure(conn, "/cert/" <> hex.(site.cert_id), 2, site.cert_id) ==
               site.certificate

      assert assert_structure(conn, "/site/" <> hex.(site.site_id), 3, site.site_id) == answer
      assert %{SignedRecord: %{certificates: [_]}} = ok!(Wire.decode(:site_answer, answer))
    end

    test "hex digits are lower-case, and a number has no leading zero", ctx do
      %{conn: conn, env: env, site: site} = ctx
      {:ok, 1} = Layer5.publish(env)
      upper = Base.encode16(site.site_id, case: :upper)
      refute upper == String.downcase(upper)

      for below <- [
            "/site/" <> upper,
            "/cert/" <> Base.encode16(site.cert_id, case: :upper),
            "/site/" <> binary_part(upper, 0, 30),
            "/site/" <> String.downcase(upper) <> "00",
            "/site/xyz",
            "/manifest/01",
            "/manifest/+1",
            "/manifest/1x",
            "/manifest/",
            "/manifest/4294967296",
            "/manifest",
            "/policy/1",
            "/snapshot/1",
            "/witness/1/snapshot",
            "/other"
          ] do
        assert_nothing(conn, below)
      end
    end

    test "an answer larger than a message body is given here, and not in the centre channel",
         %{conn: conn, env: env} do
      # A manifest message with 36 signatures is past 1 MiB. A pinned manifest is taken as it
      # is given, so the signatures here need not be real ones.
      Repo.delete_all(Centre.Store.Manifest)

      signatures =
        for index <- 0..35, do: %{key_index: index, signature: :binary.copy(<<index>>, 29_792)}

      message =
        ok!(
          Wire.encode(:manifest_message, %{
            Manifest: TestGovernance.manifest(),
            GovSignatures: signatures
          })
        )

      assert byte_size(message) > Centre.Service.max_body()
      :ok = Layer5.pin_manifest(message)

      conn1 = fetched(conn, "/manifest/1")
      assert {conn1.status, conn1.resp_body} == {200, message}

      device = enrol(env, peer_rand())
      assert {4, nil, _} = exchange(env, device, {:fetch, %{kind: 6, key: <<1::32>>}})
    end
  end

  test "another media type, or none, is 415", %{conn: conn} do
    {bytes, _} = activate_request(peer_rand(), <<1::128>>, <<2::256>>)

    for type <- ["application/octet-stream", "application/json", "text/plain"] do
      assert (conn |> put_req_header("content-type", type) |> post(@path, bytes)).status == 415
    end

    assert CentreWeb.Endpoint.call(Plug.Test.conn(:post, @path, bytes), []).status == 415
  end

  test "a content coding is 415", %{conn: conn} do
    {bytes, _} = activate_request(peer_rand(), <<1::128>>, <<2::256>>)
    assert send_message(conn, bytes, [{"content-encoding", "gzip"}]).status == 415
    assert send_message(conn, bytes, [{"content-encoding", "identity"}]).status == 200
  end

  test "a body longer than an exchange at its limit is 413, and one at the limit is read", %{
    conn: conn
  } do
    max = Centre.Service.max_body()
    assert max == 1_048_576 + 52
    assert send_message(conn, :binary.copy(<<0>>, max + 1)).status == 413
    conn |> send_message(:binary.copy(<<0>>, max)) |> assert_minicrypt(refused())
  end

  test "nothing of a message reaches the log", %{conn: conn} do
    env = Centre.Runtime.env()
    rand = peer_rand()
    {enrol_id, seed} = issue(env, rand)
    {bytes, act} = activate_request(rand, enrol_id, seed)

    old = Logger.level()
    Logger.configure(level: :debug)
    on_exit(fn -> Logger.configure(level: old) end)

    log =
      capture_log(fn ->
        response = send_message(conn, bytes).resp_body
        assoc = activate_finish(act, response)
        send_message(conn, request(assoc, {:ping, %{}}))
        send_message(conn, "not a message")
      end)

    # The endpoint handles the message ahead of the request logger, and the store logs no
    # query. Not a line is written.
    assert log == ""
    refute log =~ Base.encode16(enrol_id, case: :lower)
  end

  test "another path is not the endpoint", %{conn: conn} do
    conn = conn |> put_req_header("content-type", @media) |> post("/.well-known/other", "x")
    assert conn.status == 404
  end
end
