defmodule CentreWeb.PhoneTest do
  @moduledoc """
  "Add a phone": the page shows where the centre is, and makes nothing. The phone fetches its
  own component (section 6.2).
  """
  use CentreWeb.ConnCase, async: false

  import Centre.Test.Peer,
    only: [peer_rand: 0, activate_request: 4, activate_finish: 2, ok!: 1]

  alias Centre.Repo
  alias Centre.Store.Enrolment
  alias Minicrypt.Core.Wire

  test "the page shows the centre's link and its number, and says what the phone gets", %{
    conn: conn
  } do
    conn = get(conn, ~p"/phone")
    html = html_response(conn, 200)
    # The origin is the endpoint's own, with its port. `CENTRE_ORIGIN_PORT` is what gives a
    # centre in service its port.
    port = CentreWeb.Endpoint.config(:http)[:port]
    assert CentreWeb.Endpoint.url() == "http://127.0.0.1:#{port}"
    link = "minicrypt:centre?v=1&u=http%3A%2F%2F127.0.0.1%3A#{port}&c=1"
    assert Centre.Link.parse(link) == {:ok, %{origin: "http://127.0.0.1:#{port}", centre_id: 1}}

    assert html =~ "<svg"
    assert html =~ Phoenix.HTML.html_escape(link) |> Phoenix.HTML.safe_to_string()
    assert html =~ "http://127.0.0.1:#{port}/.well-known/minicrypt"
    assert html =~ "Centre 1"
    assert html =~ "Level 1 of 3"
    assert html =~ "In person is worth more"
  end

  test "the page shows no link where the centre is not reached over TLS", %{conn: conn} do
    # The test endpoint is `http` at this machine. With the development setting off, a reader
    # would refuse a link to it, and the centre writes none.
    carrier(plain: :refuse, proxy_kex_header: nil)
    html = conn |> get(~p"/phone") |> html_response(200)
    assert html =~ ~s(id="no-link")
    refute html =~ "minicrypt:centre?"
    refute html =~ ~s(class="qr")
  end

  test "the page makes no component and holds no secret", %{conn: conn} do
    conn = get(conn, ~p"/phone")
    assert html_response(conn, 200)
    assert Repo.aggregate(Enrolment, :count) == 0
    assert Map.keys(get_session(conn)) -- ["_csrf_token"] == []

    # Nothing is made by sending the page anything, either.
    assert conn |> recycle() |> post("/phone") |> response(404)
    assert Repo.aggregate(Enrolment, :count) == 0
  end

  test "every page says so where the centre runs under test keys, and only there", %{conn: conn} do
    # The tests' own setting (config/test.exs), and that of `CENTRE_TEST_KEYS=public`.
    assert Application.get_env(:centre, :snapshot_key) == :test

    for path <- [~p"/", ~p"/phone", ~p"/site"] do
      html = conn |> get(path) |> html_response(200)
      assert html =~ ~s(id="test-keys")
      assert html =~ "This centre runs under test keys, and their seeds are public."
    end

    on_exit(fn -> Application.put_env(:centre, :snapshot_key, :test) end)

    for key <- [nil, {:file, "/run/secrets/seed"}] do
      Application.put_env(:centre, :snapshot_key, key)

      for path <- [~p"/", ~p"/phone", ~p"/site"] do
        refute conn |> get(path) |> html_response(200) =~ "test keys"
      end
    end
  end

  defp carrier(settings) do
    old = Application.get_env(:centre, Centre.Carrier)
    Application.put_env(:centre, Centre.Carrier, settings)
    on_exit(fn -> Application.put_env(:centre, Centre.Carrier, old) end)
  end

  test "the link names an endpoint and a centre, and reads back" do
    carrier(plain: :refuse, proxy_kex_header: nil)
    link = Centre.Link.centre("https://centre.example", 7)
    assert link == "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre.example&c=7"
    assert Centre.Link.parse(link) == {:ok, %{origin: "https://centre.example", centre_id: 7}}

    # A writer escapes every character of the origin outside the unreserved set.
    assert Centre.Link.centre("https://[2001:db8::1]:8443", 65_535) ==
             "minicrypt:centre?v=1&u=https%3A%2F%2F%5B2001%3Adb8%3A%3A1%5D%3A8443&c=65535"

    for bad <- [
          "minicrypt:centre?v=2&u=https%3A%2F%2Fcentre.example&c=7",
          "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre.example",
          "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre.example&c=65536",
          "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre.example&c=7x",
          "minicrypt:centre?v=1&u=ftp%3A%2F%2Fcentre.example&c=7",
          "minicrypt:centre?v=1&u=centre.example&c=7",
          "minicrypt:enrol?v=1&u=https%3A%2F%2Fcentre.example&c=7",
          "https://centre.example"
        ] do
      assert Centre.Link.parse(bad) == :error, bad
    end
  end

  test "the centre writes no link for an origin a reader would refuse" do
    carrier(plain: :refuse, proxy_kex_header: nil)

    for origin <- [
          "http://centre.example",
          "http://127.0.0.1:4000",
          "https://centre.example/",
          "https://centre.example/path",
          "https://user@centre.example",
          "https://centre.example:65536",
          "centre.example"
        ] do
      assert Centre.Link.centre(origin, 7) == nil, origin
    end
  end

  test "an http origin is for the development setting, at the loopback address (7.3, 4.1)" do
    # "The loopback address is an address, in `127.0.0.0/8` or `::1`"
    loopback = [
      "http://127.0.0.1:4000",
      "http://127.9.9.9",
      "http://127.255.255.255:1",
      "http://[::1]:4000",
      "http://[0:0:0:0:0:0:0:1]"
    ]

    elsewhere = [
      "http://centre.example",
      "http://10.0.0.7:4000",
      "http://128.0.0.1",
      "http://[2001:db8::1]",
      "http://[::2]",
      # "and never a name: `localhost` may resolve elsewhere."
      "http://localhost:4000",
      "http://localhost",
      "http://LOCALHOST:4000",
      "http://localhost.example",
      "http://ip6-localhost",
      # Not an address as it is written: three numbers, one number, and the IPv4 address
      # inside an IPv6 one.
      "http://127.1:4000",
      "http://2130706433",
      "http://[::ffff:127.0.0.1]:4000",
      # The setting is for `http`, and for no other scheme.
      "ftp://127.0.0.1",
      "ws://127.0.0.1:4000"
    ]

    read = fn origin ->
      Centre.Link.parse("minicrypt:centre?v=1&u=#{URI.encode_www_form(origin)}&c=7")
    end

    # The setting is off: no `http` origin is read or written.
    carrier(plain: :refuse, proxy_kex_header: nil)

    for origin <- loopback ++ elsewhere do
      assert read.(origin) == :error, origin
      assert Centre.Link.centre(origin, 7) == nil, origin
    end

    # Behind a proxy the setting is not offered (4.1), whatever `plain` says.
    carrier(plain: :loopback, proxy_kex_header: "x-kex")
    for origin <- loopback, do: assert(read.(origin) == :error, origin)

    carrier(plain: :loopback, proxy_kex_header: nil)

    for origin <- loopback do
      assert read.(origin) == {:ok, %{origin: origin, centre_id: 7}}, origin
      assert Centre.Link.parse(Centre.Link.centre(origin, 7)) == read.(origin)
    end

    for origin <- elsewhere do
      assert read.(origin) == :error, origin
      assert Centre.Link.centre(origin, 7) == nil, origin
    end

    # An `https` origin needs no setting.
    assert {:ok, _} = read.("https://centre.example")
  end

  test "the link is read as section 7.3 of the profile says" do
    carrier(plain: :refuse, proxy_kex_header: nil)
    at = "https%3A%2F%2Fcentre.example"
    read = %{origin: "https://centre.example", centre_id: 7}

    # The parameters come in any order. One the reader does not know, given once, is ignored.
    assert Centre.Link.parse("minicrypt:centre?c=7&u=#{at}&v=1") == {:ok, read}
    assert Centre.Link.parse("minicrypt:centre?v=1&u=#{at}&c=7&later=x") == {:ok, read}
    assert Centre.Link.parse("minicrypt:centre?flag&v=1&u=#{at}&c=7") == {:ok, read}

    # "The `centre_id`, 0 to 65535"
    assert Centre.Link.parse("minicrypt:centre?v=1&u=#{at}&c=0") ==
             {:ok, %{read | centre_id: 0}}

    assert Centre.Link.parse("minicrypt:centre?v=1&u=#{at}&c=65535") ==
             {:ok, %{read | centre_id: 65_535}}

    # "a host and an optional port"
    assert Centre.Link.parse("minicrypt:centre?v=1&u=#{at}%3A8443&c=7") ==
             {:ok, %{read | origin: "https://centre.example:8443"}}

    assert Centre.Link.parse("minicrypt:centre?v=1&u=https%3A%2F%2F%5B2001%3Adb8%3A%3A1%5D&c=7") ==
             {:ok, %{read | origin: "https://[2001:db8::1]"}}

    # "The host is a name of letters, digits, hyphens and dots". `localhost` is such a name,
    # and under `https` it is a host like any other.
    for host <- ["centre-1.example", "10.0.0.7", "localhost", "xn--mnchen-3ya.example"] do
      assert Centre.Link.parse("minicrypt:centre?v=1&u=https%3A%2F%2F#{host}&c=7") ==
               {:ok, %{read | origin: "https://#{host}"}}
    end

    # "A reader takes any well-formed escape": of a character that needs none, and none of
    # one that a writer escapes.
    assert Centre.Link.parse("minicrypt:centre?v=1&u=%68ttps%3a%2f%2Fcentre%2Eexample&c=7") ==
             {:ok, read}

    assert Centre.Link.parse("minicrypt:centre?v=1&u=https://centre.example&c=7") == {:ok, read}

    # "A reader refuses a link with anything before or after it, white space included"
    link = "minicrypt:centre?v=1&u=#{at}&c=7"

    for {why, bad} <- [
          {"a space before", " " <> link},
          {"a space after", link <> " "},
          {"a line end after", link <> "\n"},
          {"a tab before", "\t" <> link},
          {"a line end after the origin", "minicrypt:centre?v=1&c=7&u=#{at}\n"},
          {"an ampersand after", link <> "&"},
          {"two ampersands together", "minicrypt:centre?v=1&&u=#{at}&c=7"},
          {"a parameter with no name", link <> "&=x"},
          {"capitals", "MINICRYPT:centre?v=1&u=#{at}&c=7"},
          {"a fragment after", link <> "#x"}
        ] do
      assert Centre.Link.parse(bad) == :error, why
    end

    for {why, bad} <- [
          # "A reader refuses any other value."
          {"v is 01", "v=01&u=#{at}&c=7"},
          {"no v", "u=#{at}&c=7"},
          # "A parameter given twice is refused, one the reader does not know included."
          {"v twice", "v=1&v=1&u=#{at}&c=7"},
          {"c twice", "v=1&u=#{at}&c=7&c=7"},
          {"c twice, differently", "v=1&u=#{at}&c=8&c=7"},
          {"u twice", "v=1&u=#{at}&u=#{at}&c=7"},
          {"one not known, twice", "v=1&u=#{at}&c=7&later=x&later=y"},
          # "in decimal with no leading zero"
          {"a leading zero", "v=1&u=#{at}&c=07"},
          {"two zeros", "v=1&u=#{at}&c=00"},
          {"a sign", "v=1&u=#{at}&c=+7"},
          {"a minus", "v=1&u=#{at}&c=-0"},
          {"no number", "v=1&u=#{at}&c="},
          {"hex", "v=1&u=#{at}&c=0x7"},
          {"65536", "v=1&u=#{at}&c=65536"},
          {"six digits", "v=1&u=#{at}&c=100000"},
          # "`v` and `c` are digits and are not percent-encoded."
          {"v escaped", "v=%31&u=#{at}&c=7"},
          {"c escaped", "v=1&u=#{at}&c=%37"},
          # "It has no path and no slash at its end."
          {"a slash at its end", "v=1&u=#{at}%2F&c=7"},
          {"a path", "v=1&u=#{at}%2F.well-known%2Fminicrypt&c=7"},
          {"a user", "v=1&u=https%3A%2F%2Fuser%40centre.example&c=7"},
          {"a query", "v=1&u=#{at}%3Fa%3Db&c=7"},
          {"a fragment", "v=1&u=#{at}%23a&c=7"},
          {"no host", "v=1&u=https%3A%2F%2F&c=7"},
          {"an underscore in the name", "v=1&u=https%3A%2F%2Fcentre_1.example&c=7"},
          # "or an IPv6 address in brackets"
          {"brackets with no address", "v=1&u=https%3A%2F%2F%5B%3A%3A%3A%3A%5D&c=7"},
          {"an IPv4 address in brackets", "v=1&u=https%3A%2F%2F%5B10.0.0.7%5D&c=7"},
          {"an address with no brackets", "v=1&u=https%3A%2F%2F2001%3Adb8%3A%3A1&c=7"},
          {"a port above 65535", "v=1&u=#{at}%3A65536&c=7"},
          {"port 0", "v=1&u=#{at}%3A0&c=7"},
          {"a port of no digits", "v=1&u=#{at}%3A&c=7"},
          {"another scheme", "v=1&u=wss%3A%2F%2Fcentre.example&c=7"},
          {"the scheme in capitals", "v=1&u=HTTPS%3A%2F%2Fcentre.example&c=7"},
          {"http", "v=1&u=http%3A%2F%2Fcentre.example&c=7"},
          {"nothing", "v=1&u=&c=7"},
          # Every `%` begins an escape of two hex digits.
          {"an escape that is none", "v=1&u=#{at}%zz&c=7"},
          {"a percent sign at the end", "v=1&c=7&u=#{at}%"},
          {"half an escape", "v=1&c=7&u=#{at}%4"},
          # "In `u` a `+` is a plus sign", and no host has one. As a space it is refused too.
          {"a plus sign", "v=1&u=#{at}+&c=7"},
          {"an escaped space", "v=1&u=#{at}%20&c=7"}
        ] do
      assert Centre.Link.parse("minicrypt:centre?" <> bad) == :error, why
    end
  end

  test "the host and the port of a link, edge by edge (7.3)" do
    carrier(plain: :refuse, proxy_kex_header: nil)
    read = fn origin -> Centre.Link.parse("minicrypt:centre?v=1&u=#{origin}&c=7") end
    taken = fn origin -> read.(origin) == {:ok, %{origin: origin, centre_id: 7}} end

    # "No label of a name is empty, though one dot may end the name."
    for origin <- ["https://centre.example.", "https://example.", "https://a.b.c.:8443"] do
      assert taken.(origin), origin
      # The centre writes a link for what a reader takes, and it reads back.
      assert Centre.Link.parse(Centre.Link.centre(origin, 7)) ==
               {:ok, %{origin: origin, centre_id: 7}}
    end

    for origin <- [
          "https://centre..example",
          "https://.centre.example",
          "https://centre.example..",
          "https://.",
          "https://..",
          "https://.:8443",
          "https://centre..example:8443"
        ] do
      assert read.(origin) == :error, origin
      assert Centre.Link.centre(origin, 7) == nil, origin
    end

    # "The port is 1 to 65535 in decimal, and a leading zero is taken."
    for port <- ["1", "65535", "0443", "08443", "000001", "0000065535"] do
      assert taken.("https://centre.example:" <> port), port
      assert taken.("https://[2001:db8::1]:" <> port), port
    end

    for port <- ["0", "00", "000000", "65536", "065536", "0x1bb", "443a", "+443", "-1", ""] do
      assert read.("https://centre.example:" <> port) == :error, port
    end

    # "Host and port together are at most 255 bytes." A label may be as long as that allows.
    name = fn bytes -> String.duplicate("a", bytes - 8) <> ".example" end
    assert byte_size(name.(255)) == 255
    assert taken.("https://" <> name.(255))
    assert read.("https://" <> name.(256)) == :error
    # The colon is one of them.
    assert taken.("https://" <> name.(250) <> ":8443")
    assert read.("https://" <> name.(251) <> ":8443") == :error
    assert read.("https://" <> name.(255) <> ":1") == :error
    # And so is each zero that leads a port.
    assert taken.("https://centre.example:" <> String.duplicate("0", 237) <> "443")
    assert read.("https://centre.example:" <> String.duplicate("0", 238) <> "443") == :error
    assert Centre.Link.centre("https://" <> name.(256), 7) == nil

    # "A reader takes a character the writer left unescaped as it stands": every character
    # of the origin, and the colon and the brackets of an address among them.
    assert taken.("https://centre.example:8443")
    assert taken.("https://[2001:db8::1]:8443")
    assert read.("https%3A%2F%2Fcentre.example%3A8443") == read.("https://centre.example:8443")
    # One that stands for itself may still not belong in an origin.
    assert read.("https://centre.example/") == :error
    assert read.("https://centre.example:8443 ") == :error
  end

  test "a phone that follows the link fetches its own component, and activates", %{conn: conn} do
    carrier(proxy_kex_header: "x-kex", plain: :refuse)

    {:ok, %{centre_id: centre_id}} =
      Centre.Link.parse(Centre.Link.centre("https://centre.example", 1))

    # The phone's own request, over its own connection, whose group the proxy names:
    # 4588 is `X25519MLKEM768`.
    conn =
      conn
      |> put_req_header("content-type", "application/vnd.minicrypt")
      |> put_req_header("x-kex", "4588")
      |> post(
        "/.well-known/minicrypt",
        ok!(Wire.encode(:component_request, %{centre_id: centre_id}))
      )

    %{enrol_id: enrol_id, s: seed} = ok!(Wire.decode(:component_reply, conn.resp_body))
    assert %Enrolment{channel: 3, kex_bit: 1, store: "network"} = Repo.get!(Enrolment, enrol_id)

    env = Centre.Runtime.env()
    {bytes, act} = activate_request(peer_rand(), enrol_id, seed, observed: {3, 0, 1})
    assert {:reply, response} = Centre.Service.handle(bytes, :plain, env)
    assert activate_finish(act, response).claim == %{level: 1, lineages: 0, kex_alts: 2}
  end
end
