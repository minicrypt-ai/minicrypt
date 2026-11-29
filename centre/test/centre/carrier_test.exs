defmodule Centre.CarrierTest do
  @moduledoc """
  What the centre records of the connection a secret left on (sections 5.9 and 6.2 of the
  specification, section 4 of the HTTP profile).
  """
  use ExUnit.Case, async: false

  alias Centre.Carrier

  defp settings(settings) do
    old = Application.get_env(:centre, Carrier)
    Application.put_env(:centre, Carrier, settings)
    on_exit(fn -> Application.put_env(:centre, Carrier, old) end)
  end

  describe "the table of the profile, by code point (4.1)" do
    test "23 to 33, 41 and 256 to 260 are a classical group alone: 0" do
      for n <- Enum.to_list(23..33) ++ [41] ++ Enum.to_list(256..260) do
        assert Carrier.of_code_point(n) == 0, "#{n}"
      end
    end

    test "4587 to 4591 are a hybrid with ML-KEM-768 or ML-KEM-1024: 1" do
      for n <- 4587..4591, do: assert(Carrier.of_code_point(n) == 1, "#{n}")
    end

    test "513 and 514 are ML-KEM-768 and ML-KEM-1024 alone: 2" do
      assert Carrier.of_code_point(513) == 2
      assert Carrier.of_code_point(514) == 2
    end

    test "any other code point is 15, ML-KEM-512 and each neighbour of a row included" do
      # 512 is `MLKEM512`. 34 to 40 are the GOST curves. 25497 is a hybrid with Kyber, and
      # 4586 and 4592 are either side of the hybrids.
      for n <- [0, 1, 22, 34, 40, 42, 255, 261, 511, 512, 515, 4586, 4592, 25_497, 65_535] do
        assert Carrier.of_code_point(n) == 15, "#{n}"
      end

      # Every code point but the 25 the table places.
      placed = for n <- 0..0xFFFF, Carrier.of_code_point(n) != 15, do: n

      assert placed ==
               Enum.to_list(23..33) ++
                 [41] ++ Enum.to_list(256..260) ++ [513, 514] ++ Enum.to_list(4587..4591)

      assert Carrier.of_code_point(nil) == 15
    end
  end

  describe "the identifier of a TLS handshake (5.9)" do
    test "every group Erlang's ssl names has its code point, and so its row" do
      assert Carrier.code_point(:secp256r1) == 23
      assert Carrier.code_point(:x25519) == 29
      assert Carrier.code_point(:mlkem512) == 512
      assert Carrier.code_point(:mlkem768) == 513
      assert Carrier.code_point(:x25519mlkem768) == 4588

      # The library's own numbering, for every group it can negotiate under TLS 1.3.
      groups = :ssl.groups()
      assert Enum.sort(groups) == Enum.sort(Carrier.named_groups())

      for group <- groups do
        assert Carrier.code_point(group) == :tls_v1.group_to_enum(group), "#{group}"
      end
    end

    test "a hybrid of a classical group and ML-KEM is 1" do
      for group <- [:x25519mlkem768, :secp256r1mlkem768, :secp384r1mlkem1024] do
        assert Carrier.identifier(%{version: :"tlsv1.3", group: group}) == 1
      end
    end

    test "a classical group alone is 0, and so is any TLS before 1.3" do
      for group <- [
            :x25519,
            :x448,
            :secp256r1,
            :secp384r1,
            :secp521r1,
            :ffdhe2048,
            :ffdhe8192,
            :brainpoolP256r1tls13,
            :brainpoolP512r1tls13
          ] do
        assert Carrier.identifier(%{version: :"tlsv1.3", group: group}) == 0
      end

      for version <- [:tlsv1, :"tlsv1.1", :"tlsv1.2"] do
        assert Carrier.identifier(%{version: version, group: nil}) == 0
        assert Carrier.identifier(%{version: version, group: :x25519mlkem768}) == 0
        assert Carrier.identifier(%{version: version, group: :mlkem512}) == 0
      end
    end

    test "ML-KEM-768 or ML-KEM-1024 alone is 2, and ML-KEM-512 is 15" do
      assert Carrier.identifier(%{version: :"tlsv1.3", group: :mlkem768}) == 2
      assert Carrier.identifier(%{version: :"tlsv1.3", group: :mlkem1024}) == 2
      assert Carrier.identifier(%{version: :"tlsv1.3", group: :mlkem512}) == 15
    end

    test "a name the centre cannot place is any other code point: 15" do
      assert Carrier.code_point(:some_new_group) == nil
      assert Carrier.identifier(%{version: :"tlsv1.3", group: :some_new_group}) == 15
      assert Carrier.identifier(%{version: :"tlsv1.3", group: :x25519mlkem512}) == 15
    end

    test "a handshake whose group the library does not report is not 15: it is unknown (6.2)" do
      assert Carrier.identifier(%{version: :"tlsv1.3", group: nil}) == :unknown
      assert Carrier.identifier(%{version: nil, group: nil}) == :unknown
      assert Carrier.identifier(%{version: :"tlsv1.3", group: "x25519"}) == :unknown
    end
  end

  describe "a connection (HTTP profile, section 4.1)" do
    test "the centre's own TLS is classified by its handshake" do
      settings(proxy_kex_header: nil, plain: :refuse)

      assert Carrier.classify(%{
               tls: %{version: :"tlsv1.3", group: :x25519mlkem768},
               peer: {8, 8, 8, 8}
             }) == {:ok, 1}
    end

    test "TLS whose key exchange the centre cannot learn is unknown, not plain and not 15" do
      settings(proxy_kex_header: nil, plain: :loopback)

      for peer <- [{8, 8, 8, 8}, {127, 0, 0, 1}] do
        assert Carrier.classify(%{tls: %{version: :"tlsv1.3", group: nil}, peer: peer}) ==
                 :unknown

        assert Carrier.classify(%{tls: %{version: nil, group: nil}, peer: peer}) == :unknown
      end
    end

    test "a plain connection is plain, from this machine too" do
      settings(proxy_kex_header: nil, plain: :refuse)
      assert Carrier.classify(%{tls: nil, peer: {8, 8, 8, 8}}) == :plain
      assert Carrier.classify(%{tls: nil, peer: {127, 0, 0, 1}}) == :plain
    end

    test "the development allowance lets loopback through as 15, and nothing else" do
      settings(proxy_kex_header: nil, plain: :loopback)
      assert Carrier.classify(%{tls: nil, peer: {127, 0, 0, 1}}) == {:ok, 15}
      assert Carrier.classify(%{tls: nil, peer: {0, 0, 0, 0, 0, 0, 0, 1}}) == {:ok, 15}
      assert Carrier.classify(%{tls: nil, peer: {0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 1}}) == {:ok, 15}
      assert Carrier.classify(%{tls: nil, peer: {10, 0, 0, 1}}) == :plain
      assert Carrier.classify(%{tls: nil, peer: nil}) == :plain
    end

    test "behind a proxy the header is the only word, and its absence is a plain connection" do
      settings(proxy_kex_header: "x-kex", plain: :loopback)
      from_proxy = &Carrier.classify(%{proxy_kex: &1, tls: nil, peer: {127, 0, 0, 1}})

      # The header carries the group by its code point, and the centre places it by the table.
      assert from_proxy.("4588") == {:ok, 1}
      assert from_proxy.(" 29 ") == {:ok, 0}
      assert from_proxy.("514") == {:ok, 2}
      assert from_proxy.("512") == {:ok, 15}
      assert from_proxy.("0") == {:ok, 15}
      assert from_proxy.("65535") == {:ok, 15}
      # A connection of any version of TLS before 1.3, whatever the group.
      assert from_proxy.("before-1.3") == {:ok, 0}
      # The proxy's own connection to the centre is from this machine. That earns nothing.
      assert from_proxy.(nil) == :plain
    end

    test "a proxy that cannot say which group it was has said nothing the centre can record" do
      settings(proxy_kex_header: "x-kex", plain: :refuse)

      for value <- ["65536", "99999", "hybrid", "", "-1", "1.0", "029", "0x11ec", "+29", "29 x"] do
        assert Carrier.classify(%{proxy_kex: value, tls: nil, peer: {127, 0, 0, 1}}) == :unknown,
               value
      end
    end

    test "the header is taken only from a request that came through the proxy" do
      settings(proxy_kex_header: "x-kex", plain: :refuse)
      # A client that reaches the centre directly and writes the header itself.
      assert Carrier.classify(%{proxy_kex: "4588", tls: nil, peer: {8, 8, 8, 8}}) == :plain

      # Directly over the centre's own TLS: the handshake is what counts, not the header.
      assert Carrier.classify(%{
               proxy_kex: "4588",
               tls: %{version: :"tlsv1.3", group: :x25519},
               peer: {8, 8, 8, 8}
             }) == {:ok, 0}

      # The proxy's addresses are configuration. Loopback is the default, and no more than that.
      settings(proxy_kex_header: "x-kex", proxy_from: [{10, 0, 0, 7}], plain: :refuse)
      assert Carrier.classify(%{proxy_kex: "4588", tls: nil, peer: {10, 0, 0, 7}}) == {:ok, 1}
      assert Carrier.classify(%{proxy_kex: "4588", tls: nil, peer: {10, 0, 0, 8}}) == :plain
      assert Carrier.classify(%{proxy_kex: "4588", tls: nil, peer: {127, 0, 0, 1}}) == :plain
    end

    test "behind a proxy, the loopback allowance is not offered" do
      settings(proxy_kex_header: "x-kex", proxy_from: [{10, 0, 0, 7}], plain: :loopback)
      assert Carrier.classify(%{proxy_kex: nil, tls: nil, peer: {127, 0, 0, 1}}) == :plain
    end
  end

  describe "a real handshake" do
    defmodule Echo do
      @moduledoc "Answers with what the centre makes of the connection the request came on."
      def init(opts), do: opts

      def call(conn, _opts),
        do: Plug.Conn.send_resp(conn, 200, inspect(CentreWeb.Carrier.of(conn)))
    end

    @tag :tmp_dir
    test "the group the peers agreed on is the one recorded", %{tmp_dir: dir} do
      settings(proxy_kex_header: nil, plain: :refuse)
      port = Centre.Test.Tls.listen(Echo, Centre.Test.Tls.certificate(dir))
      get = &Centre.Test.Tls.get(port, "/", [&1])

      # OTP 29.1.3, which the image has, says which group a connection used. From there on
      # this test is the first branch and no other.
      version = Centre.Test.Tls.otp_version()

      if version != nil and version >= {29, 1, 3},
        do: assert(Centre.Test.Tls.reports_group?(port))

      if Centre.Test.Tls.reports_group?(port) do
        assert get.(:x25519mlkem768) == "{:ok, 1}"
        assert get.(:x25519) == "{:ok, 0}"
        assert get.(:secp256r1) == "{:ok, 0}"
      else
        # This machine's `ssl` does not say which group a connection used. The centre cannot
        # learn it, so it issues no component there (HTTP profile, section 4.1).
        assert get.(:x25519mlkem768) == ":unknown"
        assert get.(:x25519) == ":unknown"
        assert get.(:secp256r1) == ":unknown"
      end
    end
  end
end
