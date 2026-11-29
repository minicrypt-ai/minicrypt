# Writes sitekit/tests/names.txt: service names, each with what the key centre's check of
# section 6.9 says of it. `tests/state.rs` holds `canonical_name` to every line.
#
#     elixir sitekit/tests/names.exs > sitekit/tests/names.txt      (from the top of the repository)
#
# The check is `canonical?/1` and `port?/1` of centre/lib/centre/protocol/registration.ex,
# read out of that file as it stands and evaluated here. Nothing of the centre is compiled or
# changed. A line is `1` or `0`, a space, and the name in hex.

source = File.read!("centre/lib/centre/protocol/registration.ex")
[_, rest] = String.split(source, "  def canonical?(name) when is_binary(name) do", parts: 2)
[body, _] = String.split(rest, "  # ------------------------------------------------------------------ 10.7", parts: 2)
Code.eval_string("defmodule Names do\n  def canonical?(name) when is_binary(name) do" <> body <> "end")

label = fn n -> String.duplicate("a", n) end
# A host of exactly n bytes, in labels of at most 63.
host = fn n ->
  full = div(n + 1, 64)
  left = n - full * 64
  parts = List.duplicate(label.(63), full) ++ if(left > 0, do: [label.(left)], else: [])
  s = Enum.join(parts, ".")
  if byte_size(s) == n, do: s, else: s <> String.duplicate("b", n - byte_size(s))
end

hosts =
  [
    "example.com", "www.example.com", "a", "a.b", "a.b.c.d.e", "0", "1.2.3.4", "127.0.0.1", "999.999.999.999",
    "xn--caf-dma.com", "a-b.com", "a--b.com", "a1.b2", "1a.2b", "localhost",
    # A hyphen at an edge of a label.
    "-a.com", "a-.com", "a.-com", "a.com-", "-", "a.-.b", "-a", "a-", "a.b-.c", "a.-b.c",
    # The length of a label.
    label.(1), label.(62), label.(63), label.(64), label.(65),
    label.(63) <> ".com", label.(64) <> ".com", "a." <> label.(63), "a." <> label.(64),
    "a" <> String.duplicate("-", 61) <> "a", "a" <> String.duplicate("-", 62) <> "a",
    "-" <> label.(62), label.(62) <> "-", label.(63) <> "-",
    # The length of a host.
    host.(252), host.(253), host.(254), host.(255), host.(256), host.(300),
    String.duplicate("a.", 126) <> "a", String.duplicate("a.", 126) <> "aa", String.duplicate("a.", 127) <> "a",
    host.(249), host.(250), host.(251),
    # Labels that are empty.
    "", ".", "..", "a.", ".a", "a..b", "example.com.", ".example.com",
    # Not lower-case ASCII letters, digits and hyphens.
    "Example.com", "EXAMPLE.COM", "example.Com", "a_b.com", "a b.com", " a.com", "a.com ", "a.com\n", "\na.com",
    "a.com\r\n", "a.com\t", "a.com\0", "a/b", "a.com/", "https://a.com", "a.com/path", "a@b.com", "a,b", "a*b", "*.a.com",
    "é.com", "café.com", "а.com", "a​.com", "a.cöm", <<0xFF>>, <<"a.com", 0xC3>>, <<0x80, "a.com">>,
    # IPv6.
    "::1", "[::1]", "2001:db8::1", "[2001:db8::1]", "fe80::1%eth0", "[::]"
  ]

ports =
  [
    nil, "", "0", "1", "2", "9", "10", "80", "442", "443", "444", "4430", "8443", "65534", "65535", "65536", "65537",
    "99999", "100000", "4294967297", "18446744073709551617", "00", "01", "080", "0443", "00443", "+80", "-80", "+443",
    " 80", "80 ", "80\n", "8a", "a", "0x50", "8.0", "8,0", "1e3", "80:80", ":80", "٨٠", "８０", "443 ", "65535 ", "1_000"
  ]

# Every port with every short host, and a few with the long ones.
few = [nil, "1", "80", "443", "08", "65535", "65536"]
crossed = for h <- hosts, p <- if(byte_size(h) > 40, do: few, else: ports), do: if(p == nil, do: h, else: h <> ":" <> p)

# Strings of a small alphabet, from a fixed seed.
:rand.seed(:exsss, {6, 9, 2026})
alphabet = ~w(a b z 0 1 9 - . . : : 4 3 A _) ++ [" ", "\n"]
strings =
  for _ <- 1..4000 do
    n = :rand.uniform(9) - 1
    Enum.map_join(if(n == 0, do: [], else: 1..n), fn _ -> Enum.random(alphabet) end)
  end

names = Enum.uniq(crossed ++ strings)
for name <- names do
  IO.puts("#{if Names.canonical?(name), do: 1, else: 0} #{Base.encode16(name, case: :lower)}")
end
