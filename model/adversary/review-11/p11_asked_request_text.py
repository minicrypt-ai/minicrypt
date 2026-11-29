"""6.10 as it stands in the tree (the paragraph "When it was asked for" gained three sentences in
commit 7334910): 'a site refuses one [a reply] that answers no request it holds', 'A site drops a
request when its reply comes', 'A site asks a centre for no component while it holds one from that
centre unused'. What the model's Site does."""
from common import *

w = world5(1)
site = new_site(w, associate=False)
c = w.centres[0]
first = site.component_request(c.cid)
reply = c.handle_site_component_request(first, kex=1)
site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1, request=first)
print("requests the site keeps a time for, after the reply came:", len(site.asked[c.cid]))
print("asks again while it holds that component unused:", why(lambda: site.component_request(c.cid)) or "builds the request",
      "| times kept:", len(site.asked[c.cid]))
for _ in range(1000):
    site.component_request(c.cid)
Env.now += 2 * 4200
print("after 1,000 more requests and 8,400 seconds, times kept:", len(site.asked[c.cid]))
w = world5(1)
site = new_site(w, associate=False)
c = w.centres[0]
first = site.component_request(c.cid)
reply = c.handle_site_component_request(first, kex=1)
print("a reply taken with no request named (component_begin's default on the TLS path):",
      why(lambda: site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)) or "taken, dated by the site's newest request")
