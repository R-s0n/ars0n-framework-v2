"""Changes linkfinder.py at build time. Every change has to match exactly, or the build stops.

Upstream refuses a target with a self-signed or expired certificate, which test systems usually have. It
also follows a redirect to any host and sends the cookie along, and it drops the last slash of an address,
which on some servers is a different page. It has no option for headers, and many bug bounty programs ask
for one.
"""

import sys

CHANGES = [
    ("sslcontext = ssl.create_default_context()", "sslcontext = ssl._create_unverified_context()", 2),
    ("response = urlopen(q, timeout=args.timeout, context=sslcontext)",
     "response = open_same_host(q, args.timeout, sslcontext)", 2),
    ('''    if args.input[-1:] == "/":
        args.input = args.input[:-1]
''', "", 1),
    ("def send_request(url):\n", '''class SameHostRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = urlparse(newurl).hostname
        if host != urlparse(req.full_url).hostname:
            raise HTTPError(req.full_url, code, "it redirects to another host (%s), which was not followed" % host,
                            headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_same_host(request, timeout, context):
    return build_opener(HTTPSHandler(context=context), SameHostRedirect()).open(request, timeout=timeout)


def send_request(url):
''', 1),
    ("    q.add_header('Cookie', args.cookies)\n", """    q.add_header('Cookie', args.cookies)
    for header in args.header:
        name, _, value = header.partition(":")
        q.add_header(name.strip(), value.strip())
""", 1),
    ("""    default_timeout = 10
""", """    parser.add_argument("-H", "--header", help="Add a header, as 'Name: value'. Can be given more than once",
                        action="append", default=[])
    default_timeout = 10
""", 1),
    ("from string import Template\n", '''from string import Template
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, build_opener
''', 1),
]

path = sys.argv[1]
with open(path, encoding="utf-8", newline="") as f:
    source = f.read().replace("\r\n", "\n")
for old, new, count in CHANGES:
    if source.count(old) != count:
        sys.exit("linkfinder.py no longer contains %r %d time(s)" % (old, count))
    source = source.replace(old, new)
with open(path, "w", encoding="utf-8", newline="\n") as f:
    f.write(source)
