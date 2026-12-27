"""Keeps a Python tool inside the scope of a target.

Python loads this file when a tool starts, because the framework puts its folder on PYTHONPATH. The tools
here follow every redirect and have no option against it. With this file they follow one only on the same
host, and they never request an address that matches SCOPE_DENY.
"""
import os
import re
from urllib.parse import urljoin, urlsplit

# A pattern that does not compile has to stop the tool, and Python goes on after any other exception here.
try:
    DENIED = re.compile(os.environ["SCOPE_DENY"]) if os.environ.get("SCOPE_DENY") else None
except re.error as why:
    raise SystemExit("The scope rules could not be read: %s" % why)
ANY_HOST = os.environ.get("SCOPE_REDIRECTS") == "any"


def allowed(here, there):
    """Whether a redirect from one address to another may be followed."""
    there = urljoin(here, there)
    if DENIED and DENIED.search(there):
        return False
    return ANY_HOST or urlsplit(there).hostname == urlsplit(here).hostname


try:
    from requests import exceptions, sessions
except ImportError:
    pass
else:
    redirect_target = sessions.SessionRedirectMixin.get_redirect_target
    send = sessions.Session.send

    def get_redirect_target(self, response):
        target = redirect_target(self, response)
        return target if target and allowed(response.url, target) else None

    def send_in_scope(self, request, **kwargs):
        if DENIED and DENIED.search(request.url):
            raise exceptions.ConnectionError("out of scope: " + request.url)
        return send(self, request, **kwargs)

    sessions.SessionRedirectMixin.get_redirect_target = get_redirect_target
    sessions.Session.send = send_in_scope

try:
    from urllib import request as urllib_request
except ImportError:
    pass
else:
    redirect_request = urllib_request.HTTPRedirectHandler.redirect_request

    def redirect_in_scope(self, req, fp, code, msg, headers, newurl):
        if allowed(req.full_url, newurl):
            return redirect_request(self, req, fp, code, msg, headers, newurl)
        return None

    urllib_request.HTTPRedirectHandler.redirect_request = redirect_in_scope

try:
    from urllib3 import response as urllib3_response
except ImportError:
    pass
else:
    # Used on its own, without requests. The answer does not say which host it came from.
    urllib3_response.HTTPResponse.get_redirect_location = lambda self: False

try:
    from aiohttp import ClientSession
except ImportError:
    pass
else:
    aiohttp_request = ClientSession._request

    async def request_without_redirect(self, method, url, **kwargs):
        kwargs["allow_redirects"] = False
        return await aiohttp_request(self, method, url, **kwargs)

    ClientSession._request = request_without_redirect

try:
    import pycurl
except ImportError:
    pass
else:
    class CurlWithoutRedirect(pycurl.Curl):
        def setopt(self, option, value):
            return super().setopt(option, 0 if option == pycurl.FOLLOWLOCATION else value)

    pycurl.Curl = CurlWithoutRedirect
