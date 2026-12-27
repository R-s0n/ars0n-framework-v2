# Base pinned by its multi-arch index digest (linux/amd64 + linux/arm64, built 2026-10-06). Python 3.11
# is supported until 2027-10.
ARG ARS0N_BASE_PYTHON311=ars0n-base-python311:v2
FROM ${ARS0N_BASE_PYTHON311}

# Supply chain: everything fetched at build time is pinned. ca-certificates and liblzma5 come from
# trixie-security (the base predates the removal of the compromised emSign ECC Root CA - G3). pip is
# replaced from the hash-pinned pip-bootstrap.txt, and every Python dependency installs from
# requirements.txt with --require-hashes --no-deps, so nothing is resolved at build time. To change a
# version, re-resolve the lock as its header describes; do not add unpinned pip installs here.
#
# The repository has no requirements.txt any more (it moved to pyproject, which nothing here installs
# from). The runtime imports only requests and urllib3, which the lock provides; dns, dnslib and
# flask appear only under examples/ and pytest only under tests/. pyproject says requires-python
# >=3.12, but the code uses no 3.12-only syntax and runs on 3.11.
ARG SSRFMAP_COMMIT=290e07d75c52d68e021b6d0b4200c2a41ea20365
COPY pip-bootstrap.txt requirements.txt /opt/lock/
RUN python -m pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/lock/pip-bootstrap.txt \
    && pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/lock/requirements.txt \
    && pip uninstall -y setuptools wheel packaging \
    && git init -q /opt/SSRFmap \
    && git -C /opt/SSRFmap remote add origin https://github.com/swisskyrepo/SSRFmap.git \
    && git -C /opt/SSRFmap fetch -q --depth 1 origin "$SSRFMAP_COMMIT" \
    && git -C /opt/SSRFmap checkout -q --detach FETCH_HEAD \
    && test "$(git -C /opt/SSRFmap rev-parse HEAD)" = "$SSRFMAP_COMMIT"
# See patch.py for what is changed and why.
COPY patch.py /opt/lock/
RUN python /opt/lock/patch.py && python /opt/SSRFmap/ssrfmap.py --help > /dev/null

# Build gate. Fails if any CA bundle in the image (Debian's, certifi's, pip's vendored copy) still
# trusts the compromised emSign ECC Root CA - G3, matched by DER sha256 so labels and line wrapping
# cannot hide it, or if site-packages carries a .pth or sitecustomize start-up hook, which is how the
# LiteLLM 1.107.0 payload ran. It is stricter than the grep guard (test -s on the system bundle plus
# grep -qF for G3's first PEM line): it also covers certifi and pip's vendored bundle, and a missing
# system bundle fails the build instead of passing.
# To reuse it, copy this comment and the RUN verbatim and keep it the LAST RUN, so nothing installed
# later escapes it. It needs only the stdlib, but it must run under the tool's own interpreter,
# because it checks that interpreter's site.getsitepackages(). It passes only after the earlier
# `apt-get install --only-upgrade ca-certificates` and after pip is replaced from pip-bootstrap.txt
# (pip 26.2.2) or uninstalled, since older pips vendor a bundle that still holds G3. The install
# RUN's `pip uninstall -y setuptools wheel packaging` removes setuptools' distutils-precedence.pth
# and the base image's build tools, which nothing here imports. Positive control: on the bare base
# image it fails and names four offenders (the system bundle, its G3 .pem link, pip's cacert.pem and
# that .pth).
RUN python -c "import base64,glob,hashlib,re,site,sys; \
fp='86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b'; sp=site.getsitepackages(); \
pems=['/etc/ssl/certs/ca-certificates.crt']+glob.glob('/etc/ssl/certs/*.pem')+[f for d in sp for f in glob.glob(d+'/**/*.pem',recursive=True)]; \
bad=[f for f in pems if any(hashlib.sha256(base64.b64decode(b)).hexdigest()==fp for b in re.findall(r'-----BEGIN CERTIFICATE-----(.+?)-----END',open(f,errors='ignore').read(),re.S))]; \
bad+=[f for d in sp for p in ('*.pth','sitecustomize.py','usercustomize.py') for f in glob.glob(d+'/'+p)]; \
sys.exit('supply-chain gate failed: %s' % bad if bad else None)"

# pip is removed last, AFTER the gate above - the gate inspects pip's vendored CA bundle (pip's
# cacert.pem is one of the bundles it checks), so pip must still be present when it runs. This RUN
# only deletes and installs nothing, so the gate still covers the whole image. Same end state as
# ai_service: the runtime image ships no installer, and pip's vendored urllib3/msgpack/certifi go
# with it.
RUN python -m pip uninstall -y pip

# ssrfmap.py opens data/ports and its modules by RELATIVE path, so it only runs from the repo root.
WORKDIR /opt/SSRFmap
ENV HOME=/home/ars0n
USER ars0n
# Build gate, run as the user that scans: a small server that fetches any URL it is given has to give a
# file back through SSRFmap, and the run has to reach its last line.
RUN printf '%s\r\n' 'GET /?url=x HTTP/1.1' 'Host: 127.0.0.1:8099' '' '' > /tmp/gate.req \
    && printf '%s\n' 'import http.server, urllib.parse, urllib.request' 'class H(http.server.BaseHTTPRequestHandler):' ' def do_GET(self):' '  url = urllib.parse.unquote(self.path.partition("url=")[2])' '  body = urllib.request.urlopen(url).read() if url else b""' '  self.send_response(200); self.end_headers(); self.wfile.write(body)' 'http.server.HTTPServer(("127.0.0.1", 8099), H).serve_forever()' > /tmp/gate.py \
    && { python /tmp/gate.py 2> /dev/null & sleep 2; \
         timeout 60 python /opt/SSRFmap/ssrfmap.py -r /tmp/gate.req -p url -m readfiles --rfiles /etc/passwd > /tmp/gate.out 2>&1; \
         tail -5 /tmp/gate.out; grep -q 'root:x:0:0' /tmp/gate.out && grep -q 'Requests answered: 2, failed: 0' /tmp/gate.out; } \
    && rm -rf /tmp/gate.req /tmp/gate.req.log /tmp/gate.req.loot /tmp/gate.py /tmp/gate.out
ENTRYPOINT ["python", "/opt/SSRFmap/ssrfmap.py"]
