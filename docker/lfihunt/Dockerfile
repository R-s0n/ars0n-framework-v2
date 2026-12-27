# Pinned throughout: base by digest, LFIHunt by a commit on the canonical repository, dependencies by
# hash in requirements.txt. LFIHunt's own requirements.txt pins requests 2.25.1, urllib3 1.26.12 and
# Pygments 2.14.0, all with known advisories, so it is not used; the lock keeps its other pins
# (alive_progress, prompt_toolkit, rich, termcolor) and moves those three to requests 2.34.2,
# urllib3 2.8.0 and Pygments 2.21.0. grapheme (via alive_progress) only ships an sdist, so it is
# built with the base image's setuptools rather than letting pip fetch an unpinned build backend;
# setuptools, wheel and packaging are then removed.
ARG ARS0N_BASE_PYTHON311=ars0n-base-python311:v2
FROM ${ARS0N_BASE_PYTHON311}

# The base digest predates DSA-6572-1 (ca-certificates 20250419+deb13u1, which drops the compromised
# emSign ECC Root CA - G3 and Comodo AAA roots) and DSA-6549-1 (liblzma5). The upgrade brings both in
# from the signed trixie-security repository, and the checks fail the build if a stale mirror did not.

COPY pip-bootstrap.txt requirements.txt /opt/pylock/
RUN python -m pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/pip-bootstrap.txt \
    && pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: \
        --no-binary=grapheme --no-build-isolation -r /opt/pylock/requirements.txt \
    && pip uninstall -y setuptools wheel packaging

RUN sha=df72444396062a1ac3cdb4889b56ab37db659dd1 \
    && git init -q /opt/LFIHunt \
    && git -C /opt/LFIHunt fetch -q --depth 1 https://github.com/Chocapikk/LFIHunt.git "$sha" \
    && git -C /opt/LFIHunt checkout -q --detach FETCH_HEAD \
    && test "$(git -C /opt/LFIHunt rev-parse HEAD)" = "$sha" \
    && rm -rf /opt/LFIHunt/.git
# See patch.py for what is changed and why.
COPY patch.py /opt/pylock/
RUN python /opt/pylock/patch.py

# scanner.py, not LFIHunt.py. The latter is the interactive menu and blocks on input() at once; the
# former is an argparse batch scanner. It imports from core/ by relative package name, so it only
# runs from the repository root.
WORKDIR /opt/LFIHunt
RUN python scanner.py --help > /dev/null

# Build gate. Fails if any CA bundle in the image (Debian's, certifi's, pip's vendored copy) still
# trusts the compromised emSign ECC Root CA - G3, matched by DER sha256 so labels and line wrapping
# cannot hide it, or if site-packages carries a .pth or sitecustomize start-up hook, which is how the
# LiteLLM 1.107.0 payload ran.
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

ENV HOME=/home/ars0n
USER ars0n
# Build gate, run as the user that scans and without a terminal: a small server that opens any path it is
# given has to end up in the report.
RUN printf '%s\n' 'import http.server, urllib.parse' 'class H(http.server.BaseHTTPRequestHandler):' ' def do_GET(self):' '  try: body = open(urllib.parse.unquote_plus(self.path.partition("name=")[2]), "rb").read()' '  except Exception: body = b"no such file"' '  self.send_response(200); self.end_headers(); self.wfile.write(body)' ' def log_message(self, *a): pass' 'http.server.ThreadingHTTPServer(("127.0.0.1", 8099), H).serve_forever()' > /tmp/gate.py \
    && echo 'http://127.0.0.1:8099/?name=x' > /tmp/gate.urls \
    && { python /tmp/gate.py & sleep 2; timeout 240 python scanner.py -i /tmp/gate.urls -o /tmp/gate.txt < /dev/null > /tmp/gate.log 2>&1; \
         tail -5 /tmp/gate.log; cat /tmp/gate.txt; grep -q 'Parameter: name | Checker: LFIChecker' /tmp/gate.txt; } \
    && rm -rf /tmp/gate.py /tmp/gate.urls /tmp/gate.txt /tmp/gate.log
ENTRYPOINT ["python", "/opt/LFIHunt/scanner.py"]
