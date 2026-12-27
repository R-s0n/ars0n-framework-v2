# Pinned throughout: base by digest, CacheBoom by a commit on the canonical repository, Python
# dependencies by hash in requirements.txt (CacheBoom's own unpinned requirements file is not used).
ARG ARS0N_BASE_PYTHON311=ars0n-base-python311:v2
FROM ${ARS0N_BASE_PYTHON311}

# The base digest predates DSA-6572-1 (ca-certificates 20250419+deb13u1, which drops the compromised
# emSign ECC Root CA - G3 and Comodo AAA roots) and DSA-6549-1 (liblzma5). The upgrade brings both in
# from the signed trixie-security repository, and the checks fail the build if a stale mirror did not.

COPY pip-bootstrap.txt requirements.txt /opt/pylock/
RUN python -m pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/pip-bootstrap.txt \
    && pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/requirements.txt \
    && pip uninstall -y setuptools wheel packaging

RUN sha=4c0e5c74ed8a5c51615fd10ebd6e5ba4fdb571b3 \
    && git init -q /opt/CacheBoom \
    && git -C /opt/CacheBoom fetch -q --depth 1 https://github.com/omranisecurity/CacheBoom.git "$sha" \
    && git -C /opt/CacheBoom checkout -q --detach FETCH_HEAD \
    && test "$(git -C /opt/CacheBoom rev-parse HEAD)" = "$sha" \
    && rm -rf /opt/CacheBoom/.git

# Three changes to deception mode. It waited for its queue to empty after a finding, which never happens,
# so every run that found something had to be killed. It accepted the -c cookies and did not send them. And
# a request without an answer had no time limit.
RUN f=/opt/CacheBoom/modules/deception/cd.py \
    && sed -i \
        -e 's/^\( *\)task_queue\.join()$/\1while task_queue.unfinished_tasks and not found.is_set(): time.sleep(0.1)\n\1if found.is_set(): time.sleep(1)/' \
        -e "s/^\( *\)if url\[-1\] != '\/':$/\1if cookie: headers_dict = {**(headers_dict or {}), 'Cookie': cookie}\n&/" \
        -e 's/data=body)/data=body, timeout=15)/' "$f" \
    && test "$(grep -c 'while task_queue.unfinished_tasks' "$f")" = 2 \
    && test "$(grep -c "'Cookie': cookie" "$f")" = 1 \
    && test "$(grep -c 'timeout=15)' "$f")" = 3

# cacheboom.py imports from core/, modules/, utils/ and input_handlers/ by relative package name and
# reads wordlists/headers.txt by relative path, so it only runs from the repository root.
WORKDIR /opt/CacheBoom
RUN python cacheboom.py --help > /dev/null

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
# Build gate, run as the user that scans: a page that is stored under any name below it, and only for a
# signed-in user, has to be found, and the run has to end by itself.
RUN printf '%s\n' 'import http.server' 'class H(http.server.BaseHTTPRequestHandler):' ' def do_GET(self):' '  ok = "session=1" in self.headers.get("Cookie", ""); body = b"your account" if ok else self.path.encode()' '  self.send_response(200); self.send_header("X-Cache", "miss"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)' ' def log_message(self, *a): pass' 'http.server.ThreadingHTTPServer(("127.0.0.1", 8099), H).serve_forever()' > /tmp/gate.py \
    && { python /tmp/gate.py & sleep 2; timeout 60 python -u cacheboom.py -u http://127.0.0.1:8099/account -m cd -c 'session=1' -s > /tmp/gate.log; echo "exit $?" >> /tmp/gate.log; \
         tail -5 /tmp/gate.log; grep -q '\[+\] Vulnerable:' /tmp/gate.log && grep -qx 'exit 0' /tmp/gate.log; } \
    && rm -rf /tmp/gate.py /tmp/gate.log
ENTRYPOINT ["python", "/opt/CacheBoom/cacheboom.py"]
