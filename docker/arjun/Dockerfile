# Everything fetched here is pinned: the base by digest, Arjun by a commit on the canonical
# repository, and every Python dependency by hash in requirements.txt (regenerate it rather than
# editing it by hand). Nothing is resolved at build time.
ARG ARS0N_BASE_PYTHON311=ars0n-base-python311:v2
FROM ${ARS0N_BASE_PYTHON311}

# The base digest predates DSA-6572-1 (ca-certificates 20250419+deb13u1, which drops the compromised
# emSign ECC Root CA - G3 and Comodo AAA roots) and DSA-6549-1 (liblzma5). The upgrade brings both in
# from the signed trixie-security repository, and the checks fail the build if a stale mirror did not.

# ratelimit only ships an sdist, and Arjun itself is built from the clone below, both with the base
# image's setuptools rather than letting pip fetch an unpinned build backend. setuptools, wheel and
# packaging are removed once Arjun is installed.
COPY pip-bootstrap.txt requirements.txt /opt/pylock/
RUN python -m pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/pip-bootstrap.txt \
    && pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: \
        --no-binary=ratelimit --no-build-isolation -r /opt/pylock/requirements.txt

WORKDIR /app

# Arjun drops the query string of the address it is given, so a page that only exists with one
# (/view?doc=12) was tested as /view. The changed line keeps it, and grep stops the build if it is gone.
RUN sha=d1fb995cb1e064d4e171d83f19f6af79b0a3c5ce \
    && git init -q /app/Arjun \
    && git -C /app/Arjun fetch -q --depth 1 https://github.com/s0md3v/Arjun.git "$sha" \
    && git -C /app/Arjun checkout -q --detach FETCH_HEAD \
    && test "$(git -C /app/Arjun rev-parse HEAD)" = "$sha" \
    && rm -rf /app/Arjun/.git \
    && sed -i "s/parsed.scheme, parsed.netloc, parsed.path\$/parsed.scheme, parsed.netloc, parsed.path + ('?' + parsed.query if parsed.query else '')/" /app/Arjun/arjun/core/utils.py \
    && grep -qF "parsed.path + ('?' + parsed.query" /app/Arjun/arjun/core/utils.py \
    && pip install --no-cache-dir --no-deps --no-build-isolation --no-index /app/Arjun \
    && pip uninstall -y setuptools wheel packaging \
    && arjun --help > /dev/null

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

WORKDIR /app

ENV HOME=/home/ars0n
USER ars0n
ENTRYPOINT ["arjun"]
