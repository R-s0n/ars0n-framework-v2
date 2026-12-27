# Pinned throughout: base by digest, ghauri 1.4.3 by commit (ghauri is not on PyPI, and that name is
# unclaimed there, so it is never pip installed by name), dependencies by hash in requirements.txt.
# setup.py also lists tldextract, which ghauri never imports, so it is left out of the lock. .git is
# removed so `--update` has nothing to pull. ghauri is built from the clone with the base image's
# setuptools (no build isolation, so no unpinned build backend is fetched); setuptools, wheel and
# packaging are then removed.
ARG ARS0N_BASE_PYTHON311=ars0n-base-python311:v2
FROM ${ARS0N_BASE_PYTHON311}

# The base digest predates DSA-6572-1 (ca-certificates 20250419+deb13u1, which drops the compromised
# emSign ECC Root CA - G3 and Comodo AAA roots) and DSA-6549-1 (liblzma5). The upgrade brings both in
# from the signed trixie-security repository, and the checks fail the build if a stale mirror did not.

COPY pip-bootstrap.txt requirements.txt /opt/pylock/
RUN python -m pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/pip-bootstrap.txt \
    && pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/requirements.txt

RUN sha=18e367781caca5f9783a242f34aa90164edc902a \
    && git init -q /opt/ghauri \
    && git -C /opt/ghauri fetch -q --depth 1 https://github.com/r0oth3x49/ghauri.git "$sha" \
    && git -C /opt/ghauri checkout -q --detach FETCH_HEAD \
    && test "$(git -C /opt/ghauri rev-parse HEAD)" = "$sha" \
    && rm -rf /opt/ghauri/.git \
    && pip install --no-cache-dir --no-deps --no-build-isolation --no-index /opt/ghauri \
    && pip uninstall -y setuptools wheel packaging \
    && ghauri --version
# The --version call fails the BUILD if the console script did not land on PATH. Without it the
# container ships and the defect surfaces as "executable not found" on the operator's first scan.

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

WORKDIR /opt/ghauri
ENV HOME=/home/ars0n
USER ars0n
ENTRYPOINT ["ghauri"]
