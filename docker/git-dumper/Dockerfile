# git-dumper reconstructs a repository from an exposed .git directory. It needs a real git binary,
# because after downloading the objects it runs git checkout to rebuild the working tree.
#
# Pinned throughout: base by digest, git-dumper 1.0.9 and its dependencies by hash in requirements.txt.
#
# The .git/config it downloads belongs to the scanned host, and git acts on several config keys by
# running programs. Two layers keep that from reaching this container:
#   - harden_sanitize.py makes git-dumper replace that config with its own (see the file);
#   - the GIT_CONFIG_* variables below are applied by git at command-line precedence, so they beat
#     anything in a repository's config. GIT_ALLOW_PROTOCOL is needed as well: a repository's
#     protocol.ext.allow beats protocol.allow, because git prefers the more specific key. They cover git-dumper's `git checkout .` and the framework's
#     manifest commands (git log, rev-list, cat-file) that docker exec runs here afterwards. They are
#     set after the self-test, which inspects the config file on its own.
ARG ARS0N_BASE_PYTHON311=ars0n-base-python311:v2
FROM ${ARS0N_BASE_PYTHON311}

# The base digest predates DSA-6572-1 (ca-certificates 20250419+deb13u1, which drops the compromised
# emSign ECC Root CA - G3 and Comodo AAA roots) and DSA-6549-1 (liblzma5). The upgrade brings both in
# from the signed trixie-security repository, and the checks fail the build if a stale mirror did not.

COPY pip-bootstrap.txt requirements.txt harden_sanitize.py /opt/pylock/
RUN python -m pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/pip-bootstrap.txt \
    && pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/requirements.txt \
    && pip uninstall -y setuptools wheel packaging \
    && python /opt/pylock/harden_sanitize.py \
    && git config --system --add safe.directory '*' \
    && git-dumper --help > /dev/null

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

ENV HOME=/home/ars0n \
    GIT_CONFIG_COUNT=4 \
    GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0=false \
    GIT_CONFIG_KEY_1=core.hooksPath GIT_CONFIG_VALUE_1=/dev/null \
    GIT_CONFIG_KEY_2=protocol.allow GIT_CONFIG_VALUE_2=never \
    GIT_CONFIG_KEY_3=log.showSignature GIT_CONFIG_VALUE_3=false \
    GIT_ALLOW_PROTOCOL=none \
    GIT_NO_LAZY_FETCH=1
WORKDIR /tmp
USER ars0n
ENTRYPOINT ["git-dumper"]
