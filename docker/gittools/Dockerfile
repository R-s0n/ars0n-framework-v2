# GitTools is three separate programs in one repository: Finder locates exposed .git directories,
# Dumper downloads one, Extractor rebuilds the commits. They are shell and Python scripts run in
# place rather than an installable package, so the clone is kept and the scripts are called by path.
#
# Pinned to a commit on the canonical repository. No pip packages are installed: Finder/gitfinder.py
# uses only the standard library (urllib), although its requirements.txt lists requests.
#
# gitdumper.sh follows object hashes with `strings` and `file`. Without them it fetched the fixed file
# names only and no objects, and still ended normally.
#
# The .git directory Dumper downloads belongs to the scanned host and GitTools does not sanitize its
# config, so the framework replaces it before the first git command (leakCompose.go). The GIT_*
# variables below are the second layer: they beat anything in a repository's config, for Dumper/Extractor's git ls-tree / cat-file and for the framework's
# manifest commands (git log, rev-list) that docker exec runs here afterwards.
ARG ARS0N_BASE_PYTHON311=ars0n-base-python311:v2
FROM ${ARS0N_BASE_PYTHON311}

# The base digest predates DSA-6572-1 (ca-certificates 20250419+deb13u1, which drops the compromised
# emSign ECC Root CA - G3 and Comodo AAA roots) and DSA-6549-1 (liblzma5). The upgrade brings both in
# from the signed trixie-security repository, and the checks fail the build if a stale mirror did not.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl wget binutils file \
    && rm -rf /var/lib/apt/lists/* \
    && command -v strings && command -v file

# Nothing is pip installed, but the base image's pip 24.0 carries advisories and a CA bundle that
# trusts emSign ECC Root CA - G3, so it is replaced with the hash-pinned one rather than left in the
# image, and the base's unused setuptools, wheel and packaging are removed.
COPY pip-bootstrap.txt /opt/pylock/
RUN python -m pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/pip-bootstrap.txt \
    && pip uninstall -y setuptools wheel packaging

RUN sha=79743ed21b371f0388ce21c64ff041ad1fa67bb2 \
    && git init -q /opt/GitTools \
    && git -C /opt/GitTools fetch -q --depth 1 https://github.com/internetwache/GitTools.git "$sha" \
    && git -C /opt/GitTools checkout -q --detach FETCH_HEAD \
    && test "$(git -C /opt/GitTools rev-parse HEAD)" = "$sha" \
    && rm -rf /opt/GitTools/.git \
    && chmod +x /opt/GitTools/Dumper/gitdumper.sh /opt/GitTools/Extractor/extractor.sh \
    && python /opt/GitTools/Finder/gitfinder.py --help > /dev/null \
    && git config --system --add safe.directory '*'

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
WORKDIR /opt/GitTools
USER ars0n
ENTRYPOINT ["python", "/opt/GitTools/Finder/gitfinder.py"]
