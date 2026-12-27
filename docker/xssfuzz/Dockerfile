# Base pinned by its multi-arch index digest (linux/amd64 + linux/arm64, built 2026-10-06). Python 3.11
# is supported until 2027-10.
ARG ARS0N_BASE_PYTHON311=ars0n-base-python311:v2
FROM ${ARS0N_BASE_PYTHON311}

# Supply chain: everything fetched at build time is pinned. ca-certificates and liblzma5 come from
# trixie-security (the base predates the removal of the compromised emSign ECC Root CA - G3). pip is
# replaced from the hash-pinned pip-bootstrap.txt, and every Python dependency installs from
# requirements.txt with --require-hashes --no-deps, so nothing is resolved at build time. To change a
# version, re-resolve the lock as its header describes; do not add unpinned pip installs here.

# chromium and chromium-driver are only needed for xssFuzz's -V (validate) mode, which loads a
# candidate URL in a real browser and reports whether an alert actually fired. Without validation
# xssFuzz reports "this parameter reflects a dangerous character", which is a lead rather than a
# finding, so the browser is what makes its output worth storing. Both come from Debian's signed
# trixie-security archive at build time, so a rebuild picks up Chromium security fixes.
#
# validate.py hardcodes options.binary_location = "/usr/bin/chromium" on Linux, so the distro
# package is the one that must be installed. A chromium at any other path is not discovered and the
# failure surfaces as a selenium session error mid-scan rather than at build time.
COPY pip-bootstrap.txt requirements.txt /opt/lock/
RUN apt-get update \
    && apt-get install -y --no-install-recommends chromium chromium-driver \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/lock/pip-bootstrap.txt \
    && pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/lock/requirements.txt \
    && pip uninstall -y setuptools wheel packaging

# Chromium does not use the system CA store for TLS: it verifies against its own built-in Chrome Root
# Store, and Chromium 156 still trusts emSign ECC Root CA - G3 (upstream dropped it in a later
# root-store version, which Chrome normally receives through the component updater that
# chromedriver's --disable-background-networking turns off). This managed policy distrusts that root's
# key, the same removal upstream made. The browser of -V loads a page with any certificate, as xssFuzz
# does (see patch.py), so here it only keeps the browser the same as in the other images. Keep it
# byte-identical to docker/session-keeper/chromium-policy.json; it can be removed once Debian's
# chromium ships Chrome Root Store v43 or later.
COPY chromium-policy.json /etc/chromium/policies/managed/ars0n-distrust-emsign-g3.json

# Selenium Manager (a native binary inside the selenium wheel) would otherwise download a browser
# driver it cannot find and send usage statistics. Offline mode makes it use /usr/bin/chromedriver
# from chromium-driver and never touch the network.
ENV SE_OFFLINE=true SE_AVOID_STATS=true

# The lock carries colorama and selenium (upstream's requirements.txt) plus requests, which
# xssFuzz.py imports on line 4 but upstream never lists. The --help call is here so a missing import
# surfaces at build time rather than on the operator's first scan.
ARG XSSFUZZ_COMMIT=820b9d13959998425396bd36e34d4d643bbf54a6
WORKDIR /app
RUN git init -q . \
    && git remote add origin https://github.com/Asperis-Security/xssFuzz.git \
    && git fetch -q --depth 1 origin "$XSSFUZZ_COMMIT" \
    && git checkout -q --detach FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "$XSSFUZZ_COMMIT" \
    && python /app/xssFuzz.py --help > /dev/null
# See patch.py for what is changed and why. The browser then has to see one alert, and one page without.
COPY patch.py /opt/lock/
RUN python /opt/lock/patch.py \
    && mkdir /opt/check && export TMPDIR=/opt/check \
    && cd /app && python -c "from validate import validate_js_alert as check; \
assert check('data:text/html,<script>alert(1)</script>')['success']; \
assert not check('data:text/html,<p>1</p>')['success']" \
    && rm -rf /opt/check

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

# xssFuzz opens src/tags.txt, src/events.txt and src/payloads.txt by RELATIVE path, so it only works
# when the process runs from the repository root. Running it from anywhere else fails on a missing
# wordlist partway through instead of at startup.
WORKDIR /app
ENV HOME=/home/ars0n
USER ars0n
ENTRYPOINT ["python", "/app/xssFuzz.py"]
