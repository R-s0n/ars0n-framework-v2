# commix is standard-library only, so the clone is the whole supply chain: pinned to a commit on the
# canonical repository (dev76, the version the framework's flags were validated against). .git is
# removed because commix's start-up update check (auto-accepted under --batch) would otherwise
# `git pull` an unpinned master into the container.
ARG ARS0N_BASE_PYTHON311=ars0n-base-python311:v2
FROM ${ARS0N_BASE_PYTHON311}

# The base digest predates DSA-6572-1 (ca-certificates 20250419+deb13u1, which drops the compromised
# emSign ECC Root CA - G3 and Comodo AAA roots) and DSA-6549-1 (liblzma5). The upgrade brings both in
# from the signed trixie-security repository, and the checks fail the build if a stale mirror did not.

# Nothing is pip installed, but the base image's pip 24.0 carries advisories and a CA bundle that
# trusts emSign ECC Root CA - G3, so it is replaced with the hash-pinned one (whose clean bundle the
# gate below verifies) and the base's unused setuptools, wheel and packaging are removed. pip itself
# is then removed after the gate, so the runtime image keeps no installer.
COPY pip-bootstrap.txt /opt/pylock/
RUN python -m pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/pip-bootstrap.txt \
    && pip uninstall -y setuptools wheel packaging

RUN sha=3f1b2fdbfd5e5b0acea0ebd8659603067fae8587 \
    && git init -q /opt/commix \
    && git -C /opt/commix fetch -q --depth 1 https://github.com/commixproject/commix.git "$sha" \
    && git -C /opt/commix checkout -q --detach FETCH_HEAD \
    && test "$(git -C /opt/commix rev-parse HEAD)" = "$sha" \
    && rm -rf /opt/commix/.git \
    && python /opt/commix/commix.py --version
# commix takes any parameter whose name contains "host", "referer" or "user-agent" for an HTTP header, so
# ?host= was never tested. Only a header it is really testing counts now, and the name of a parameter no
# longer makes it test the header too: the framework asks for that with --level 3. With --smart it crashed
# at the first parameter it skipped, on a variable that it sets only while testing. Fails if a patch did
# not apply.
RUN file=/opt/commix/src/core/injections/controller/controller.py \
    && sed -i 's/if any(x in check_parameter.lower() for x in settings.HTTP_HEADERS)/if any((settings.USER_AGENT_INJECTION, settings.REFERER_INJECTION, settings.HOST_INJECTION)) and check_parameter.lower() in settings.HTTP_HEADERS/' $file \
    && sed -i 's/check_parameter.lower() in settings.CUSTOM_HEADER_NAME.lower():/settings.CUSTOM_HEADER_INJECTION and check_parameter.lower() == settings.CUSTOM_HEADER_NAME.lower():/' $file \
    && grep -q 'settings.HOST_INJECTION)) and check_parameter.lower() in settings.HTTP_HEADERS or' $file \
    && grep -q 'settings.CUSTOM_HEADER_INJECTION and check_parameter.lower() == ' $file \
    && sed -i 's/^    # Estimating the response time (in seconds)$/    end_detection = False\n&/' $file \
    && test "$(grep -c '^    end_detection = False$' $file)" = 1 \
    && sed -i 's/ == settings.HTTP_HEADER_INJECTION_LEVEL or header_found$/ == settings.HTTP_HEADER_INJECTION_LEVEL/' $file \
    && ! grep -q 'or header_found' $file \
    && python -m py_compile $file
RUN mkdir -p /tmp/commix-out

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

# commix reads its payload and CGI lists by path relative to its own package, so it runs from there.
WORKDIR /opt/commix
ENV HOME=/home/ars0n
USER ars0n
ENTRYPOINT ["python", "/opt/commix/commix.py"]
