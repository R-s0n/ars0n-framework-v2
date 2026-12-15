# Forbidden (2-stage build): compiles PycURL against Debian's security-patched system libcurl in
# the builder stage, then copies only the isolated virtualenv into a slim runtime image without
# build-essential, gcc, git, or C headers.
ARG ARS0N_BASE_PYTHON311=ars0n-base-python311:v2
FROM ${ARS0N_BASE_PYTHON311} AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential libcurl4-openssl-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pip-bootstrap.txt requirements.txt /opt/pylock/
RUN python -m pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: -r /opt/pylock/pip-bootstrap.txt \
    && pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: \
        --no-binary=pycurl --no-build-isolation -r /opt/pylock/requirements.txt \
    && pip uninstall -y setuptools wheel packaging pip

# Minimal runtime stage (no build-essential, no compiler headers, no pip).
FROM ${ARS0N_BASE_PYTHON311}

RUN apt-get update \
    && apt-get install -y --no-install-recommends libcurl4t64 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Verify pycurl links Debian's system libcurl, forbidden executes, and no untrusted CA / .pth hooks exist.
RUN python -c "import pycurl; libs = {l.split()[-1] for l in open('/proc/self/maps') if 'libcurl' in l}; print(pycurl.version, libs); assert libs and all(p.startswith(('/usr/lib/', '/lib/')) for p in libs)" \
    && forbidden --help > /dev/null \
    && python -c "import base64,glob,hashlib,re,site,sys; \
fp='86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b'; sp=site.getsitepackages(); \
pems=['/etc/ssl/certs/ca-certificates.crt']+glob.glob('/etc/ssl/certs/*.pem')+[f for d in sp for f in glob.glob(d+'/**/*.pem',recursive=True)]; \
bad=[f for f in pems if any(hashlib.sha256(base64.b64decode(b)).hexdigest()==fp for b in re.findall(r'-----BEGIN CERTIFICATE-----(.+?)-----END',open(f,errors='ignore').read(),re.S))]; \
bad+=[f for d in sp for p in ('*.pth','sitecustomize.py','usercustomize.py') for f in glob.glob(d+'/'+p)]; \
sys.exit('supply-chain gate failed: %s' % bad if bad else None)"

RUN python -m pip uninstall -y pip || true

WORKDIR /opt
ENV HOME=/home/ars0n
USER ars0n
ENTRYPOINT ["forbidden"]
