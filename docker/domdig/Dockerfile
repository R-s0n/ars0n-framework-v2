# DOMDig runs a real Chromium: it is a DOM XSS scanner that finds bugs by watching a payload actually
# reach a sink in a live browser, not by matching a reflection in response text.
#
# Shared Node 24 + Debian trixie + Chromium base (deduplicates ~350 MB Chromium with session-keeper
# and already sets PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium, PUPPETEER_SKIP_DOWNLOAD=true,
# trixie-security upgrades, emSign CA checks, and chromium-policy.json).
ARG ARS0N_BASE_NODE_CHROMIUM=ars0n-base-node-chromium:v2
FROM ${ARS0N_BASE_NODE_CHROMIUM}

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# PINNED TO A COMMIT, NOT A BRANCH.
ARG DOMDIG_COMMIT=8400a72c134e644fd74f632aa5c0dac526327163
RUN git init -q . \
    && git remote add origin https://github.com/fcavallarin/domdig.git \
    && git fetch -q --depth 1 origin "$DOMDIG_COMMIT" \
    && git checkout -q FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "$DOMDIG_COMMIT"

COPY postmessage-crossorigin.patch /tmp/
RUN git apply --verbose /tmp/postmessage-crossorigin.patch && rm /tmp/postmessage-crossorigin.patch

COPY package.json package-lock.json .npmrc /app/
RUN npm ci --omit=dev --ignore-scripts \
    && node -e "const p=require('puppeteer').executablePath();console.log('chrome at',p);if(p!=='/usr/bin/chromium')process.exit(1)"

RUN chown -R node:node /app

ENV HOME=/home/node
USER node

ENTRYPOINT ["node", "/app/domdig.js"]
