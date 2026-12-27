# The durable session keeper runs a real (headless) Chromium: it holds an IdP session, reloads the
# unmodified SPA so the app re-mints its own short-lived bearer, and harvests that bearer from the
# browser's own network. Everything this build fetches is pinned or signed: the base image by its
# multi-arch index digest (linux/amd64 + linux/arm64), the npm tree by the committed lockfile, and
# Chromium by Debian's apt signatures.
# Shared Node 24 + Debian trixie + Chromium base (deduplicates ~350 MB Chromium with domdig
# and already runs trixie-security upgrades, emSign CA checks, chromium-policy.json, and sets
# PUPPETEER_SKIP_DOWNLOAD=true + PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium).
ARG ARS0N_BASE_NODE_CHROMIUM=ars0n-base-node-chromium:v2
FROM ${ARS0N_BASE_NODE_CHROMIUM}

WORKDIR /app

# npm ci installs exactly the committed lock (every tarball sha512-verified) and never re-resolves.
# --ignore-scripts skips every lifecycle script, including puppeteer's browser-download postinstall.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts \
    && node -e "import('puppeteer').then(async({default:p})=>{const b=await p.launch({headless:true,args:['--no-sandbox','--disable-dev-shm-usage']});const v=await b.version();await b.close();const m=Number((v.match(/\/(\d+)\./)||[])[1]);console.log('browser',v);if(!(m>=156)){console.error('Chromium too old: '+v);process.exit(1)}}).catch(e=>{console.error(e);process.exit(1)})"
# The last line FAILS THE BUILD unless puppeteer can actually launch the browser and drive it over CDP
# (executable path, shared libraries and protocol all work on this arch) and it is Chromium >= 156,
# so a stale mirror cannot ship an old browser. Without it the container ships and the keeper quietly
# harvests nothing.

# Nothing runs a package manager after this point (the api talks to the keeper only through files in
# /tmp/session-keeper), so remove them from the runtime image.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
        /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
        /opt/yarn-v1.22.22 /usr/local/bin/yarn /usr/local/bin/yarnpkg

COPY keeper.mjs keeperLib.mjs egressProxy.mjs ./

# Resolve the entry module's full import graph at build time (puppeteer + ./keeperLib.mjs) WITHOUT
# running the loop (the argv guard in keeper.mjs keeps main() from firing under a bare import). This
# fails the build the same cheap way the puppeteer check above does if a sibling module is ever
# forgotten in the COPY line - the exact regression that would otherwise ship a crash-looping image.
RUN node -e "import('/app/keeper.mjs').then(()=>console.log('keeper import graph resolves')).catch(e=>{console.error(e);process.exit(1)})"

RUN mkdir -p /run/session-keeper && chown -R node:node /app /run/session-keeper

ENV HOME=/home/node
USER node

ENTRYPOINT ["node", "/app/keeper.mjs"]
