# Pinned by digest: a tag can be re-pushed, a digest cannot. The -slim variant drops the njs, xslt,
# image-filter and geoip modules and curl, none of which nginx.conf loads (it has no load_module and
# fetches nothing). `apk upgrade` pulls current signed Alpine fixes, including the ca-certificates
# release that drops the compromised emSign ECC Root CA - G3. The bundle carries no labels, so the
# build checks for that certificate's first PEM line and fails if it is still trusted (or the bundle
# is missing). client/ uses this same image.
FROM nginx:1.31.9-alpine3.24-slim@sha256:5bfced78d24d644270bedb0a9968697042e38d5c03fb6354603df025279c1cbe

RUN apk upgrade --no-cache \
    && test -s /etc/ssl/certs/ca-certificates.crt \
    && ! grep -qF 'MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG' /etc/ssl/certs/ca-certificates.crt

COPY nginx.conf /etc/nginx/nginx.conf

# Drop stock default site and run unprivileged on port 8080 (matching client/Dockerfile).
RUN rm -f /etc/nginx/conf.d/default.conf

USER 101:101

EXPOSE 8080

ENTRYPOINT []
CMD ["nginx", "-g", "daemon off;"]
