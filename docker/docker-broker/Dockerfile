FROM golang:1.26.10-alpine3.24@sha256:87c65a688975c0b1d4585d204874c45ca78354670e3a5f11368c5a492303d696 AS build

ENV GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /src
COPY go.mod .
COPY main.go policy.go ./
RUN go build -o /out/docker-broker .

FROM alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6

RUN for i in 1 2 3 4 5; do apk upgrade --no-cache && apk add --no-cache docker-cli ca-certificates && break; [ "$i" = 5 ] && exit 1; sleep $((i * 5)); done \
 && test -s /etc/ssl/certs/ca-certificates.crt \
 && ! grep -qF 'MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG' /etc/ssl/certs/ca-certificates.crt \
 && docker --version

WORKDIR /app
COPY --from=build /out/docker-broker /app/docker-broker

EXPOSE 23750
CMD ["/app/docker-broker"]
