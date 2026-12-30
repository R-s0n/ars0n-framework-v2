ARG ARS0N_BASE_ALPINE=ars0n-base-alpine:v2
FROM golang:1.26.10-alpine3.24@sha256:87c65a688975c0b1d4585d204874c45ca78354670e3a5f11368c5a492303d696 AS build

ENV GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /src
COPY go.mod .
COPY main.go policy.go run.go token.go privileges_linux.go custom.go ./
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -o /out/docker-broker .

FROM ${ARS0N_BASE_ALPINE}

RUN for i in 1 2 3 4 5; do apk add --no-cache docker-cli && break; [ "$i" = 5 ] && exit 1; sleep $((i * 5)); done \
    && docker --version

WORKDIR /app
COPY --from=build /out/docker-broker /app/docker-broker

# A new volume takes the owner and mode of this folder. The token of this install goes in it.
RUN mkdir -p /run/broker && chown 1000:1000 /run/broker && chmod 0700 /run/broker

ENV HOME=/home/ars0n
USER ars0n

EXPOSE 23750
CMD ["/app/docker-broker"]
