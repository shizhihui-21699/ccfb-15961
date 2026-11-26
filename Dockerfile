# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/radius-guard ./cmd/radius-guard

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && \
    adduser -D -u 10001 radius
COPY --from=build /out/radius-guard /usr/local/bin/radius-guard
USER radius
EXPOSE 1812/udp 2083/tcp 19120/tcp
ENTRYPOINT ["/usr/local/bin/radius-guard"]
CMD ["-config", "/etc/radius-guard/config.json"]
