# CVE-2026-142748 lab: behavioural ASP.NET/IIS mock (vuln or patched by MODE).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY mockiis.go .
RUN CGO_ENABLED=0 go build -trimpath -o /mockiis mockiis.go

FROM alpine:3.20
RUN apk add --no-cache bash coreutils
COPY --from=build /mockiis /mockiis
EXPOSE 80
ENTRYPOINT ["/mockiis"]
