FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie AS tools
ARG TARGETOS
ARG TARGETARCH
ARG TRIVY_VERSION=0.77.0
ARG REGCTL_VERSION=0.12.0
ARG GO_NET_VERSION=0.65.0
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOFLAGS=-trimpath
WORKDIR /tools
RUN go mod init tools \
    && go get \
        github.com/aquasecurity/trivy/cmd/trivy@v$TRIVY_VERSION \
        github.com/regclient/regclient/cmd/regctl@v$REGCTL_VERSION \
        golang.org/x/net@v$GO_NET_VERSION
RUN go build -o /out/regctl -ldflags "-s -w" github.com/regclient/regclient/cmd/regctl
RUN go build -o /out/trivy \
    -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=$TRIVY_VERSION" \
    github.com/aquasecurity/trivy/cmd/trivy

FROM python:3.13.18-slim-trixie AS runtime
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip \
    && useradd --uid 10001 --create-home --home-dir /home/scanner scanner
COPY --from=tools /out/trivy /out/regctl /usr/local/bin/
COPY src/update_scanner /app/update_scanner
WORKDIR /app
USER scanner
ENV PYTHONUNBUFFERED=1
EXPOSE 9108
CMD ["python", "-m", "update_scanner"]
