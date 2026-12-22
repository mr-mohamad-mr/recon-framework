# syntax=docker/dockerfile:1.7
# recon-framework container: Python CLI + passive tools (subfinder, gitleaks, whois, dig)
# and nmap for the active profiles. Runs as an unprivileged user.
#
#   docker build -t recon-framework .
#   docker run --rm -v "$PWD/output:/work/output" recon-framework example.com

ARG PYTHON_IMAGE=python:3.13-slim-bookworm
ARG GO_IMAGE=golang:1.27-bookworm

# ---- Go tools -----------------------------------------------------------------
FROM ${GO_IMAGE} AS gotools
ARG SUBFINDER_VERSION=v2.17.0
ARG GITLEAKS_VERSION=v8.30.1
ENV CGO_ENABLED=0 GOBIN=/out
RUN go install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION}" \
 && go install "github.com/zricethezav/gitleaks/v8@${GITLEAKS_VERSION}"

# ---- Python wheel -------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS wheel
WORKDIR /src
RUN pip install --no-cache-dir build==1.2.2.post1
COPY pyproject.toml README.md LICENSE CHANGELOG.md ./
COPY src ./src
RUN python -m build --wheel --outdir /dist

# ---- Runtime ------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS runtime
LABEL org.opencontainers.image.title="recon-framework" \
      org.opencontainers.image.description="Passive-by-default recon for authorised targets" \
      org.opencontainers.image.source="https://github.com/mr-mohamad-mr/recon-framework" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.authors="Mamad Mirza"
RUN apt-get update \
 && apt-get install -y --no-install-recommends whois dnsutils nmap ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=gotools /out/ /usr/local/bin/
COPY --from=wheel /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl \
 && useradd --create-home --uid 10001 recon \
 && mkdir -p /work/output && chown -R recon:recon /work
COPY --chown=recon:recon config.yaml /work/config.yaml
USER recon
WORKDIR /work
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["recon"]
CMD ["--help"]
