# syntax=docker/dockerfile:1.7
#
# AntiFox worker image. One image per task profile; every tool is provisioned
# here at build time and verified by acceptance.sh. Nothing is installed while a
# task runs (tool_runtime_install=false in AntiFox settings).
#
#   ./build.sh web
#
# (build.sh supplies the tool bundle as a named build context and pins base
# digests; a manual `docker build` must add
#  --build-context bundle=./bundle --build-arg PROFILE=web.)
#
# See README.md and image-build.md for the full procedure.

ARG GO_IMAGE=docker.io/library/golang:1.25-bookworm
ARG BASE=docker.io/kalilinux/kali-rolling

# --- ProjectDiscovery tool manager (build stage only) -------------------------
FROM ${GO_IMAGE} AS pdtm
ARG PDTM_VERSION=latest
RUN go install github.com/projectdiscovery/pdtm/cmd/pdtm@${PDTM_VERSION}

# --- Worker image -------------------------------------------------------------
FROM ${BASE}

ARG DEBIAN_FRONTEND=noninteractive
ARG PROFILE=recon
ARG KALI_MIRROR=
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      git \
      jq \
      nftables \
      pipx \
      python3 \
      python3-pip \
      python3-venv \
      ripgrep \
      unzip \
    && rm -rf /var/lib/apt/lists/*

COPY --from=pdtm /go/bin/pdtm /usr/local/bin/pdtm
COPY . /opt/antifox/
RUN --mount=type=bind,from=bundle,target=/opt/antifox/bundle \
    chmod +x /opt/antifox/*.sh \
 && /opt/antifox/install-tools.sh "$PROFILE"

RUN groupadd --gid 10001 worker \
 && useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash worker \
 && mkdir -p /state/home /workspace \
 && chown -R 10001:10001 /state /workspace

ENV HOME=/state/home \
    PATH=/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin \
    PYTHONUNBUFFERED=1

USER 10001:10001
WORKDIR /workspace
VOLUME ["/state"]

ENTRYPOINT ["/opt/antifox/entrypoint.sh"]
