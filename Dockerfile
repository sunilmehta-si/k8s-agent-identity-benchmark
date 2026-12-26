# The image the checks, the tools and the agents run from: the aib package, and the client that asks SPIRE's agent for an
# identity. Built and loaded into kind by scripts/cluster-up.sh; the images come from deploy/versions.env, pinned by digest.
ARG PYTHON_IMAGE=docker.io/library/python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c
ARG SPIRE_AGENT_IMAGE=ghcr.io/spiffe/spire-agent:1.16.0@sha256:ab3a8ce70435374cc5d84c81eabf0278dc046ddbc0a736d59694ba9e5975b1b6
FROM ${SPIRE_AGENT_IMAGE} AS spire

FROM ${PYTHON_IMAGE}
COPY --from=spire /opt/spire/bin/spire-agent /opt/spire/bin/spire-agent
WORKDIR /app
COPY requirements-client.txt ./
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements-client.txt
COPY pyproject.toml README.md LICENSE ./
COPY agent_identity_bench ./agent_identity_bench
# Built with the locked setuptools and nothing fetched: no build isolation, no dependencies resolved.
RUN pip install --no-cache-dir --no-deps --no-build-isolation . && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin aib
USER 10001
ENTRYPOINT ["aib"]
