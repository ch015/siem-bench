# siem-bench container image (v0.3). Base images are pinned by digest.
#   docker build -t siem-bench:0.3.0 .
#   docker run --rm -v "$PWD/logs:/in:ro" -v "$PWD/out:/out" siem-bench:0.3.0 convert /in --out-dir /out
# The image runs as an unprivileged user and needs no network at run time.
FROM ghcr.io/astral-sh/uv:0.12.19@sha256:04d046b13e60d6bcec73cbc5e1cad25d680dea90c8573340950a0ac2d1aef424 AS uv

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=uv /uv /usr/local/bin/uv
# git: one dependency (pySigma-pipeline-ocsf) is installed from a pinned git commit.
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_COMPILE_BYTECODE=1
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY third_party ./third_party
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY --from=build /app/.venv /app/.venv
RUN useradd --create-home --uid 10001 siem
USER siem
ENV PATH=/app/.venv/bin:$PATH
WORKDIR /work
ENTRYPOINT ["siem-bench"]
CMD ["--help"]
