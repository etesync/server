# Distroless Production image for Etebase
# Build from the repository root:
#   docker build -f docker/production/Dockerfile -t etesync/server .

FROM python:3.13-slim-trixie AS build
RUN ln -s /usr/local/bin/python /usr/bin/python

RUN apt-get update \
    && apt-get install -y --no-install-recommends libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /runtime-rootfs \
    && cp --parents /usr/lib/*-linux-gnu/libgcc_s.so.1 /runtime-rootfs \
    && cp --parents /usr/lib/*-linux-gnu/libstdc++.so.6 /runtime-rootfs

COPY --from=ghcr.io/astral-sh/uv:0.13.14 /uv /uvx /usr/local/bin/

ENV UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/venv

WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN /usr/bin/python -m venv /venv \
    && uv sync --frozen --no-install-project --no-dev --compile-bytecode \
    && mkdir -p /data

RUN cd /venv/lib/python3.*/site-packages \
    && rm -rf */tests */*/tests *.pyi */*.pyi *.a */*.a

# Default config so the server starts without a mounted config file
COPY docker/production/etebase-server.ini.example /etc/etebase-server/etebase-server.ini

# Normalize modes, non-root user can read everything
COPY . /app
RUN chmod -R a+rX /app

FROM gcr.io/distroless/python3-debian13:nonroot

LABEL org.opencontainers.image.title="Etebase server" \
    org.opencontainers.image.description="An Etebase (EteSync 2.0) server" \
    org.opencontainers.image.source="https://github.com/etesync/server" \
    org.opencontainers.image.licenses="AGPL-3.0-only"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/venv/bin:$PATH"

WORKDIR /app

COPY --from=build /runtime-rootfs /
COPY --from=build /venv /venv
COPY --from=build /app/etebase_server /app/etebase_server
COPY --from=build /app/manage.py /app/manage.py
COPY --from=build /app/docker/production/entrypoint.py /app/docker/production/entrypoint.py
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build /etc/etebase-server /etc/etebase-server

EXPOSE 8000
VOLUME /data

ENTRYPOINT ["/venv/bin/python", "/app/docker/production/entrypoint.py"]
