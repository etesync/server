FROM python:3.13-alpine
COPY --from=ghcr.io/astral-sh/uv:0.13.12 /uv /bin/uv

ARG ETESYNC_VERSION

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/venv \
    PATH="/venv/bin:$PATH"

# Install the locked dependencies first, so this layer is cached across code changes.
WORKDIR /app
COPY pyproject.toml uv.lock /app/
RUN uv sync --locked --no-dev --no-install-project

COPY . /app

RUN set -ex ;\
    mkdir -p /data/static /data/media ;\
    cd /app ;\
    mkdir -p /etc/etebase-server ;\
    cp docker/test-server/etebase-server.ini /etc/etebase-server ;\
    sed -e '/ETEBASE_CREATE_USER_FUNC/ s/^#*/#/' -i /app/etebase_server/settings.py ;\
    chmod +x docker/test-server/entrypoint.sh

# this is a test image and should start up quickly, so it starts with the DB
# and static data already fully set up.
RUN set -ex ;\
    cd /app ;\
    python manage.py migrate ;\
    python manage.py collectstatic --noinput

ENV ETESYNC_VERSION=${ETESYNC_VERSION}
VOLUME /data
EXPOSE 3735

ENTRYPOINT ["/app/docker/test-server/entrypoint.sh"]
