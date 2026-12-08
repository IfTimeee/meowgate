# Python implementation (the build environment had no Go toolchain).
# Build context must be the repository root:
#   docker build -f deploy/Dockerfile -t meowgate:local .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING=utf-8

WORKDIR /app

RUN groupadd --system --gid 10001 meowgate \
    && useradd --system --uid 10001 --gid 10001 \
       --no-create-home --shell /usr/sbin/nologin meowgate

COPY meowgate.py /app/meowgate.py
RUN chmod 0755 /app/meowgate.py

USER 10001:10001

# The config is mounted read-only at /etc/meowgate/meowgate.json.
# meowgate listens on 127.0.0.1:8099 by default (inside the host network
# namespace when using docker-compose's network_mode: host).
EXPOSE 8099
ENTRYPOINT ["python3", "/app/meowgate.py"]
CMD ["serve", "-config", "/etc/meowgate/meowgate.json"]
