FROM python:3.12-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass netcat-openbsd iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /usr/local/bin/entrypoint
COPY *.py /opt/attacker/
WORKDIR /opt/attacker
ENTRYPOINT ["sh", "/usr/local/bin/entrypoint"]
