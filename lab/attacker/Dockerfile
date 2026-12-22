FROM python:3.12-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*
COPY *.py /opt/attacker/
WORKDIR /opt/attacker
