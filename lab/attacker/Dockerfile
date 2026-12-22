FROM python:3.12-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*
COPY attacks.py /opt/attacker/attacks.py
WORKDIR /opt/attacker
