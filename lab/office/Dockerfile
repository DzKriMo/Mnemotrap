FROM python:3.12-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass rsync nmap curl iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir ansible-core==2.18.* pexpect==4.9.*
COPY entrypoint.sh /usr/local/bin/entrypoint
COPY *.py *.yaml *.txt /opt/office/
WORKDIR /opt/office
ENTRYPOINT ["sh", "/usr/local/bin/entrypoint"]
