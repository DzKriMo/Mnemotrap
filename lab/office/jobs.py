"""What programs do on the servers, on a schedule and with nobody watching."""

from __future__ import annotations

from pathlib import Path

from desk import HOSTS, SSH_OPTIONS, Desk

FILES = Path(__file__).parent
NETWORK = "10.77.0.1-30"


def backup(desk: Desk) -> None:
    """The nightly copy of every server, pulled with rsync."""
    for host, address in HOSTS.items():
        for folder in ("/etc", "/home", "/srv"):
            desk.run(
                "rsync", "--recursive", "--links", "--times", "--relative", "--chmod=u+rwX",
                "--rsync-path", "sudo rsync",
                "--rsh", f"sshpass -e ssh {' '.join(SSH_OPTIONS)}",
                f"archiver@{address}:{folder}", f"{desk.home}/{host}/",
                SSHPASS="Arch1ve-Lab-26",
            )  # fmt: skip
    desk.run("rm", "-rf", *(f"{desk.home}/{host}" for host in HOSTS))


def automation(desk: Desk) -> None:
    """Ansible brings all servers to the same state, as it does every hour."""
    desk.run(
        "ansible-playbook", "--inventory", f"{FILES}/servers.yaml", f"{FILES}/baseline.yaml",
        ANSIBLE_HOST_KEY_CHECKING="False", ANSIBLE_LOCAL_TEMP=f"{desk.home}/.ansible/tmp",
        LANG="C.UTF-8",
    )  # fmt: skip


def monitoring(desk: Desk) -> None:
    """A few rounds of the same checks on every server."""
    checks = "uptime; df -h /; ps aux | wc -l; ss -tln; systemctl is-active cron"
    for _ in range(3):
        for address in HOSTS.values():
            desk.run(
                "sshpass", "-e", "ssh", *SSH_OPTIONS, f"probe@{address}", checks,
                SSHPASS="Pr0be-Lab-26",
            )  # fmt: skip
        desk.run("curl", "-sf", "-o", "/dev/null", f"http://{HOSTS['web-01']}:8080/")


def scanner(desk: Desk) -> None:
    """An inventory of open ports and versions. It never tries to log in."""
    desk.run(
        "nmap", "-sT", "-sV", "--version-light", "-F",
        "--script", "ssh2-enum-algos,ssh-hostkey,http-title", NETWORK,
    )  # fmt: skip


def login_scanner(desk: Desk) -> None:
    """The part of a vulnerability scan that looks for default passwords."""
    desk.run(
        "nmap", "-sT", "-p", "22", "--script", "ssh-brute",
        "--script-args", f"userdb={FILES}/users.txt,passdb={FILES}/passwords.txt", NETWORK,
    )  # fmt: skip
