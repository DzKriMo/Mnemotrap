"""What people do on the servers: administrators and a web developer."""

from __future__ import annotations

from pathlib import Path

from desk import HOSTS, SSH_OPTIONS, Desk, Terminal

FIRST_LOOK = ["uptime", "w", "df -h", "systemctl --failed --no-pager", "ls"]
TICKETS = {
    "disk is filling up": [
        "df -h",
        "sudo du -xsh /var/log /var/cache /home",
        "ls -lhS /var/log",
        "journalctl --disk-usage",
        "sudo journalctl --vacuum-size=100M",
        "df -h",
    ],
    "a service hangs": [
        "systemctl status cron --no-pager",
        "ps aux | grep cron",
        "sudo journalctl -u cron -n 20 --no-pager",
        "sudo systemctl restart cron",
        "systemctl status cron --no-pager",
    ],
    "account for a trainee": [
        "getent passwd trainee",
        "sudo useradd --create-home trainee",
        "id trainee",
        "sudo ls -la /home/trainee",
        "sudo userdel --remove trainee",
        "getent passwd trainee",
    ],
    "who has logged in": [
        "last -n 20",
        "sudo tail -n 30 /var/log/auth.log",
        "sudo grep -c Failed /var/log/auth.log",
        "who",
    ],
    "a connection does not work": [
        "ip addr",
        "ss -tln",
        "cat /etc/hosts",
        "ping -c 2 web-01",
        "nc -zv -w 2 web-01 8080",
        "curl -sI http://web-01:8080/",
    ],
    "review the SSH settings": [
        "ls -l /etc/ssh /etc/ssh/sshd_config.d",
        "cat /etc/ssh/sshd_config.d/lab.conf",
        "grep -i permitroot /etc/ssh/sshd_config",
        "sudo sshd -t",
    ],
    "check the instructions": ["cat ~/notes/*", "uname -a", "cat /etc/os-release"],
    "who may read the data": [
        "ls -l /srv",
        "ls -l /srv/data",
        "sudo ls -lR /srv/data",
        "getent group",
    ],
}


def admin(desk: Desk) -> None:
    """Works through a few tickets, on one to three servers behind the jump host."""
    terminal = Terminal(desk, "sysop", "Adm1n-Lab-26")
    try:
        terminal.open("jump-01")
        _work(desk, terminal, 1)
        servers = [host for host in HOSTS if host != "jump-01"]
        for host in desk.choice.sample(servers, desk.choice.randint(1, 3)):
            terminal.hop(host)
            _work(desk, terminal, desk.choice.randint(1, 2))
            terminal.leave()
        terminal.leave()
    finally:
        terminal.close()


def _work(desk: Desk, terminal: Terminal, tickets: int) -> None:
    for command in desk.choice.sample(FIRST_LOOK, 2):
        terminal.type(command)
    for ticket in desk.choice.sample(sorted(TICKETS), tickets):
        for command in TICKETS[ticket]:
            # People skip steps, and look twice.
            for _ in range(desk.choice.choice([0, 1, 1, 1, 1, 1, 2])):
                terminal.type(command)


def developer(desk: Desk) -> None:
    """Uploads a page, looks at the result, and corrects it a few times."""
    password = "M4x-tGh8-Rd3s"
    terminal = Terminal(desk, "webadmin", password)
    page = Path(desk.home, f"offer{desk.number}.html")
    address = f"http://localhost:8080/site/{page.name}"
    try:
        terminal.open("web-01")
        terminal.type("cd /srv/www/site")
        terminal.type("ls -l")
        for version in range(1, desk.choice.randint(4, 8)):
            page.write_text(f"<h1>Offer of the week</h1><p>Version {version}</p>\n")
            desk.think(2, 8)
            desk.run(
                "sshpass", "-e", "scp", *SSH_OPTIONS, str(page),
                f"webadmin@{HOSTS['web-01']}:/srv/www/site/", SSHPASS=password,
            )  # fmt: skip
            looks = [f"ls -l {page.name}", f"cat {page.name}", f"curl -s {address}"]
            for command in desk.choice.sample(looks, 2):
                terminal.type(command)
            if desk.choice.random() < 0.3:
                terminal.type("head -n 3 /srv/data/site/customers.csv")
        terminal.type(f"rm {page.name}")
        terminal.leave()
    finally:
        terminal.close()
