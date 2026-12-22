#!/usr/bin/env python3
"""Run a command inside the guest through the QEMU guest agent.

This is the operator's out-of-band channel. It does not go through sshd or the
lab network, and the guest agent has no login session, so nothing it runs is
recorded by the audit rules.
"""
import base64
import json
import socket
import sys
import time

SOCKET = "/run/qga.sock"


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: guest-exec COMMAND [ARG...]", file=sys.stderr)
        return 2
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(30)
        sock.connect(SOCKET)
        stream = sock.makefile("rw")

        def call(command: str, **arguments: object) -> dict:
            stream.write(json.dumps({"execute": command, "arguments": arguments}) + "\n")
            stream.flush()
            reply = json.loads(stream.readline())
            if "error" in reply:
                raise SystemExit(f"guest agent: {reply['error']['desc']}")
            return reply["return"]

        started = call(
            "guest-exec", path=sys.argv[1], arg=sys.argv[2:], **{"capture-output": True}
        )
        while not (status := call("guest-exec-status", pid=started["pid"]))["exited"]:
            time.sleep(0.05)
    sys.stdout.buffer.write(base64.b64decode(status.get("out-data", "")))
    sys.stderr.buffer.write(base64.b64decode(status.get("err-data", "")))
    return status.get("exitcode", 1)


if __name__ == "__main__":
    sys.exit(main())
