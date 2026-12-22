from mnemotrap.mapper.audit import AuditEvent, Call

# From a lab recording, shortened. "\x1d" separates auditd's interpretation.
CONNECT = (
    "type=SYSCALL msg=audit(1797954795.136:81): arch=c000003e syscall=42 success=no exit=-115 "
    'a0=3 ppid=1058 pid=1063 auid=1000 ses=1 comm="nc" key="mt_connect"\x1dARCH=x86_64 '
    'SYSCALL=connect AUID="intern" type=SOCKADDR msg=audit(1797954795.136:81): '
    "saddr=020000160A4D000B0000000000000000\x1dSADDR={ saddr_fam=inet laddr=10.77.0.11 lport=22 }"
)


def test_connection() -> None:
    event = AuditEvent.parse(CONNECT)
    assert event.serial == 81
    assert event.call is Call.CONNECT
    assert event.peer == ("10.77.0.11", 22)


def test_arguments_with_spaces_are_hexadecimal() -> None:
    event = AuditEvent.parse(
        'type=EXECVE msg=audit(1.0:2): argc=3 a0="bash" a1="-c" a2=756E616D65202D61'
    )
    assert event.arguments == ("bash", "-c", "uname -a")
    assert event.call is None


def test_long_argument_split_into_chunks() -> None:
    event = AuditEvent.parse("type=EXECVE msg=audit(1.0:2): argc=1 a0_len=8 a0[0]=6162 a0[1]=6364")
    assert event.arguments == ("abcd",)
