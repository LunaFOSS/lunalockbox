"""Compare fresh local and direct SMB sessions on disposable Linux loopback storage."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import secrets
import socket
import subprocess
from tempfile import TemporaryDirectory

from interrupt import cut
from samba import HOST, TARGET, command, run_isolated, server

BINARY = TARGET / "release/examples/read_scale"
SIZES = [20_000, 1_000_000, 2_000_000]


def relay(source, destination):
    """Forward direct TCP frames and count only their lengths, including framing."""
    frames = total = 0
    with source.makefile("rb") as stream:
        while header := stream.read(4):
            assert len(header) == 4 and header[0] == 0
            size = int.from_bytes(header, "big")
            body = stream.read(size)
            assert len(body) == size
            destination.sendall(header + body)
            frames += 1
            total += 4 + size
    destination.shutdown(socket.SHUT_WR)
    return frames, total


def count_frames(work, files, port, password):
    # Run separately so forwarding has no effect on reported timings.
    with socket.create_server((HOST, 0)) as listener, ThreadPoolExecutor(2) as workers:
        listener.settimeout(10)
        command = [BINARY, "direct", str(files), str(listener.getsockname()[1])]
        with subprocess.Popen(command, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as client:
            client.stdin.write(password)
            client.stdin.close()
            with listener.accept()[0] as inbound, socket.create_connection((HOST, port)) as outbound:
                for stream in inbound, outbound:
                    stream.settimeout(45)
                    stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                outgoing = workers.submit(relay, inbound, outbound)
                incoming = workers.submit(relay, outbound, inbound)
                sent = outgoing.result()
                received = incoming.result()
            assert client.wait() == 0
    print(f"frames client={sent[0]} server={received[0]} sent_bytes={sent[1]} received_bytes={received[1]}")


def isolated(root):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sizes", type=int, nargs="*", help=f"Choose from {SIZES}")
    parser.add_argument("--retention", action="store_true", help="Only measure edits and cleanup in fresh local vaults")
    parser.add_argument("--count-frames", action="store_true")
    parser.add_argument("--delay-us", type=int, default=0, help="Add one-way loopback delay in microseconds")
    args = parser.parse_args()
    if any(n not in SIZES for n in args.sizes) or not 0 <= args.delay_us <= 10_000:
        parser.error("Unsupported catalog size or delay")
    if args.retention:
        if args.delay_us or args.count_frames:
            parser.error("Transport options need the direct SMB trial")
        for size in args.sizes or SIZES:
            with TemporaryDirectory(dir=root) as work:
                subprocess.run([BINARY, "retention", str(size), "box"], cwd=work, check=True)
        return
    if args.delay_us:
        subprocess.run(["tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay",
                        f"{args.delay_us}us"], check=True)
    subprocess.run(["ping", "-q", "-c", "20", "-i", "0.05", HOST], check=True)
    for size in args.sizes or SIZES:
        with TemporaryDirectory(dir=root) as name:
            work = Path(name)
            share = work / "share"
            share.mkdir()
            account = secrets.token_hex(24)
            subprocess.run([BINARY, "create", str(size), share / "box"], cwd=work, check=True)
            subprocess.run([BINARY, "local", str(size), share / "box"], cwd=work, check=True)
            with server(work, share, account) as (port, _):
                subprocess.run([BINARY, "direct", str(size), str(port)], cwd=work,
                               input=account.encode(), check=True)
                if size == SIZES[0] and not args.delay_us:
                    url = f"smb://root@{HOST}:{port}/disposable/box/"
                    # This vault has 86 live pages. Drop the connection during
                    # parallel metadata reads, then retry in a fresh process.
                    with cut(port, 512 * 1024) as proxy:
                        interrupted = url.replace(f":{port}/", f":{proxy}/")
                        out = command(BINARY, ["nas", str(size), interrupted],
                                      [("SMB account password: ", account)], False, cwd=work)
                        assert b"Unavailable" in out and b"first_50" not in out
                        assert account.encode() not in out
                    out = command(BINARY, ["nas", str(size), url],
                                  [("SMB account password: ", account)], cwd=work)
                    assert account.encode() not in out and b"verify ms=" in out
                if args.count_frames:
                    count_frames(work, size, port, account.encode())


if __name__ == "__main__":
    run_isolated(isolated)
