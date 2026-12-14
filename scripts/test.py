import os
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path


def wait_for_port(host: str, port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError as exc:
            last_err = exc
            time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {host}:{port}: {last_err}")


def build_client_hello_with_sni(server_name: str) -> bytes:
    # build a minimal valid tls 1.2/1.3 clienthello record containing an sni extension
    sni_bytes = server_name.encode("ascii")
    sni_entry = b"\x00" + len(sni_bytes).to_bytes(2, "big") + sni_bytes
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    sni_ext = (0).to_bytes(2, "big") + len(sni_list).to_bytes(2, "big") + sni_list
    extensions = len(sni_ext).to_bytes(2, "big") + sni_ext

    legacy_version = b"\x03\x03"  # tls 1.2 on the wire
    random_bytes = b"\x01" * 32
    session_id = b"\x00"
    cipher_suites = b"\x00\x02\x13\x01"  # tls_aes_128_gcm_sha256
    compression_methods = b"\x01\x00"

    body = (
        legacy_version
        + random_bytes
        + session_id
        + cipher_suites
        + compression_methods
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
    return record


def test_tls_routing(router_host: str, router_port: int, sni: str, expected_token: str) -> None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection((router_host, router_port), timeout=3.0) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni) as tls_sock:
            tls_sock.settimeout(3.0)
            tls_sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = tls_sock.recv(1024)
            assert expected_token.encode() in data, (
                f"expected {expected_token!r} in response for sni={sni!r}, got {data!r}"
            )


def test_unknown_sni_rejected(router_host: str, router_port: int) -> None:
    with socket.create_connection((router_host, router_port), timeout=3.0) as sock:
        sock.settimeout(3.0)
        sock.sendall(build_client_hello_with_sni("unknown.local"))
        resp = sock.recv(1024)
        assert resp == b"", f"expected immediate close (b'') for unknown sni, got {resp!r}"


def test_non_tls_rejected(router_host: str, router_port: int) -> None:
    with socket.create_connection((router_host, router_port), timeout=3.0) as sock:
        sock.settimeout(3.0)
        sock.sendall(b"GET / HTTP/1.1\r\nHost: app1.local\r\n\r\n")
        resp = sock.recv(1024)
        assert resp == b"", f"expected immediate close (b'') for non-tls traffic, got {resp!r}"


def test_hello_timeout(router_host: str, router_port: int) -> None:
    start = time.monotonic()
    with socket.create_connection((router_host, router_port), timeout=8.0) as sock:
        sock.settimeout(8.0)
        resp = sock.recv(1024)
        elapsed = time.monotonic() - start
        assert resp == b"", f"expected eof after hello_timeout, got {resp!r}"
        assert 4.0 <= elapsed <= 7.0, f"unexpected hello timeout duration: {elapsed:.2f}s"


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    binary = repo_root / "target" / "debug" / "sni"

    if not binary.exists():
        print("building binary with cargo build...")
        subprocess.run(["cargo", "build"], cwd=repo_root, check=True)

    if shutil.which("openssl") is None:
        raise RuntimeError("openssl is required in path to run dummy tls backends")

    router_host = "127.0.0.1"
    router_port = 18443
    b1_port = 19441
    b2_port = 19442

    procs: list[subprocess.Popen] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        cert_pem = tmp / "cert.pem"
        key_pem = tmp / "key.pem"

        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(key_pem), "-out", str(cert_pem),
                "-days", "1", "-nodes", "-subj", "/CN=localhost",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # start two tls backends using -www so responses include "s_server"
        b1 = subprocess.Popen(
            [
                "openssl", "s_server", "-accept", f"{router_host}:{b1_port}",
                "-cert", str(cert_pem), "-key", str(key_pem),
                "-www",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        procs.append(b1)

        b2 = subprocess.Popen(
            [
                "openssl", "s_server", "-accept", f"{router_host}:{b2_port}",
                "-cert", str(cert_pem), "-key", str(key_pem),
                "-www",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        procs.append(b2)

        wait_for_port(router_host, b1_port)
        wait_for_port(router_host, b2_port)

        env = os.environ.copy()
        env["LISTEN_ADDR"] = f"{router_host}:{router_port}"
        env["SNI_ROUTES"] = f"app1.local={router_host}:{b1_port},app2.local={router_host}:{b2_port}"
        env["RUST_LOG"] = env.get("RUST_LOG", "info")

        router = subprocess.Popen(
            [str(binary)],
            cwd=repo_root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        procs.append(router)

        try:
            wait_for_port(router_host, router_port)

            test_tls_routing(router_host, router_port, "app1.local", "s_server")
            print("[OK] valid tls routing to app1.local")

            test_tls_routing(router_host, router_port, "app2.local", "s_server")
            print("[OK] valid tls routing to app2.local")

            test_unknown_sni_rejected(router_host, router_port)
            print("[OK] unknown sni rejected")

            test_non_tls_rejected(router_host, router_port)
            print("[OK] non-tls traffic rejected")

            test_hello_timeout(router_host, router_port)
            print("[OK] idle clienthello timeout (~5s)")

            # verify graceful shutdown on sigterm
            router.send_signal(signal.SIGTERM)
            rc = router.wait(timeout=15)
            assert rc == 0, f"router exited with non-zero code on sigterm: {rc}"
            procs.remove(router)
            print("[OK] graceful shutdown on sigterm")

        finally:
            # clean up any remaining child processes
            for p in reversed(procs):
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        p.kill()

    print("\nall tests passed.")


if __name__ == "__main__":
    main()
