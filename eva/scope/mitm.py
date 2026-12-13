"""Certificates for the gateway's forward-proxy mode.

The toolbox (shell tools such as curl, httpx, nuclei, sqlmap, ffuf and the
browser) speaks HTTPS through the gateway. To check the method and path of an
HTTPS request, and to ask you before a state-changing one, the gateway has to
see inside the TLS. It does that with a certificate authority of its own:

- The CA is made once per program with the openssl command-line tool (no new
  Python package) and lives in programs/<p>/.gateway/ca/, which the engine and
  toolbox never see. Only the public certificate is copied to
  programs/<p>/toolbox/eva-ca.crt for the toolbox to trust.
- A certificate for a host is made only after that host has passed the scope
  check, so the CA never signs for a host outside scope.yaml.
- The CA certificate is limited with nameConstraints to the hosts in scope where
  it can be (DNS names only), so even a stolen copy of the key signs nothing a
  normal TLS client accepts for other domains.

Upstream, the gateway still checks the real server's certificate as before.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import threading

_HOST_OK = re.compile(r"^[A-Za-z0-9.*-]{1,253}$")
CA_DAYS = 825
LEAF_DAYS = 30


class CertError(RuntimeError):
    pass


def _openssl() -> str:
    exe = shutil.which("openssl")
    if not exe:
        raise CertError("the openssl command was not found; install it to use the toolbox proxy")
    return exe


def _run(args: list[str], cwd: str) -> None:
    try:
        subprocess.run([_openssl(), *args], cwd=cwd, check=True, capture_output=True, timeout=60)
    except subprocess.CalledProcessError as exc:
        raise CertError(f"openssl failed: {exc.stderr.decode('utf-8', 'replace')[-400:]}") from exc


def _constraint_names(hosts) -> list[str]:
    """DNS names for nameConstraints: '*.acme.com' becomes 'acme.com' (covers subdomains)."""
    out = []
    for h in hosts:
        h = str(h).strip().lower().lstrip("*.")
        if not h or not _HOST_OK.match(h):
            continue
        try:
            ipaddress.ip_address(h)
            continue  # IPs are left out; see below
        except ValueError:
            pass
        if h not in out:
            out.append(h)
    return out


class CertAuthority:
    def __init__(self, private_dir: str, public_dir: str, scope_hosts=(), ip_hosts: bool = False) -> None:
        """private_dir: programs/<p>/.gateway/ca. public_dir: where eva-ca.crt is copied.

        ip_hosts: True when scope.yaml lists bare IP addresses. nameConstraints with a
        DNS list would then make clients refuse those IPs, so the constraint is left out
        and the CA relies on the scope check alone. You are told this in the log.
        """
        self.dir = private_dir
        self.public_dir = public_dir
        self.names = _constraint_names(scope_hosts)
        self.constrained = bool(self.names) and not ip_hosts
        self._lock = threading.Lock()
        self._contexts: dict[str, ssl.SSLContext] = {}
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(self.dir, "hosts"), mode=0o700, exist_ok=True)
        self.key = os.path.join(self.dir, "ca.key")
        self.cert = os.path.join(self.dir, "ca.crt")
        if not (os.path.exists(self.key) and os.path.exists(self.cert)):
            self._make_ca()
        os.makedirs(self.public_dir, exist_ok=True)
        shutil.copyfile(self.cert, os.path.join(self.public_dir, "eva-ca.crt"))

    @property
    def public_cert(self) -> str:
        return os.path.join(self.public_dir, "eva-ca.crt")

    def _make_ca(self) -> None:
        ext = ["[v3]", "basicConstraints=critical,CA:TRUE,pathlen:0",
               "keyUsage=critical,keyCertSign,cRLSign", "subjectKeyIdentifier=hash"]
        if self.constrained:
            ext.append("nameConstraints=critical," + ",".join(f"permitted;DNS:{n}" for n in self.names))
        with tempfile.TemporaryDirectory() as tmp:
            cnf = os.path.join(tmp, "ca.cnf")
            with open(cnf, "w", encoding="ascii") as f:
                f.write("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Eva gateway CA (this program only)\n")
                f.write("\n".join(ext) + "\n")
            _run(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.key], tmp)
            os.chmod(self.key, 0o600)
            _run(["req", "-x509", "-new", "-key", self.key, "-sha256", "-days", str(CA_DAYS),
                  "-config", cnf, "-extensions", "v3", "-out", self.cert], tmp)

    def context_for(self, host: str) -> ssl.SSLContext:
        """A server-side TLS context with a certificate for host. Call only after the scope check."""
        host = host.lower().strip("[]")
        if not _HOST_OK.match(host.replace(":", "")) or "*" in host:
            raise CertError(f"refusing to make a certificate for {host!r}")
        with self._lock:
            ctx = self._contexts.get(host)
            if ctx is not None:
                return ctx
            safe = re.sub(r"[^a-z0-9.-]", "_", host)
            key = os.path.join(self.dir, "hosts", safe + ".key")
            crt = os.path.join(self.dir, "hosts", safe + ".crt")
            if not (os.path.exists(key) and os.path.exists(crt)):
                self._make_leaf(host, key, crt)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_alpn_protocols(["http/1.1"])
            ctx.load_cert_chain(crt, key)
            self._contexts[host] = ctx
            return ctx

    def _make_leaf(self, host: str, key: str, crt: str) -> None:
        try:
            ipaddress.ip_address(host)
            san = f"IP:{host}"
        except ValueError:
            san = f"DNS:{host}"
        with tempfile.TemporaryDirectory() as tmp:
            cnf = os.path.join(tmp, "leaf.cnf")
            with open(cnf, "w", encoding="ascii") as f:
                f.write("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=" + host[:60] + "\n")
                f.write("[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                        "extendedKeyUsage=serverAuth\nsubjectAltName=" + san + "\n")
            csr = os.path.join(tmp, "leaf.csr")
            _run(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key], tmp)
            os.chmod(key, 0o600)
            _run(["req", "-new", "-key", key, "-config", cnf, "-out", csr], tmp)
            _run(["x509", "-req", "-in", csr, "-CA", self.cert, "-CAkey", self.key, "-CAcreateserial",
                  "-CAserial", os.path.join(self.dir, "ca.srl"), "-days", str(LEAF_DAYS), "-sha256",
                  "-extfile", cnf, "-extensions", "v3", "-out", crt], tmp)
