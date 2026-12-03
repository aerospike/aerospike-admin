# Copyright 2026 Aerospike, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from test.e2e import lib, util

CLIENT_IMAGE = "asadm-e2e-fips-client"
CLIENT_NAME = "asadm-e2e-fips-client"
FIPS_ENV = {"OPENSSL_FORCE_FIPS_MODE": "1"}
REPO_ROOT = lib.absolute_path("..", "..")
BIN = os.path.join(REPO_ROOT, ".github", "bin")
WORK = lib.absolute_path(lib.WORK_DIRECTORY, "fips")
CLIENT_WORK = "/asadm/test/e2e/%s/fips" % lib.WORK_DIRECTORY
CLIENT_CERTS = "/asadm/test/e2e/certs"
SSHD_LOG = "/var/log/sshd.log"
SSH_KEYS = {
    "id_rsa": lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
    "id_ecdsa": lambda: ec.generate_private_key(ec.SECP256R1()),
    "id_ed25519": ed25519.Ed25519PrivateKey.generate,
}


def lock_requirements(*names):
    return subprocess.check_output(
        [
            sys.executable,
            "-I",
            os.path.join(BIN, "lock_requirements.py"),
            os.path.join(REPO_ROOT, "Pipfile.lock"),
            *names,
        ],
        text=True,
    )


def build_client_image():
    with tempfile.TemporaryDirectory() as context:
        shutil.copy(os.path.join(os.path.dirname(__file__), "Dockerfile"), context)
        shutil.copy(os.path.join(BIN, "install_rust.sh"), context)
        with open(os.path.join(context, "requirements.txt"), "w") as f:
            f.write(lock_requirements())
        # Built without isolation, as build_package.sh does, so pip uses these
        # hash-checked build tools instead of fetching them unpinned.
        with open(os.path.join(context, "build-requirements.txt"), "w") as f:
            f.write(lock_requirements("maturin", "setuptools", "cffi", "pycparser"))

        for chunk in lib.DOCKER_CLIENT.api.build(
            path=context, tag=CLIENT_IMAGE, rm=True, decode=True
        ):
            if "error" in chunk:
                raise Exception(
                    "building %s failed: %s" % (CLIENT_IMAGE, chunk["error"])
                )
            print(chunk.get("stream", ""), end="")


def remove_client():
    try:
        lib.DOCKER_CLIENT.containers.get(CLIENT_NAME).remove(force=True)
    except Exception:
        pass


def start_pki_tls_server():
    """One TLS node that requires a client certificate, with a PKI user named
    after the client certificate's common name."""
    with open(lib.absolute_path("aerospike_tls.conf")) as f:
        template = f.read().replace(
            "tls-authenticate-client false", "tls-authenticate-client any"
        )
    lib.start(
        num_nodes=1, template_file="aerospike_tls.conf", template_content=template
    )
    lib.CLIENT.admin_create_user(
        "asadm-client", "unused-password", ["sys-admin", "read-write"]
    )
    server = lib.NODES[0]
    server.reload()
    return server


def write_ssh_keys():
    """Writes an OpenSSH private key per SSH_KEYS name to WORK and returns their
    public keys."""
    os.makedirs(WORK, exist_ok=True)
    public_keys = []
    for name, key in SSH_KEYS.items():
        private_key = key()
        with open(os.path.join(WORK, name), "wb") as f:
            f.write(
                private_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.OpenSSH,
                    serialization.NoEncryption(),
                )
            )
        public_keys.append(
            private_key.public_key()
            .public_bytes(
                serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
            )
            .decode()
        )
    return public_keys


def start_sshd(server, public_keys):
    script = (
        "set -e; apt-get update -qq; "
        "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "
        "openssh-server >/dev/null; "
        "mkdir -p /run/sshd /root/.ssh; chmod 700 /root/.ssh; "
        "printf '%%s\\n' %s > /root/.ssh/authorized_keys; "
        "chmod 600 /root/.ssh/authorized_keys; "
        "/usr/sbin/sshd -E %s -o LogLevel=DEBUG1"
        % (" ".join("'%s'" % k for k in public_keys), SSHD_LOG)
    )
    result = server.exec_run(["sh", "-c", script])
    if result.exit_code != 0:
        raise Exception("starting sshd failed: %s" % result.output.decode())


def sshd_log(server):
    return server.exec_run(["cat", SSHD_LOG]).output.decode().splitlines()


def negotiated(log_lines, prefix):
    """What sshd logged after `prefix` for each SSH session, e.g. "kex: algorithm: "."""
    return [line.split(prefix, 1)[1].split()[0] for line in log_lines if prefix in line]


def sys_stat_nodenames(ascinfo):
    """Every uname nodename under a sys_stat section of a collectinfo ascinfo.json."""
    found = []

    def walk(value, keys):
        if isinstance(value, dict):
            for key, child in value.items():
                walk(child, keys + [key])
        elif "sys_stat" in keys and keys[-2:] == ["uname", "nodename"]:
            found.append(value)

    walk(ascinfo, [])
    return found


class TestFIPS(unittest.TestCase):
    """asadm from the working tree on a RHEL 9 host whose OpenSSL is in FIPS mode."""

    @classmethod
    def setUpClass(cls):
        build_client_image()
        cls.server = start_pki_tls_server()
        cls.server_ip = cls.server.attrs["NetworkSettings"]["Networks"]["bridge"][
            "IPAddress"
        ]
        cls.server_hostname = cls.server.attrs["Config"]["Hostname"]
        start_sshd(cls.server, write_ssh_keys())
        cls.start_client()

        cls.tls = (
            "-h {ip}:localhost:{port} --tls-enable --tls-cafile {certs}/ca.pem "
            "--tls-certfile {certs}/client.pem --tls-keyfile {certs}/client.key"
        ).format(ip=cls.server_ip, port=lib.TLS_PORT, certs=CLIENT_CERTS)
        cls.password_login = cls.tls + " -Uadmin -Padmin"
        cls.pki_login = cls.tls + " --auth PKI"

    @classmethod
    def tearDownClass(cls):
        remove_client()
        lib.stop()
        lib.cleanup_tls_certs()

    @classmethod
    def start_client(cls):
        remove_client()
        cls.client = lib.DOCKER_CLIENT.containers.run(
            CLIENT_IMAGE,
            command="sleep infinity",
            name=CLIENT_NAME,
            detach=True,
            network="bridge",
            volumes={REPO_ROOT: {"bind": "/asadm", "mode": "ro"}},
        )
        cp = cls._run(
            "sh -c 'mkdir -p /root/.ssh && ssh-keyscan -q %s > /root/.ssh/known_hosts'"
            % cls.server_ip,
            fips=False,
        )
        if cp.returncode != 0:
            raise Exception("ssh-keyscan failed: %s" % cp.stderr)

    @classmethod
    def _run(cls, cmd, fips=True):
        result = cls.client.exec_run(
            ["sh", "-c", cmd], environment=FIPS_ENV if fips else {}, demux=True
        )
        stdout, stderr = result.output
        return util.CompletedProcess(
            subprocess.CompletedProcess(
                cmd, result.exit_code, stdout or b"", stderr or b""
            )
        )

    def test_forced_fips_mode_is_enforced(self):
        """Guards the other tests: the host OpenSSL refuses MD5 and serves SHA-256."""
        self.assertEqual(self._run("openssl sha256 /dev/null").returncode, 0)
        self.assertNotEqual(self._run("openssl md5 /dev/null").returncode, 0)

    def test_tls_connection(self):
        cp = self._run("asadm %s -e 'info network'" % self.password_login)

        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("Network Information", cp.stdout)

    def test_pki_login(self):
        cp = self._run("asadm %s -e 'info network'" % self.pki_login)

        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("Network Information", cp.stdout)

    def test_asinfo_pki_login(self):
        cp = self._run("asinfo %s -v build" % self.pki_login)

        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertRegex(cp.stdout, r"^\d+\.\d+")

    def test_tls_refuses_a_cipher_fips_does_not_approve(self):
        cp = self._run(
            "asadm %s --tls-protocols TLSv1.2 "
            "--tls-cipher-suite ECDHE-RSA-CHACHA20-POLY1305 -e 'info network'"
            % self.password_login
        )

        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("no cipher match", cp.stdout + cp.stderr)

    def test_asinfo_over_tls(self):
        cp = self._run("asinfo %s -v build" % self.password_login)

        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertRegex(cp.stdout, r"^\d+\.\d+")

    def collectinfo_over_ssh(self, key_name):
        """Runs collectinfo with SSH as root using WORK/<key_name>; returns the
        completed process and the bundle's ascinfo.json."""
        prefix = "asadm_fips_%s_" % key_name
        cp = self._run(
            "cd /tmp && asadm %s -e 'collectinfo --enable-ssh --ssh-user root "
            "--ssh-key %s/%s --output-prefix %s'"
            % (self.password_login, CLIENT_WORK, key_name, prefix)
        )
        archive, _ = self.client.get_archive(
            util.get_collectinfo_path(cp, "/tmp/" + prefix)
        )
        with tarfile.open(fileobj=io.BytesIO(b"".join(archive))) as outer:
            bundle = outer.extractfile(outer.getmembers()[0]).read()
        with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:gz") as tf:
            ascinfo = next(
                json.load(tf.extractfile(m))
                for m in tf.getmembers()
                if m.name.endswith("_ascinfo.json")
            )
        return cp, ascinfo

    def test_collectinfo_collects_system_statistics_over_ssh(self):
        for key_name in ("id_rsa", "id_ecdsa"):
            with self.subTest(key=key_name):
                logged_before = len(sshd_log(self.server))
                cp, ascinfo = self.collectinfo_over_ssh(key_name)

                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertEqual([self.server_hostname], sys_stat_nodenames(ascinfo))
                sessions = sshd_log(self.server)[logged_before:]
                ciphers = negotiated(sessions, "kex: client->server cipher: ")
                key_exchanges = negotiated(sessions, "kex: algorithm: ")
                self.assertTrue(ciphers, "sshd logged no SSH session")
                self.assertTrue(all(c.startswith("aes") for c in ciphers), ciphers)
                self.assertFalse(
                    any("25519" in k for k in key_exchanges), key_exchanges
                )

    def test_collectinfo_with_an_ed25519_key_omits_system_statistics(self):
        """The host's FIPS provider offers no Ed25519, so collectinfo still
        writes the bundle, without the node's system statistics, and exits 2."""
        cp, ascinfo = self.collectinfo_over_ssh("id_ed25519")

        self.assertEqual(cp.returncode, 2, cp.stdout + cp.stderr)
        self.assertIn("Invalid EdDSA private key", cp.stdout + cp.stderr)
        self.assertEqual([], sys_stat_nodenames(ascinfo))

    def test_log_analyzer_hashes_log_names_and_lines(self):
        logs = os.path.join(WORK, "logs")
        os.makedirs(logs, exist_ok=True)
        with open(os.path.join(logs, "aerospike.log"), "w") as f:
            f.write(
                "Nov 16 2026 08:00:00 GMT: INFO (info): (ticker.c:160) cluster-size 1\n"
                "Nov 16 2026 08:00:01 GMT: INFO (info): (ticker.c:160) cluster-size 1\n"
            )

        cp = self._run("asadm -l -f %s/logs -e 'grep -s cluster-size -u'" % CLIENT_WORK)

        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(1, cp.stdout.count("cluster-size 1"), cp.stdout)
