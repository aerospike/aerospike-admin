# Copyright 2025 Aerospike, Inc.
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

import os
import re
import socket
import time
import unittest

from test.e2e import util as test_util, lib


def run_asinfo(ca, extra_args: str) -> test_util.CompletedProcess:
    return test_util.run_asinfo(
        f"-h {lib.SERVER_IP} -p {lib.TLS_PORT} -t localhost --tls-enable"
        f" --tls-cafile {ca} -U admin -P admin {extra_args} -v build"
    )


def tls_template(protocols):
    with open(lib.absolute_path("aerospike_tls.conf")) as f:
        template = f.read()

    ca_file = "ca-file ${certs_directory}/ca.pem\n"

    if template.count(ca_file) != 1:
        raise AssertionError("aerospike_tls.conf no longer has one tls ca-file")

    return template.replace(ca_file, ca_file + "\t\tprotocols %s\n" % protocols)


class TestTLS(unittest.TestCase):
    """
    End-to-end tests for asadm TLS functionality exercising the ssl_context.py
    code paths against a real TLS-enabled Aerospike Enterprise cluster. The
    node's tls block allows only TLSv1.2.
    """

    @classmethod
    def setUpClass(cls):
        lib.start(
            num_nodes=1,
            template_file="aerospike_tls.conf",
            template_content=tls_template("TLSv1.2"),
        )
        cls.host = f"{lib.SERVER_IP}:{lib.TLS_PORT}"
        cls.certs = lib.CERTS_DIR
        cls.ca = os.path.join(cls.certs, "ca.pem")

    @classmethod
    def tearDownClass(cls):
        lib.stop()
        lib.cleanup_tls_certs()

    def _run(self, extra_args: str) -> test_util.CompletedProcess:
        base = (
            f"-h {self.host} --tls-enable --tls-name localhost "
            f"--tls-cafile {self.ca}"
        )
        return test_util.run_asadm(
            f"{base} {extra_args} -Uadmin -Padmin -e 'info network'",
            strip_header=False,
        )

    # ── Happy-path tests ─────────────────────────────────────────────────

    def test_basic_tls_connection(self):
        """_create_ssl_context, _parse_protocols, _verify_cb, _match_tlsname"""
        cp = self._run("")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("Network Information", cp.stdout)

    def test_mutual_tls(self):
        """certfile + keyfile loading path"""
        cp = self._run(
            f"--tls-certfile {self.certs}/client.pem "
            f"--tls-keyfile {self.certs}/client.key"
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("Network Information", cp.stdout)

    def test_encrypted_keyfile_password(self):
        """_read_keyfile_password, load_pem_private_key with password"""
        cp = self._run(
            f"--tls-certfile {self.certs}/client.pem "
            f"--tls-keyfile {self.certs}/client_enc.key "
            f"--tls-keyfile-password testpass"
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("Network Information", cp.stdout)

    def test_encrypted_keyfile_password_from_env(self):
        """_read_keyfile_password env: prefix"""
        os.environ["TLS_KEY_PASS"] = "testpass"
        try:
            cp = self._run(
                f"--tls-certfile {self.certs}/client.pem "
                f"--tls-keyfile {self.certs}/client_enc.key "
                f'--tls-keyfile-password "env:TLS_KEY_PASS"'
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertIn("Network Information", cp.stdout)
        finally:
            del os.environ["TLS_KEY_PASS"]

    def test_encrypted_keyfile_password_from_file(self):
        """_read_keyfile_password file: prefix"""
        keypass_file = os.path.join(self.certs, "keypass.txt")
        cp = self._run(
            f"--tls-certfile {self.certs}/client.pem "
            f"--tls-keyfile {self.certs}/client_enc.key "
            f"--tls-keyfile-password file:{keypass_file}"
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("Network Information", cp.stdout)

    def test_password_from_env(self):
        """--password env: prefix resolves before login"""
        os.environ["ASADM_E2E_PASS"] = "admin"
        try:
            cp = test_util.run_asadm(
                f"-h {self.host} --tls-enable --tls-name localhost "
                f"--tls-cafile {self.ca} -Uadmin -P env:ASADM_E2E_PASS "
                f"-e 'info network'",
                strip_header=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertIn("Network Information", cp.stdout)
        finally:
            del os.environ["ASADM_E2E_PASS"]

    def test_tls_protocol_tlsv12(self):
        """_parse_protocols with explicit TLSv1.2"""
        cp = self._run('--tls-protocols "TLSv1.2"')
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("Network Information", cp.stdout)

    def test_tls_cipher_suite(self):
        """ctx.set_cipher_list with a valid cipher"""
        cp = self._run('--tls-cipher-suite "AES256-SHA256"')
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("Network Information", cp.stdout)

    def test_asinfo_default_reaches_a_node_that_allows_only_tls_1_2(self):
        """TOOLS-4721"""
        cp = run_asinfo(self.ca, "")

        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn(lib.server_build(), cp.stdout)

    def test_tls_protocols_in_the_server_form(self):
        """TOOLS-4721: commas and any case, as the server's protocols takes."""
        for protocols in ("TLSv1.2,+TLSv1.3", "tlsv1.2", "all"):
            with self.subTest(protocols=protocols):
                cp = self._run(f'--tls-protocols "{protocols}"')

                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertIn("Network Information", cp.stdout)

    def test_tlsv1_3_is_refused_by_a_node_that_allows_only_tls_1_2(self):
        """TOOLS-4721"""
        cp = self._run("--tls-protocols TLSv1.3")

        self.assertNotIn("Network Information", cp.stdout)
        self.assertIn(
            f"WARNING: {self.host} is Offline: TLS handshake failed: ", cp.stderr
        )
        self.assertIn("protocol version", cp.stderr)

        cp = run_asinfo(self.ca, "--tls-protocols TLSv1.3")

        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertIn("TLS handshake failed: ", cp.stderr)
        self.assertIn("protocol version", cp.stderr)

    def test_tlsv1_3_above_a_gap_is_refused(self):
        """TOOLS-4721: as the server refuses it."""
        cp = self._run('--tls-protocols "TLSv1.1 TLSv1.3"')

        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertIn(
            "ERROR: SSLContext creation Exception: tls-protocols 'TLSv1.1 TLSv1.3'"
            " allows TLSv1.3 and an older version but not TLSv1.2 between them -"
            " add TLSv1.2 or remove the older version",
            cp.stderr,
        )

    # ── Negative tests ───────────────────────────────────────────────────

    def test_sslv2_rejected(self):
        """_parse_protocols rejects SSLv2 (RFC 6176)"""
        cp = self._run('--tls-protocols "SSLv2"')
        self.assertNotEqual(cp.returncode, 0, "Should have exited non-zero for SSLv2")
        self.assertNotIn(
            "Network Information",
            cp.stdout,
            "Should have failed – SSLv2 is not supported",
        )

    def test_wrong_keyfile_password(self):
        """load_pem_private_key rejects wrong password for encrypted key"""
        cp = self._run(
            f"--tls-certfile {self.certs}/client.pem "
            f"--tls-keyfile {self.certs}/client_enc.key "
            f"--tls-keyfile-password wrongpass"
        )
        self.assertNotEqual(
            cp.returncode, 0, "Should have exited non-zero for wrong password"
        )
        self.assertNotIn(
            "Network Information",
            cp.stdout,
            "Should have failed with wrong keyfile password",
        )

    def test_tls_name_mismatch(self):
        """_match_tlsname should reject when tls-name doesn't match cert"""
        cp = test_util.run_asadm(
            f"-h {self.host} --tls-enable --tls-name wrong_name "
            f"--tls-cafile {self.ca} -Uadmin -Padmin -e 'info network'",
            strip_header=False,
        )
        self.assertNotEqual(
            cp.returncode, 0, "Should have exited non-zero for TLS name mismatch"
        )
        self.assertNotIn(
            "Network Information",
            cp.stdout,
            "Should have failed due to TLS name mismatch",
        )

    def test_tls_name_mismatch_is_reported_with_why(self):
        """TOOLS-4644"""
        cp = test_util.run_asadm(
            f"-h {self.host} --tls-enable --tls-name wrong_name "
            f"--tls-cafile {self.ca} -Uadmin -Padmin -e 'info network'",
            strip_header=False,
        )

        self.assertIn(
            f"WARNING: {self.host} is Offline: TLS handshake failed: "
            "Wrong tls_name 'wrong_name'",
            cp.stderr,
        )

    def test_wrong_ca_is_reported_with_why(self):
        """TOOLS-4644"""
        wrong_ca = os.path.join(self.certs, "wrong_ca.pem")
        cp = test_util.run_asadm(
            f"-h {self.host} --tls-enable --tls-name localhost "
            f"--tls-cafile {wrong_ca} -Uadmin -Padmin -e 'info network'",
            strip_header=False,
        )

        self.assertRegex(
            cp.stderr,
            rf"WARNING: {re.escape(self.host)} is Offline: TLS handshake failed: \S",
        )

    def test_frozen_node_is_reported_with_why(self):
        """TOOLS-4644: the node accepts connections but never answers."""
        node = lib.NODES[0]
        node.pause()

        try:
            cp = self._run("--timeout 1")
        finally:
            node.unpause()

        self.assertIn(
            f"WARNING: {self.host} is Offline: TLS handshake timed out after 1s",
            cp.stderr,
        )

    def test_tls_to_the_clear_port_is_reported_with_why(self):
        """TOOLS-4644"""
        clear = f"{lib.SERVER_IP}:{lib.PORT}"
        cp = test_util.run_asadm(
            f"-h {clear} --tls-enable --tls-name localhost --tls-cafile {self.ca}"
            " -Uadmin -Padmin --timeout 1 -e 'info network'",
            strip_header=False,
        )

        self.assertRegex(
            cp.stderr,
            rf"WARNING: {re.escape(clear)} is Offline: TLS handshake failed: \S",
        )

    def test_clear_connection_to_the_tls_port_is_reported_with_why(self):
        """TOOLS-4644"""
        cp = test_util.run_asadm(
            f"-h {self.host} -Uadmin -Padmin --timeout 1 -e 'info network'",
            strip_header=False,
        )

        self.assertRegex(cp.stderr, rf"WARNING: {re.escape(self.host)} is Offline: \S")

    def test_wrong_ca(self):
        """Handshake fails when CA didn't sign the server cert"""
        wrong_ca = os.path.join(self.certs, "wrong_ca.pem")
        cp = test_util.run_asadm(
            f"-h {self.host} --tls-enable --tls-name localhost "
            f"--tls-cafile {wrong_ca} -Uadmin -Padmin -e 'info network'",
            strip_header=False,
        )
        self.assertNotEqual(
            cp.returncode, 0, "Should have exited non-zero for wrong CA"
        )
        self.assertNotIn(
            "Network Information",
            cp.stdout,
            "Should have failed due to wrong CA",
        )

    def test_crl_revoked_cert(self):
        """_parse_crl_cert, _cert_crl_check – server cert is in CRL"""
        crl_dir = os.path.join(self.certs, "crl_dir")
        cp = test_util.run_asadm(
            f"-h {self.host} --tls-enable --tls-name localhost "
            f"--tls-cafile {self.ca} --tls-capath {crl_dir} "
            f"--tls-crl-check -Uadmin -Padmin -e 'info network'",
            strip_header=False,
        )
        self.assertNotEqual(
            cp.returncode, 0, "Should have exited non-zero for revoked cert"
        )
        self.assertNotIn(
            "Network Information",
            cp.stdout,
            "Should have failed – server cert is revoked in CRL",
        )

    def test_crl_check_all(self):
        """_verify_cb CRL check at all depths via --tls-crl-check-all"""
        crl_dir = os.path.join(self.certs, "crl_dir")
        cp = test_util.run_asadm(
            f"-h {self.host} --tls-enable --tls-name localhost "
            f"--tls-cafile {self.ca} --tls-capath {crl_dir} "
            f"--tls-crl-check-all -Uadmin -Padmin -e 'info network'",
            strip_header=False,
        )
        self.assertNotEqual(
            cp.returncode, 0, "Should have exited non-zero for crl-check-all"
        )
        self.assertNotIn(
            "Network Information",
            cp.stdout,
            "Should have failed – server cert is revoked (crl-check-all)",
        )

    def test_asinfo_mode_frozen_node_honors_timeout(self):
        """TOOLS-4655: --timeout bounds the TLS handshake too."""
        node = lib.NODES[0]
        node.pause()

        try:
            start = time.monotonic()
            cp = test_util.run_asadm(
                f"-h {self.host} --tls-enable --tls-name localhost "
                f"--tls-cafile {self.ca} -Uadmin -Padmin --asinfo-mode --timeout 1"
                " -e build",
                strip_header=False,
            )
            elapsed = time.monotonic() - start
        finally:
            node.unpause()

        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertEqual(cp.stdout, "")
        self.assertEqual(
            cp.stderr.splitlines(),
            [
                "ERROR: Not able to connect any cluster with"
                f" ('{lib.SERVER_IP}', {lib.TLS_PORT}, 'localhost'):"
                " TLS handshake timed out after 1s"
            ],
        )
        self.assertLess(elapsed, 4.5)

    def test_asinfo_mode_clear_client_on_the_tls_port(self):
        """TOOLS-4655: the server drops the clear connection, which is one error
        line."""
        cp = test_util.run_asadm(
            f"-h {self.host} -Uadmin -Padmin --asinfo-mode --timeout 1 -e build",
            strip_header=False,
        )

        lines = cp.stderr.splitlines()
        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertEqual(len(lines), 1, cp.stderr)
        self.assertTrue(
            lines[0].startswith(
                "ERROR: Not able to login and authenticate any cluster with"
                f" ('{lib.SERVER_IP}', {lib.TLS_PORT}, None): "
            ),
            cp.stderr,
        )

    def test_asinfo_mode_clear_info_on_the_tls_port(self):
        """TOOLS-4655: without a user the info call is the first read, and the
        server drops it. The reason depends on whether it closes or resets."""
        cp = test_util.run_asadm(
            f"-h {self.host} --asinfo-mode --timeout 1 -e build",
            strip_header=False,
        )

        lines = cp.stderr.splitlines()
        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertEqual(cp.stdout, "")
        self.assertEqual(len(lines), 1, cp.stderr)
        self.assertTrue(
            lines[0].startswith(
                "ERROR: Not able to get info from"
                f" ('{lib.SERVER_IP}', {lib.TLS_PORT}, None): Error: "
            ),
            cp.stderr,
        )
        self.assertNotIn("unpack_from", lines[0])

    def test_asinfo_mode_bracketed_ipv6_with_and_without_a_port(self):
        """TOOLS-4655: an IPv6 address goes in brackets, as in the C tools."""
        try:
            socket.create_connection(("::1", lib.TLS_PORT), 1).close()
        except OSError as e:
            self.skipTest(f"::1 is not reachable: {e}")

        for host in (
            f"[::1] -p {lib.TLS_PORT} -t localhost",
            f"[::1]:localhost:{lib.TLS_PORT}",
        ):
            with self.subTest(host=host):
                cp = test_util.run_asadm(
                    f"-h {host} --tls-enable --tls-cafile {self.ca}"
                    " -Uadmin -Padmin --asinfo-mode -e build",
                    strip_header=False,
                )

                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertIn(lib.server_build(), cp.stdout)
                self.assertEqual(cp.stderr, "")


class TestTLS13(unittest.TestCase):
    """TOOLS-4721: R18 of the TLS 1.3 product specification. The node's tls block
    allows only TLSv1.3."""

    @classmethod
    def setUpClass(cls):
        lib.start(
            num_nodes=1,
            docker_tag=lib.SERVER_8_2_1_TAG,
            template_file="aerospike_tls.conf",
            template_content=tls_template("TLSv1.3"),
        )
        cls.host = f"{lib.SERVER_IP}:{lib.TLS_PORT}"
        cls.ca = os.path.join(lib.CERTS_DIR, "ca.pem")
        cls.build = lib.server_build()

    @classmethod
    def tearDownClass(cls):
        lib.stop()
        lib.cleanup_tls_certs()

    def _run(self, extra_args: str) -> test_util.CompletedProcess:
        return test_util.run_asadm(
            f"-h {self.host} --tls-enable --tls-name localhost --tls-cafile {self.ca}"
            f" {extra_args} -Uadmin -Padmin -e 'info network'",
            strip_header=False,
        )

    def test_connects_over_tls_1_3(self):
        for args in (
            "",
            "--tls-protocols TLSv1.3",
            "--tls-protocols all",
            '--tls-protocols "TLSv1.2,+TLSv1.3"',
        ):
            with self.subTest(args=args):
                cp = self._run(args)

                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertIn("Network Information", cp.stdout)

                cp = run_asinfo(self.ca, args)

                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertIn(self.build, cp.stdout)

    def test_tlsv1_2_is_refused(self):
        cp = self._run("--tls-protocols TLSv1.2")

        self.assertNotIn("Network Information", cp.stdout)
        self.assertIn(
            f"WARNING: {self.host} is Offline: TLS handshake failed: ", cp.stderr
        )
        self.assertIn("protocol version", cp.stderr)

        cp = run_asinfo(self.ca, "--tls-protocols TLSv1.2")

        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertIn("TLS handshake failed: ", cp.stderr)
        self.assertIn("protocol version", cp.stderr)


class TestPKI(unittest.TestCase):
    """The server requires a client certificate, and PKI logs in as the user its
    common name (asadm-client) names."""

    @classmethod
    def setUpClass(cls):
        with open(lib.absolute_path("aerospike_tls.conf")) as f:
            template = f.read().replace(
                "tls-authenticate-client false", "tls-authenticate-client any"
            )

        lib.start(
            num_nodes=1,
            template_file="aerospike_tls.conf",
            template_content=template,
        )
        lib.CLIENT.admin_create_user(
            "asadm-client", "unused-password", ["sys-admin", "read-write"]
        )
        cls.build = lib.server_build()
        certs = lib.CERTS_DIR
        cls.tls_args = (
            f"-h {lib.SERVER_IP}:{lib.TLS_PORT} --tls-enable --tls-name localhost "
            f"--tls-cafile {certs}/ca.pem --tls-certfile {certs}/client.pem "
            f"--tls-keyfile {certs}/client.key"
        )

    @classmethod
    def tearDownClass(cls):
        lib.stop()
        lib.cleanup_tls_certs()

    def _run(self, extra_args: str) -> test_util.CompletedProcess:
        return test_util.run_asadm(
            f"{self.tls_args} {extra_args}",
            strip_header=False,
        )

    def test_pki_login(self):
        cp = self._run("--auth PKI -e 'info network'")

        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("Network Information", cp.stdout)

    def test_pki_asinfo_mode(self):
        cp = self._run("--auth PKI --asinfo-mode -e build")

        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn(self.build, cp.stdout)

    def test_password_asinfo_mode(self):
        cp = self._run("-Uadmin -Padmin --asinfo-mode -e build")

        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn(self.build, cp.stdout)


class TestTLS13ClientCertificate(unittest.TestCase):
    """TOOLS-4721: over TLS 1.3 the server refuses a missing client certificate
    with an alert on the first read, after the handshake."""

    @classmethod
    def setUpClass(cls):
        lib.start(
            num_nodes=1,
            docker_tag=lib.SERVER_8_2_1_TAG,
            template_file="aerospike_tls.conf",
            template_content=tls_template("TLSv1.3").replace(
                "tls-authenticate-client false", "tls-authenticate-client any"
            ),
        )
        cls.host = f"{lib.SERVER_IP}:{lib.TLS_PORT}"
        cls.ca = os.path.join(lib.CERTS_DIR, "ca.pem")

    @classmethod
    def tearDownClass(cls):
        lib.stop()
        lib.cleanup_tls_certs()

    def test_a_missing_client_certificate_is_reported_without_a_traceback(self):
        cp = test_util.run_asadm(
            f"-h {self.host} --tls-enable --tls-name localhost --tls-cafile {self.ca}"
            " -Uadmin -Padmin -e 'info network'",
            strip_header=False,
        )

        self.assertNotIn("Network Information", cp.stdout)
        self.assertRegex(
            cp.stderr,
            rf"WARNING: {re.escape(self.host)} is Offline: .*tlsv13 alert certificate"
            " required",
        )
        self.assertNotIn("Fatal read error", cp.stderr)
        self.assertNotIn("Traceback", cp.stderr)


if __name__ == "__main__":
    unittest.main()
