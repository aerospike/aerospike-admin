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

import base64
import io
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from parameterized import parameterized

from lib.live_cluster.client.ssl_context import DEFAULT_PROTOCOLS
from lib.secret_agent.testing import FakeSecretAgent, read_message
from lib.utils import conf
from lib.utils.constants import AuthMode
from lib.utils.password_source import PasswordSourceError
from test.unit.secret_agent import pki

ASADM = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "asadm.py"
)
PW = "s3cr3t-pw"
PW_B64 = base64.b64encode(PW.encode()).decode()
UNSET = "ASADM_TEST_UNSET_PASSWORD_VAR"


def refusal(option, path):
    return (
        "{}: cannot fetch secrets:aql:password: {} could not be loaded (see above);"
        " fix or remove it to fetch secrets".format(option, path)
    )


HELP_INDENT = "\n" + " " * 22
KEYFILE_PASSWORD_HELP = (
    " --tls-keyfile-password=password"
    + HELP_INDENT
    + HELP_INDENT.join(
        [
            "Password to load protected tls-keyfile.",
            "It can be one of the following:",
            "1) Environment variable: 'env:<VAR>', used exactly as set",
            "2) Base64 encoded environment variable: 'env-b64:<VAR>'",
            "3) Base64 encoded string: 'b64:<BASE64>'",
            "4) File: 'file:<PATH>', the first line of the file",
            "5) Aerospike Secret Agent: 'secrets:<resource>:<key>'",
            "6) String: 'PASSWORD'",
            "Prefixes are case-sensitive. A base64 value may be line wrapped,",
            "and one trailing newline is dropped after decoding.",
            "A password that itself begins with 'env:', 'env-b64:', 'b64:',",
            "'file:' or 'secrets:' must be given as 'b64:'.",
            "Surrounding whitespace is trimmed before the form is read. A",
            "password with surrounding whitespace must be given as 'b64:'.",
            "The password is read only when a key file is set. It must be at",
            "most 1024 bytes.",
            "A value fetched with 'secrets:' is used as-is.",
            "Default: none",
            "User will be prompted on command line if --tls-keyfile-password",
            "specified and no password is given. The typed password",
            "accepts the forms above except 'secrets:'.",
        ]
    )
    + "\n"
)
TLS_PROTOCOLS_HELP = (
    " --tls-protocols=TLS_PROTOCOLS"
    + HELP_INDENT
    + HELP_INDENT.join(
        [
            "Set the TLS protocol selection criteria. This format",
            "is the same as Apache's SSLProtocol documented at http",
            "s://httpd.apache.org/docs/current/mod/mod_ssl.html#ssl",
            "protocol . Commas may also separate entries, as in the",
            "server's protocols setting. 'all' means TLSv1 to TLSv1.3.",
            "Default: 'TLSv1.2,+TLSv1.3'",
        ]
    )
    + "\n"
)
TLS_CIPHER_SUITE_HELP = (
    " --tls-cipher-suite=TLS_CIPHER_SUITE"
    + HELP_INDENT
    + HELP_INDENT.join(
        [
            "Set the TLS cipher selection criteria. The format is",
            "the same as Open_sSL's Cipher List Format documented",
            "at https://www.openssl.org/docs/man1.0.1/apps/ciphers.",
            "html",
            "Applies to TLSv1.2 and older. Use --tls-protocols",
            "TLSv1.2 to enforce it.",
        ]
    )
    + "\n"
)
SECRET_AGENT_HELP = "\n".join(
    [
        "[secret-agent]",
        " Aerospike Secret Agent used for 'secrets:<resource>:<key>' passwords.",
        " In a config file, set these in the [secret-agent] section as sa-address,",
        " sa-port, sa-timeout and sa-ca-file.",
        ' --sa-address=HOST    HOST is "<host>[:<port>]" or "[<ipv6>][:<port>]".',
        "                      Secret Agent hostname or IP address.",
        "                      Default: 127.0.0.1:3005",
        " --sa-port=PORT       Secret Agent port, 1 to 65535.",
        "                      Overrides a port in --sa-address.",
        "                      Default: 3005",
        " --sa-timeout=ms      Timeout in milliseconds for Secret Agent requests, an",
        "                      integer from 1 to 2147483647.",
        "                      Default: 1000",
        " --sa-ca-file=path    Path to a CA certificate file. Enables TLS to the Secret",
        "                      Agent and verifies its certificate against this CA. The",
        "                      agent's hostname or IP address must be in the certificate.",
        "                      Default: none",
        "",
    ]
)


class PasswordSourcesTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)

        env = patch.dict(os.environ, {"AS_PASS": PW, "KP": PW})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(UNSET, None)

        stderr = patch("sys.stderr", io.StringIO())
        stderr.start()
        self.addCleanup(stderr.stop)

    def write_file(self, name, content):
        path = os.path.join(self.tmpdir.name, name)
        with open(path, "w") as f:
            f.write(content)
        return path

    def load(self, *argv, config=None):
        if config is None:
            argv = ("--no-config-file",) + argv
        else:
            argv = (
                "--only-config-file",
                self.write_file("astools.conf", config),
            ) + argv

        with patch("sys.argv", ["asadm", *argv]):
            args, _ = conf.loadconfig(conf.get_cli_args())

        conf.resolve_password_sources(args)
        return args


class ResolvePasswordSourcesTest(PasswordSourcesTestCase):
    def test_password_env_space_separated(self):
        args = self.load("-U", "admin", "-P", "env:AS_PASS")
        self.assertEqual(args.password, PW)

    def test_password_attached_forms(self):
        for argv in (
            ("-U", "admin", "-Pb64:" + PW_B64),
            ("-U", "admin", "--password=b64:" + PW_B64),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(self.load(*argv).password, PW)

    def test_password_file(self):
        path = self.write_file("pw", PW + "\n")
        args = self.load("-U", "admin", "--password", "file:" + path)
        self.assertEqual(args.password, PW)

    def test_password_literal(self):
        args = self.load("-U", "admin", "-P", "pa:ss")
        self.assertEqual(args.password, "pa:ss")

    def test_password_is_not_stripped(self):
        args = self.load("-U", "admin", "-P", " env:AS_PASS ")
        self.assertEqual(args.password, " env:AS_PASS ")

    def test_password_from_config_file(self):
        args = self.load(config='[cluster]\nuser = "admin"\npassword = "env:AS_PASS"\n')
        self.assertEqual(args.password, PW)

    def test_password_from_config_instance(self):
        args = self.load(
            "--instance",
            "a",
            config='[cluster_a]\nuser = "admin"\npassword = "b64:{}"\n'.format(PW_B64),
        )
        self.assertEqual(args.password, PW)

    def test_password_resolved_after_merge(self):
        args = self.load(
            "-P",
            "env:AS_PASS",
            config='[cluster]\nuser = "admin"\npassword = "env:{}"\n'.format(UNSET),
        )
        self.assertEqual(args.password, PW)

    def test_bare_password_left_for_prompt(self):
        args = self.load("-U", "admin", "-P")
        self.assertEqual(args.password, conf.DEFAULTPASSWORD)

    def test_missing_password_left_for_prompt(self):
        args = self.load("-U", "admin")
        self.assertEqual(args.password, conf.DEFAULTPASSWORD)

    def test_password_not_resolved_without_user(self):
        with self.assertLogs(conf.logger, "WARNING"):
            args = self.load("-P", "env:" + UNSET)

        self.assertEqual(args.password, "env:" + UNSET)

    def test_password_error(self):
        with self.assertRaises(PasswordSourceError) as cm:
            self.load("-U", "admin", "-P", "env:" + UNSET)

        self.assertEqual(
            str(cm.exception),
            "--password: environment variable {} is not set or empty".format(UNSET),
        )

    def test_password_from_source_limited_to_63_bytes(self):
        with patch.dict(os.environ, {"AS_LONG": "x" * 64}):
            with self.assertRaises(PasswordSourceError) as cm:
                self.load("-U", "admin", "-P", "env:AS_LONG")

        self.assertEqual(
            str(cm.exception),
            "--password: value from environment variable AS_LONG is longer than 63 bytes",
        )

    def test_literal_password_limited_to_63_bytes(self):
        args = self.load("-U", "admin", "-P", "x" * 63)
        self.assertEqual(args.password, "x" * 63)

        for password in ("x" * 64, "é" * 32):
            with self.subTest(password=password):
                with self.assertRaises(PasswordSourceError) as cm:
                    self.load("-U", "admin", "-P", password)

                self.assertEqual(
                    str(cm.exception), "--password: password is longer than 63 bytes"
                )

    def test_literal_password_from_config_file_limited_to_63_bytes(self):
        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                config='[cluster]\nuser = "admin"\npassword = "{}"\n'.format("x" * 64)
            )

        self.assertEqual(
            str(cm.exception),
            "password in config file: password is longer than 63 bytes",
        )

    def test_password_error_from_config_file(self):
        with self.assertRaises(PasswordSourceError) as cm:
            self.load(config='[cluster]\nuser = "admin"\npassword = "b64:!!"\n')

        self.assertEqual(
            str(cm.exception), "password in config file: invalid base64 in b64: value"
        )

    def test_password_error_from_config_instance(self):
        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                "--instance",
                "x",
                config=(
                    '[cluster]\nuser = "admin"\npassword = "env:AS_PASS"\n'
                    '[cluster_x]\nuser = "admin"\npassword = "env:{}"\n'.format(UNSET)
                ),
            )

        self.assertEqual(
            str(cm.exception),
            "password in config file: environment variable {} is not set or empty".format(
                UNSET
            ),
        )

    def test_password_label_follows_the_value_used(self):
        config = '[cluster]\nuser = "admin"\npassword = "env:AS_PASS"\n'

        for argv, label in (
            ((), "password in config file"),
            (("-P", "env:AS_PASS"), "--password"),
            (("-P",), "--password"),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(
                    conf.option_label(self.load(*argv, config=config), "password"),
                    label,
                )

        self.assertEqual(
            conf.option_label(self.load("-U", "admin"), "password"), "--password"
        )

    def test_command_line_password_error_overrides_config_file(self):
        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                "-P",
                "file:",
                config='[cluster]\nuser = "admin"\npassword = "env:AS_PASS"\n',
            )

        self.assertEqual(str(cm.exception), "--password: file: requires a path")

    def test_password_with_empty_name(self):
        for value, message in (
            ("env:", "--password: env: requires a variable name"),
            ("env-b64:", "--password: env-b64: requires a variable name"),
            ("file:", "--password: file: requires a path"),
            ("b64:", "--password: password from b64: value is empty"),
        ):
            with self.subTest(value=value):
                with self.assertRaises(PasswordSourceError) as cm:
                    self.load("-U", "admin", "-P", value)

                self.assertEqual(str(cm.exception), message)

    def test_no_user_warns_for_a_source(self):
        for argv, config, label in (
            (("-P", "env:" + UNSET), None, "--password"),
            (("-P", "file:"), None, "--password"),
            ((), '[cluster]\npassword = "b64:!!"\n', "password in config file"),
        ):
            with self.subTest(argv=argv, config=config):
                with self.assertLogs(conf.logger, "WARNING") as logs:
                    self.load(*argv, config=config)

                self.assertEqual(
                    [r.getMessage() for r in logs.records],
                    [label + ": ignored because no user is set"],
                )

    def test_no_user_does_not_warn_for_a_literal(self):
        for argv in (("-P", "x" * 64), ("-P",), ("-P", "ENV:" + UNSET), ()):
            with self.subTest(argv=argv), self.assertNoLogs(conf.logger, "WARNING"):
                self.load(*argv)

    def test_pki_skips_password_resolution(self):
        for argv in (
            ("-U", "admin", "--auth", "pki", "-P", "env:" + UNSET),
            ("-U", "admin", "--auth", "Pki", "-P", "x" * 64),
        ):
            with self.subTest(argv=argv), self.assertNoLogs(conf.logger, "WARNING"):
                self.assertEqual(self.load(*argv).password, argv[-1])

        with self.assertNoLogs(conf.logger, "WARNING"):
            args = self.load(
                config='[cluster]\nauth = "pki"\npassword = "env:{}"\n'.format(UNSET)
            )

        self.assertEqual(args.password, "env:" + UNSET)

    def test_pki_leaves_bare_password_for_prompt(self):
        args = self.load("-U", "admin", "--auth", "PKI", "-P")
        self.assertEqual(args.password, conf.DEFAULTPASSWORD)

    def test_keyfile_password_env(self):
        args = self.load(
            "--tls-enable",
            "--tls-keyfile",
            "/k.pem",
            "--tls-keyfile-password",
            "env:KP",
        )
        self.assertEqual(args.tls_keyfile_password, PW)

    def test_keyfile_password_env_b64_from_config_file(self):
        with patch.dict(os.environ, {"KP_B64": PW_B64}):
            args = self.load(
                config=(
                    "[cluster]\ntls-enable = true\n"
                    'tls-keyfile = "/k.pem"\n'
                    'tls-keyfile-password = "env-b64:KP_B64"\n'
                )
            )
        self.assertEqual(args.tls_keyfile_password, PW)

    def test_keyfile_password_file(self):
        path = self.write_file("kp", PW + "\r\n")
        args = self.load(
            "--tls-enable",
            "--tls-keyfile",
            "/k.pem",
            "--tls-keyfile-password",
            "file:" + path,
        )
        self.assertEqual(args.tls_keyfile_password, PW)

    def test_keyfile_password_file_is_not_stripped(self):
        path = self.write_file("kp", "  " + PW + "  \n\n")
        args = self.load(
            "--tls-enable",
            "--tls-keyfile",
            "/k.pem",
            "--tls-keyfile-password",
            "file:" + path,
        )
        self.assertEqual(args.tls_keyfile_password, "  " + PW + "  ")

    def test_keyfile_password_file_empty_first_line(self):
        path = self.write_file("kp", "\n" + PW + "\n")

        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                "--tls-enable",
                "--tls-keyfile",
                "/k.pem",
                "--tls-keyfile-password",
                "file:" + path,
            )

        self.assertEqual(
            str(cm.exception),
            "--tls-keyfile-password: password from first line of file {} is empty".format(
                path
            ),
        )

    def test_keyfile_password_file_uses_first_line(self):
        path = self.write_file("kp", PW + "\nsecond line\n")
        args = self.load(
            "--tls-enable",
            "--tls-keyfile",
            "/k.pem",
            "--tls-keyfile-password",
            "file:" + path,
        )
        self.assertEqual(args.tls_keyfile_password, PW)

    def test_keyfile_password_limited_to_1024_bytes(self):
        tls = ("--tls-enable", "--tls-keyfile", "/k.pem", "--tls-keyfile-password")
        path = self.write_file("kp", "x" * 1025 + "\n")

        with patch.dict(os.environ, {"KP": "x" * 1024}):
            for value in ("x" * 1024, "env:KP"):
                with self.subTest(value=value[:8]):
                    args = self.load(*tls, value)
                    self.assertEqual(args.tls_keyfile_password, "x" * 1024)

        with patch.dict(os.environ, {"KP": "x" * 1025}):
            for value, message in (
                ("x" * 1025, "password is longer than 1024 bytes"),
                (
                    "env:KP",
                    "value from environment variable KP is longer than 1024 bytes",
                ),
                (
                    "file:" + path,
                    "value from file {} is longer than 1024 bytes".format(path),
                ),
            ):
                with self.subTest(value=value[:8]):
                    with self.assertRaises(PasswordSourceError) as cm:
                        self.load(*tls, value)

                    self.assertEqual(
                        str(cm.exception), "--tls-keyfile-password: " + message
                    )

    def test_keyfile_password_label_follows_the_value_used(self):
        config = (
            "[cluster]\ntls-enable = true\n"
            'tls-keyfile = "/k.pem"\n'
            'tls-keyfile-password = "env:{}"\n'.format(UNSET)
        )

        for argv, label in (
            ((), "tls-keyfile-password in config file"),
            (("--tls-keyfile-password", "env:" + UNSET), "--tls-keyfile-password"),
        ):
            with self.subTest(argv=argv):
                with self.assertRaises(PasswordSourceError) as cm:
                    self.load(*argv, config=config)

                self.assertEqual(
                    str(cm.exception),
                    "{}: environment variable {} is not set or empty".format(
                        label, UNSET
                    ),
                )

    def test_keyfile_password_from_command_line_overrides_config_file(self):
        args = self.load(
            "--tls-keyfile-password",
            "env:KP",
            config=(
                "[cluster]\ntls-enable = true\n"
                'tls-keyfile = "/k.pem"\n'
                'tls-keyfile-password = "env:{}"\n'.format(UNSET)
            ),
        )
        self.assertEqual(args.tls_keyfile_password, PW)

    def test_padded_keyfile_password_from_config_file(self):
        args = self.load(
            config=(
                "[cluster]\ntls-enable = true\n"
                'tls-keyfile = "/k.pem"\n'
                'tls-keyfile-password = " env:KP "\n'
            )
        )
        self.assertEqual(args.tls_keyfile_password, PW)

    def test_bare_keyfile_password_left_for_prompt(self):
        args = self.load(
            "--tls-enable", "--tls-keyfile", "/k.pem", "--tls-keyfile-password"
        )
        self.assertEqual(args.tls_keyfile_password, conf.DEFAULTPASSWORD)

    def test_keyfile_password_not_resolved_when_unused(self):
        for argv in (
            ("--tls-keyfile", "/k.pem", "--tls-keyfile-password", "env:" + UNSET),
            ("--tls-enable", "--tls-keyfile-password", "env:" + UNSET),
        ):
            with self.subTest(argv=argv):
                args = self.load(*argv)
                self.assertEqual(args.tls_keyfile_password, "env:" + UNSET)

    def test_keyfile_password_error(self):
        path = os.path.join(self.tmpdir.name, "missing")

        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                "--tls-enable",
                "--tls-keyfile",
                "/k.pem",
                "--tls-keyfile-password",
                "file:" + path,
            )

        self.assertEqual(
            str(cm.exception),
            "--tls-keyfile-password: cannot read file {}: No such file or directory".format(
                path
            ),
        )


class ResolveSecretsTest(PasswordSourcesTestCase):
    """secrets: values, fetched from a fake Secret Agent."""

    def setUp(self):
        super().setUp()

        self.agent = FakeSecretAgent(
            {
                "aql": {
                    "password": PW_B64,
                    "keypass": PW_B64,
                    "envlike": base64.b64encode(b"env:AS_PASS").decode(),
                }
            }
        ).start()
        self.addCleanup(self.agent.stop)

    def test_password(self):
        args = self.load(
            "-U",
            "admin",
            "-P",
            "secrets:aql:password",
            "--sa-address",
            self.agent.address,
        )
        self.assertEqual(args.password, PW)

    def test_option_order(self):
        args = self.load(
            "--sa-address",
            self.agent.address,
            "-P",
            "secrets:aql:password",
            "-U",
            "admin",
        )
        self.assertEqual(args.password, PW)

    def test_address_and_port(self):
        args = self.load(
            "-U",
            "admin",
            "-P",
            "secrets:aql:password",
            "--sa-address",
            self.agent.host,
            "--sa-port",
            str(self.agent.port),
        )
        self.assertEqual(args.password, PW)

    def test_value_is_not_parsed_again(self):
        args = self.load(
            "-U",
            "admin",
            "-P",
            "secrets:aql:envlike",
            "--sa-address",
            self.agent.address,
        )
        self.assertEqual(args.password, "env:AS_PASS")

    def test_keyfile_password(self):
        args = self.load(
            "--tls-enable",
            "--tls-keyfile",
            "/k.pem",
            "--tls-keyfile-password",
            "secrets:aql:keypass",
            "--sa-address",
            self.agent.address,
        )
        self.assertEqual(args.tls_keyfile_password, PW)

    def test_config_file(self):
        args = self.load(
            config=(
                '[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-address = "{}"\n'.format(self.agent.address)
            )
        )
        self.assertEqual(args.password, PW)

    def test_config_file_port(self):
        args = self.load(
            config=(
                '[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-address = "{}"\nsa-port = {}\n'.format(
                    self.agent.host, self.agent.port
                )
            )
        )
        self.assertEqual(args.password, PW)

    def test_config_file_timeout_in_quotes(self):
        """sa-timeout accepts a quoted number, as sa-port does."""
        args = self.load(
            config=(
                '[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-address = "{}"\nsa-timeout = "1000"\n'.format(
                    self.agent.address
                )
            )
        )
        self.assertEqual(args.password, PW)

    def test_config_file_keys_ignore_case(self):
        """As in the C tools."""
        args = self.load(
            config=(
                '[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nSA-Address = "{}"\nSA-TIMEOUT = 1000\n'.format(
                    self.agent.address
                )
            )
        )
        self.assertEqual(args.password, PW)

    def test_instance_section_keys_ignore_case(self):
        args = self.load(
            "--instance",
            "a",
            config=(
                '[cluster_a]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent_a]\nSA-ADDRESS = "{}"\n'.format(self.agent.address)
            ),
        )
        self.assertEqual(args.password, PW)

    def test_instance_falls_back_to_secret_agent_section(self):
        args = self.load(
            "--instance",
            "a",
            config=(
                '[cluster_a]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-address = "{}"\n'.format(self.agent.address)
            ),
        )
        self.assertEqual(args.password, PW)

    def test_instance_section_replaces_secret_agent_section(self):
        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                "--instance",
                "a",
                config=(
                    '[cluster_a]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                    '[secret-agent]\nsa-address = "{}"\n'
                    '[secret-agent_a]\nsa-address = "127.0.0.1:1"\n'.format(
                        self.agent.address
                    )
                ),
            )

        self.assertIn(
            "connect to 127.0.0.1:1 for secrets:aql:password", str(cm.exception)
        )

    def load_with_user_config(self, user_config, *argv):
        """Loads ~/.aerospike/astools.conf, then the files in argv, as asadm does
        without --only-config-file. The host's /etc/aerospike/astools.conf is
        left out."""
        home = os.path.join(self.tmpdir.name, "home") + "/"
        os.makedirs(home)

        with open(home + "astools.conf", "w") as f:
            f.write(user_config)

        loadfile = conf._loadfile

        def without_system_file(fname, *args):
            if fname == "/etc/aerospike/astools.conf":
                return {}

            return loadfile(fname, *args)

        with patch("lib.utils.conf.ADMIN_HOME", home), patch(
            "lib.utils.conf._loadfile", without_system_file
        ), patch("sys.argv", ["asadm", *argv]):
            args, _ = conf.loadconfig(conf.get_cli_args())

        conf.resolve_password_sources(args)
        return args

    def test_later_config_file_address_port_beats_earlier_port(self):
        """Each file is applied in turn, as in the C tools: within one file an
        explicit sa-port wins, and a later file's sa-address port wins."""
        args = self.load_with_user_config(
            '[secret-agent]\nsa-port = "1"\n',
            "--config-file",
            self.write_file(
                "later.conf",
                '[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-address = "{}"\n'.format(self.agent.address),
            ),
        )
        self.assertEqual(args.password, PW)

    def test_earlier_instance_section_does_not_hide_a_later_file(self):
        args = self.load_with_user_config(
            '[secret-agent_e]\nsa-port = "1"\n',
            "--instance",
            "e",
            "--config-file",
            self.write_file(
                "later.conf",
                '[cluster_e]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-address = "{}"\n'.format(self.agent.address),
            ),
        )
        self.assertEqual(args.password, PW)

    def test_instance_section_in_a_default_file(self):
        args = self.load_with_user_config(
            '[cluster_e]\nuser = "admin"\npassword = "secrets:aql:password"\n'
            '[secret-agent]\nsa-address = "127.0.0.1:1"\n'
            '[secret-agent_e]\nsa-address = "{}"\n'.format(self.agent.address),
            "--instance",
            "e",
        )
        self.assertEqual(args.password, PW)

    def test_empty_instance_reads_its_own_sections(self):
        args = self.load(
            "--instance",
            "",
            config=(
                '[cluster_]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-address = "127.0.0.1:1"\n'
                '[secret-agent_]\nsa-address = "{}"\n'.format(self.agent.address)
            ),
        )
        self.assertEqual(args.password, PW)

    def test_timeout_reaches_the_agent_request(self):
        release = threading.Event()

        def never_answer(sock):
            read_message(sock)
            release.wait(5)

        agent = FakeSecretAgent(handler=never_answer).start()
        self.addCleanup(agent.stop)
        self.addCleanup(release.set)
        start = time.monotonic()

        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                "-U",
                "admin",
                "-P",
                "secrets:aql:password",
                "--sa-address",
                agent.address,
                "--sa-timeout",
                "200",
            )

        self.assertLess(time.monotonic() - start, 1)
        self.assertTrue(str(cm.exception).endswith(": timed out"), str(cm.exception))

    @parameterized.expand(
        [("file", 'file = "~/agent.conf"'), ("directory", 'directory = "~/conf.d"')]
    )
    def test_include_path_starts_from_the_home_directory(self, _, include):
        home = os.path.join(self.tmpdir.name, "home")
        os.makedirs(os.path.join(home, "conf.d"))

        for name in ("agent.conf", os.path.join("conf.d", "agent.conf")):
            with open(os.path.join(home, name), "w") as f:
                f.write(
                    '[secret-agent]\nsa-address = "{}"\n'.format(self.agent.address)
                )

        with patch.dict(os.environ, {"HOME": home}):
            args = self.load(
                config='[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                "[include]\n" + include + "\n"
            )

        self.assertEqual(args.password, PW)

    def test_bad_include_value_keeps_the_files_section(self):
        path = self.write_file(
            "astools.conf",
            '[secret-agent]\nsa-port = 0\n[include]\nfile = ["/x.conf"]\n',
        )

        with patch("lib.utils.conf.logger"):
            args = self.load_config_file(path)

        self.assertEqual(
            args.sagent_config_errors,
            [
                'Config file error: {} invalid value "0" for sa-port in the'
                " [secret-agent] config section, expected an integer from 1 to"
                " 65535".format(path)
            ],
        )
        self.assertEqual(args.secret_agent_unparsed_files, [path])

    def test_refusal_names_the_first_file_that_could_not_be_loaded(self):
        first = self.write_file("first.conf", "[cluster\n")
        directory = os.path.join(self.tmpdir.name, "conf.d")
        os.mkdir(directory)

        with open(os.path.join(directory, "second.conf"), "w") as f:
            f.write("[cluster\n")

        path = self.write_file(
            "astools.conf",
            '[include]\nfile = "{}"\ndirectory = "{}"\n'.format(first, directory),
        )
        self.assert_parse_error_refuses_secrets(
            path, first, "error", "Config file parse error: " + first
        )

    def test_bare_reference_names_the_empty_key(self):
        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                "-U", "admin", "-P", "secrets:", "--sa-address", self.agent.address
            )

        self.assertEqual(
            str(cm.exception), "--password: secret reference secrets: has an empty key"
        )

    @unittest.skipIf(os.geteuid() == 0, "root ignores file permissions")
    def test_config_file_without_search_permission_is_read_as_missing(self):
        directory = os.path.join(self.tmpdir.name, "conf")
        os.mkdir(directory)
        path = os.path.join(directory, "astools.conf")

        with open(path, "w") as f:
            f.write('[secret-agent]\nsa-ca-file = "/ca.pem"\n')

        os.chmod(directory, 0o400)
        self.addCleanup(os.chmod, directory, 0o700)

        with patch("lib.utils.conf.logger") as logger:
            args = self.load_with_user_config(
                "",
                "-U",
                "admin",
                "-P",
                "secrets:aql:password",
                "--sa-address",
                self.agent.address,
                "--config-file",
                path,
            )

        self.assertEqual(args.password, PW)
        self.assertIn(
            "'Config file read error : %s %s', '{}', 'Permission denied'".format(path),
            str(logger.warning.call_args_list),
        )

    def test_include_applies_after_the_file_that_includes_it(self):
        include = self.write_file(
            "include.conf",
            '[secret-agent]\nsa-address = "{}"\n'.format(self.agent.address),
        )
        args = self.load(
            config=(
                '[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-port = "1"\n'
                '[include]\nfile = "{}"\n'.format(include)
            )
        )
        self.assertEqual(args.password, PW)

    def test_include_cafile_beats_the_including_files_ca_file(self):
        include = self.write_file(
            "include.conf", '[secret-agent]\nsa-cafile = "/nonexistent/include.pem"\n'
        )

        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                config=(
                    '[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                    '[secret-agent]\nsa-ca-file = "/nonexistent/main.pem"\n'
                    '[include]\nfile = "{}"\n'.format(include)
                )
            )

        self.assertIn("/nonexistent/include.pem", str(cm.exception))

    def test_command_line_beats_config_file(self):
        args = self.load(
            "--sa-address",
            self.agent.address,
            config=(
                '[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-address = "127.0.0.1:1"\n'
            ),
        )
        self.assertEqual(args.password, PW)

    def test_missing_secret(self):
        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                "-U",
                "admin",
                "-P",
                "secrets:aql:missing",
                "--sa-address",
                self.agent.address,
            )

        self.assertTrue(
            str(cm.exception).startswith(
                "--password: agent error from {} for secrets:aql:missing:".format(
                    self.agent.address
                )
            ),
            str(cm.exception),
        )

    def test_agent_unreachable(self):
        with self.assertRaises(PasswordSourceError) as cm:
            self.load(
                "--tls-enable",
                "--tls-keyfile",
                "/k.pem",
                "--tls-keyfile-password",
                "secrets:aql:keypass",
                "--sa-address",
                "127.0.0.1:1",
            )

        self.assertTrue(
            str(cm.exception).startswith(
                "--tls-keyfile-password: connect to 127.0.0.1:1 for secrets:aql:keypass"
            ),
            str(cm.exception),
        )

    @parameterized.expand(
        [
            (
                "port",
                "--sa-port",
                "0",
                '--sa-port: invalid value "0", expected an integer from 1 to 65535',
            ),
            (
                "timeout",
                "--sa-timeout",
                "0",
                '--sa-timeout: invalid value "0", expected an integer from 1 to'
                " 2147483647",
            ),
            (
                "address",
                "--sa-address",
                "host:3005:x",
                '--sa-address: invalid value "host:3005:x", expected <host>[:<port>]'
                " or [<ipv6>][:<port>]",
            ),
            (
                "empty_ca_file",
                "--sa-ca-file",
                "",
                '--sa-ca-file: invalid value "", expected a path to a CA certificate'
                " file",
            ),
        ]
    )
    def test_agent_options_checked_without_secrets(self, _, option, value, message):
        """As in asbackup, a bad --sa-* value stops every connecting run."""
        for argv in (("-U", "admin", "-P", "admin"), ()):
            with self.subTest(argv=argv):
                with self.assertRaises(PasswordSourceError) as cm:
                    self.load(*argv, option, value)

                self.assertEqual(str(cm.exception), message)

    def test_ca_file_is_read_only_for_a_secret(self):
        args = self.load(
            "-U", "admin", "-P", "admin", "--sa-ca-file", "/nonexistent/ca.pem"
        )
        self.assertEqual(args.password, "admin")

    def test_unselected_sections_are_not_checked(self):
        """Only the section --instance selects is read, as in asbackup and aql."""
        for argv, config in (
            (
                (),
                'secret-agent_dev = "not a table"\n'
                '[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-address = "{}"\n'
                "[secret-agent_prod]\nsa-port = 0\nsa-time-out = 1\n",
            ),
            (
                ("--instance", "x"),
                '[cluster_x]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                "[secret-agent]\nsa-port = 0\nsa-time-out = 1\n"
                '[secret-agent_x]\nsa-address = "{}"\n',
            ),
        ):
            with self.subTest(argv=argv):
                with patch("lib.utils.conf.logger") as logger:
                    args = self.load(*argv, config=config.format(self.agent.address))

                self.assertEqual(args.sagent_config_errors, [])
                logger.critical.assert_not_called()
                self.assertEqual(args.password, PW)

    def test_secret_agent_section_checked_without_an_instance_section(self):
        path = self.write_file("astools.conf", "[secret-agent]\nsa-port = 0\n")

        with patch("lib.utils.conf.logger") as logger:
            args = self.load_config_file(path, "--instance", "y")

        self.assertEqual(
            args.sagent_config_errors,
            [
                'Config file error: {} invalid value "0" for sa-port in the'
                " [secret-agent] config section, expected an integer from 1 to"
                " 65535".format(path)
            ],
        )
        logger.critical.assert_not_called()

    def test_selected_section_that_is_not_a_table(self):
        path = self.write_file("astools.conf", 'secret-agent_dev = "agent:3005"\n')

        with patch("lib.utils.conf.logger") as logger:
            args = self.load_config_file(path, "--instance", "dev")

        self.assertEqual(
            args.sagent_config_errors,
            [
                'Config file error: {} invalid value "agent:3005" for'
                " secret-agent_dev, expected a [secret-agent_dev] config"
                " section".format(path)
            ],
        )
        logger.critical.assert_not_called()

    @parameterized.expand([("collectinfo", "-c"), ("log_analyzer", "-l")])
    def test_bad_section_keeps_the_rest_of_the_file(self, _, mode):
        """A bad [secret-agent] section costs the file none of its other
        sections and does not set the exit code. asadm stops only the runs that
        connect."""
        include = self.write_file("include.conf", "[secret-agent]\nsa-time-out = 1\n")
        path = self.write_file(
            "astools.conf",
            "[cluster]\nport = 3100\n[asadm]\nno-color = true\n"
            '[secret-agent]\nsa-port = 0\n[include]\nfile = "{}"\n'.format(include),
        )

        with patch("sys.argv", ["asadm", "--only-config-file", path, mode]), patch(
            "lib.utils.conf.logger"
        ) as logger:
            args, seeds = conf.loadconfig(conf.get_cli_args())

        self.assertEqual(seeds, [("127.0.0.1", 3100, None)])
        self.assertTrue(args.no_color)
        logger.critical.assert_not_called()
        self.assertEqual(
            args.sagent_config_errors,
            [
                'Config file error: {} invalid value "0" for sa-port in the'
                " [secret-agent] config section, expected an integer from 1 to"
                " 65535".format(path),
                "Config file error: {} unknown key sa-time-out in the"
                " [secret-agent] config section".format(include),
            ],
        )

    def load_config_file(self, path, *argv):
        with patch("sys.argv", ["asadm", "--only-config-file", path, *argv]):
            args, _ = conf.loadconfig(conf.get_cli_args())

        conf.resolve_password_sources(args)
        return args

    def assert_config_file_error_is_not_fatal(self, path, log, message):
        """As on master: the file is skipped or read as missing and the run goes
        on, with or without secrets:."""
        for password, expected in (("secrets:aql:password", PW), ("admin", "admin")):
            with self.subTest(password=password):
                with patch("lib.utils.conf.logger") as logger:
                    args = self.load_config_file(
                        path,
                        "-U",
                        "admin",
                        "-P",
                        password,
                        "--sa-address",
                        self.agent.address,
                    )

                self.assertEqual(args.sagent_config_errors, [])
                self.assertEqual(args.password, expected)
                self.assertIn(message, str(getattr(logger, log).call_args_list))

                if log != "critical":
                    logger.critical.assert_not_called()

    @unittest.skipIf(os.geteuid() == 0, "root ignores file permissions")
    def test_unreadable_file_is_read_as_missing(self):
        path = self.write_file("astools.conf", "[secret-agent]\nsa-port = 1\n")
        os.chmod(path, 0)
        self.assert_config_file_error_is_not_fatal(path, "warning", "Permission denied")

    def test_directory_is_read_as_missing(self):
        self.assert_config_file_error_is_not_fatal(
            self.tmpdir.name, "warning", "Is a directory"
        )

    @unittest.skipIf(os.geteuid() == 0, "root ignores file permissions")
    def test_file_that_cannot_be_read_is_not_listed_as_read(self):
        path = self.write_file("astools.conf", "[cluster]\n")
        os.chmod(path, 0)
        locked = os.path.join(self.tmpdir.name, "locked")
        os.mkdir(locked)

        with open(os.path.join(locked, "astools.conf"), "w") as f:
            f.write("[cluster]\n")

        os.chmod(locked, 0o400)
        self.addCleanup(os.chmod, locked, 0o700)

        for config in (path, self.tmpdir.name, os.path.join(locked, "astools.conf")):
            with self.subTest(config=config):
                sys.stderr.seek(0)
                sys.stderr.truncate()

                with patch("lib.utils.conf.logger"):
                    self.load_config_file(config)

                self.assertIn("Config_file: None\n", sys.stderr.getvalue())

    @parameterized.expand(
        [
            (
                "wrong_type",
                '[cluster]\nuser = "admin"\npassword = 12345678\n',
                "invalid value for password in the [cluster] config section,"
                " expected a string",
                "12345678",
            ),
            (
                "not_toml",
                '[cluster]\nuser = "admin"\npassword = 12hunter2\n',
                "invalid TOML at line 3 column 1",
                "12hunter2",
            ),
            (
                "unknown_key",
                '[cluster]\nuser = "admin"\npassword = "hunter2-literal"\nhots = "x"\n',
                "Additional properties are not allowed ('hots' was unexpected)",
                "hunter2-literal",
            ),
            (
                "include_value",
                "[include]\nfile = 5\n",
                "invalid value for file in the [include] config section,"
                " expected a string",
                None,
            ),
            (
                "include_not_a_table",
                'include = "x"\n',
                "invalid value for include, expected a table",
                None,
            ),
        ]
    )
    def test_parse_error_never_quotes_a_value(self, _, content, reason, secret):
        """The value may be a password, so the error names its key and the form
        expected, as the C tools do."""
        path = self.write_file("astools.conf", content)

        with patch("lib.utils.conf.logger") as logger:
            self.load_config_file(path)

        logged = [c.args[0] for c in logger.critical.call_args_list]
        self.assertEqual(
            logged, ["Config file parse error: {} {}".format(path, reason)]
        )

        if secret:
            self.assertNotIn(secret, str(logger.mock_calls))

    def test_config_file_is_read_as_utf8_in_any_locale(self):
        path = os.path.join(self.tmpdir.name, "astools.conf")

        with open(path, "w", encoding="utf-8") as f:
            f.write('[cluster]\nuser = "usér"\n')

        code = (
            "import sys\n"
            "sys.path.insert(0, {!r})\n"
            "from lib.utils import conf\n"
            "sys.argv = ['asadm', '--only-config-file', {!r}]\n"
            "args, _ = conf.loadconfig(conf.get_cli_args())\n"
            "print(ascii(args.user))\n"
        ).format(os.path.dirname(ASADM), path)
        cp = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=dict(
                os.environ,
                LC_ALL="C",
                LANG="C",
                PYTHONCOERCECLOCALE="0",
                PYTHONUTF8="0",
                HOME=self.tmpdir.name,
            ),
            timeout=60,
        )

        self.assertEqual(cp.stdout.splitlines()[-1:], [ascii("usér")], cp.stderr)

    def assert_parse_error_refuses_secrets(self, path, unparsed, log, message):
        """The file is skipped and a run without secrets: goes on, as on master.
        No secret is fetched, since the file may have held the agent's CA."""
        requests = self.record_requests()
        argv = ("-U", "admin", "--sa-address", self.agent.address)

        with patch("lib.utils.conf.logger") as logger:
            args = self.load_config_file(path, *argv, "-P", "admin")

        self.assertEqual(args.password, "admin")
        self.assertIn(message, str(getattr(logger, log).call_args_list))

        with patch("lib.utils.conf.logger"), self.assertRaises(
            PasswordSourceError
        ) as cm:
            self.load_config_file(path, *argv, "-P", "secrets:aql:password")

        self.assertEqual(str(cm.exception), refusal("--password", unparsed))
        self.assertEqual(requests, [])

    # toml raises IndexError, not a ValueError, for the inline table typo.
    PARSE_ERRORS = [("section", "[cluster\n"), ("inline_table", "t = { = 1 }\n")]

    @parameterized.expand(PARSE_ERRORS)
    def test_parse_error_skips_the_file(self, _, typo):
        path = self.write_file("astools.conf", typo)
        self.assert_parse_error_refuses_secrets(
            path, path, "critical", "Config file parse error: " + path
        )

    @parameterized.expand(PARSE_ERRORS)
    def test_parse_error_in_included_file_skips_it(self, _, typo):
        include = self.write_file("include.conf", typo)
        path = self.write_file(
            "astools.conf", '[include]\nfile = "{}"\n'.format(include)
        )
        self.assert_parse_error_refuses_secrets(
            path, include, "error", "Config file parse error: " + include
        )

    @unittest.skipIf(os.geteuid() == 0, "root ignores file permissions")
    def test_unreadable_include_directory_refuses_secrets(self):
        directory = os.path.join(self.tmpdir.name, "conf.d")
        os.mkdir(directory)
        os.chmod(directory, 0)
        self.addCleanup(os.chmod, directory, 0o700)
        path = self.write_file(
            "astools.conf", '[include]\ndirectory = "{}"\n'.format(directory)
        )
        self.assert_parse_error_refuses_secrets(
            path,
            directory,
            "warning",
            "'Config file read error : %s %s', '{}', 'Permission denied'".format(
                directory
            ),
        )

    def test_missing_include_directory_is_ignored(self):
        path = self.write_file(
            "astools.conf",
            '[include]\ndirectory = "{}"\n'.format(
                os.path.join(self.tmpdir.name, "missing")
            ),
        )
        args = self.load_config_file(
            path,
            "-U",
            "admin",
            "-P",
            "secrets:aql:password",
            "--sa-address",
            self.agent.address,
        )
        self.assertEqual(args.password, PW)

    def test_include_directory_skips_a_bad_entry(self):
        directory = os.path.join(self.tmpdir.name, "conf.d")
        os.mkdir(directory)
        readme = os.path.join(directory, "README")

        with open(readme, "w") as f:
            f.write("Put astools.conf files here.\n")

        path = self.write_file(
            "astools.conf", '[include]\ndirectory = "{}"\n'.format(directory)
        )
        self.assert_parse_error_refuses_secrets(
            path, readme, "error", "Config file parse error: " + directory
        )

    def test_file_that_is_not_utf8_refuses_secrets(self):
        path = os.path.join(self.tmpdir.name, "astools.conf")

        with open(path, "wb") as f:
            f.write(b'[secret-agent]\nsa-ca-file = "/ca\xff.pem"\n')

        self.assert_parse_error_refuses_secrets(
            path, path, "critical", "Config file parse error: " + path
        )

    def test_parse_error_refuses_a_secret_from_another_file(self):
        """The CA file sits in an include that does not parse, so fetching the
        secret would send it to the agent in plaintext."""
        include = self.write_file(
            "include.conf", '[secret-agent]\nsa-ca-file = "/ca.pem"\n[cluster\n'
        )
        path = self.write_file(
            "astools.conf",
            '[cluster]\nuser = "admin"\npassword = "secrets:aql:password"\n'
            '[secret-agent]\nsa-address = "{}"\n[include]\nfile = "{}"\n'.format(
                self.agent.address, include
            ),
        )
        requests = self.record_requests()

        with patch("lib.utils.conf.logger"), self.assertRaises(
            PasswordSourceError
        ) as cm:
            self.load_config_file(path)

        self.assertEqual(str(cm.exception), refusal("password in config file", include))
        self.assertEqual(requests, [])

    def test_parse_error_refuses_a_keyfile_password_secret(self):
        path = self.write_file("astools.conf", "[cluster\n")
        requests = self.record_requests()

        with patch("lib.utils.conf.logger"), self.assertRaises(
            PasswordSourceError
        ) as cm:
            self.load_config_file(
                path,
                "--tls-enable",
                "--tls-keyfile",
                "/k.pem",
                "--tls-keyfile-password",
                "secrets:aql:password",
                "--sa-address",
                self.agent.address,
            )

        self.assertEqual(str(cm.exception), refusal("--tls-keyfile-password", path))
        self.assertEqual(requests, [])

    def write_agent_include(self):
        return self.write_file(
            "include.conf", '[secret-agent]\nsa-ca-file = "/ca.pem"\n'
        )

    @parameterized.expand(
        [
            ("file_list", '[include]\nfile = ["{}"]\n'),
            ("wrong_case_key", '[include]\nFile = "{}"\n'),
            ("directory_not_a_path", "[include]\ndirectory = 5\n"),
            ("not_a_table", 'include = "{}"\n'),
        ]
    )
    def test_bad_include_value_refuses_secrets(self, _, include):
        path = self.write_file(
            "astools.conf", include.format(self.write_agent_include())
        )
        self.assert_parse_error_refuses_secrets(
            path, path, "critical", "Config file parse error: " + path
        )

    def test_bad_include_value_in_an_included_file_refuses_secrets(self):
        middle = self.write_file(
            "middle.conf",
            '[include]\nfile = ["{}"]\n'.format(self.write_agent_include()),
        )
        path = self.write_file(
            "astools.conf", '[include]\nfile = "{}"\n'.format(middle)
        )
        self.assert_parse_error_refuses_secrets(
            path, middle, "error", "Config file parse error: " + middle
        )

    def test_nesting_too_deep_to_parse_refuses_secrets(self):
        include = self.write_file(
            "include.conf",
            '[secret-agent]\nsa-ca-file = "/ca.pem"\n'
            + "x = "
            + "[" * 1000
            + "]" * 1000
            + "\n",
        )
        path = self.write_file(
            "astools.conf", '[include]\nfile = "{}"\n'.format(include)
        )
        self.assert_parse_error_refuses_secrets(
            path, include, "error", "Config file parse error: " + include
        )

    @unittest.skipIf(os.geteuid() == 0, "root ignores file permissions")
    def test_include_directory_without_search_permission_refuses_secrets(self):
        directory = os.path.join(self.tmpdir.name, "conf.d")
        os.mkdir(directory)
        entry = os.path.join(directory, "agent.conf")

        with open(entry, "w") as f:
            f.write('[secret-agent]\nsa-ca-file = "/ca.pem"\n')

        os.chmod(directory, 0o400)
        self.addCleanup(os.chmod, directory, 0o700)
        path = self.write_file(
            "astools.conf", '[include]\ndirectory = "{}"\n'.format(directory)
        )
        self.assert_parse_error_refuses_secrets(
            path,
            entry,
            "warning",
            "'Config file read error : %s %s', '{}', 'Permission denied'".format(entry),
        )

    @unittest.skipIf(os.geteuid() == 0, "root ignores file permissions")
    def test_named_file_without_search_permission_is_read_as_missing(self):
        directory = os.path.join(self.tmpdir.name, "conf")
        os.mkdir(directory)
        path = os.path.join(directory, "astools.conf")

        with open(path, "w") as f:
            f.write('[secret-agent]\nsa-ca-file = "/ca.pem"\n')

        os.chmod(directory, 0o400)
        self.addCleanup(os.chmod, directory, 0o700)
        self.assert_config_file_error_is_not_fatal(path, "warning", "Permission denied")

    @unittest.skipIf(os.geteuid() == 0, "root ignores file permissions")
    def test_unreadable_include_file_refuses_secrets(self):
        include = self.write_agent_include()
        os.chmod(include, 0)
        path = self.write_file(
            "astools.conf", '[include]\nfile = "{}"\n'.format(include)
        )
        self.assert_parse_error_refuses_secrets(
            path,
            include,
            "warning",
            "'Config file read error : %s %s', '{}', 'Permission denied'".format(
                include
            ),
        )

    @unittest.skipIf(os.geteuid() == 0, "root ignores file permissions")
    def test_unreadable_include_directory_entry_refuses_secrets(self):
        directory = os.path.join(self.tmpdir.name, "conf.d")
        os.mkdir(directory)
        entry = os.path.join(directory, "agent.conf")

        with open(entry, "w") as f:
            f.write('[secret-agent]\nsa-ca-file = "/ca.pem"\n')

        os.chmod(entry, 0)
        path = self.write_file(
            "astools.conf", '[include]\ndirectory = "{}"\n'.format(directory)
        )
        self.assert_parse_error_refuses_secrets(
            path,
            entry,
            "warning",
            "'Config file read error : %s %s', '{}', 'Permission denied'".format(entry),
        )

    @parameterized.expand(
        [
            ("named_file", "{}/astools.conf", "No such file"),
            ("include_file", '[include]\nfile = "{}/include.conf"\n', None),
            ("include_file_with_nul", '[include]\nfile = "a\\u0000b.conf"\n', None),
            ("include_directory_is_a_file", '[include]\ndirectory = "{}"\n', None),
            ("include_directory", '[include]\ndirectory = "{}/conf.d"\n', None),
        ]
    )
    def test_path_that_cannot_exist_is_missing(self, _, config, message):
        """No file can be at such a path, so nothing is lost by skipping it."""
        regular = self.write_file("regular", "")

        if message:
            path = config.format(regular)
        else:
            path = self.write_file("astools.conf", config.format(regular))

        with patch("lib.utils.conf.logger") as logger:
            args = self.load_config_file(
                path,
                "-U",
                "admin",
                "-P",
                "secrets:aql:password",
                "--sa-address",
                self.agent.address,
            )

        self.assertEqual(args.password, PW)
        logger.critical.assert_not_called()
        logger.error.assert_not_called()

        if message:
            self.assertIn(message, str(logger.warning.call_args_list))
        else:
            logger.warning.assert_not_called()

    @parameterized.expand(
        [
            ("dangling", "No such file or directory"),
            ("loop", "Too many levels of symbolic links"),
        ]
    )
    def test_broken_link_in_include_directory_is_reported(self, kind, reason):
        """A link that leads to no file holds no settings, so it is skipped with a
        warning, as in the C tools."""
        directory = os.path.join(self.tmpdir.name, "conf.d")
        os.mkdir(directory)
        link = os.path.join(directory, "agent.conf")
        os.symlink(
            link if kind == "loop" else os.path.join(self.tmpdir.name, "gone.conf"),
            link,
        )
        path = self.write_file(
            "astools.conf", '[include]\ndirectory = "{}"\n'.format(directory)
        )
        self.assert_config_file_error_is_not_fatal(
            path,
            "warning",
            "'Config file read error : %s %s', '{}', '{}'".format(link, reason),
        )

    @parameterized.expand([("fifo", False), ("link_to_fifo", True)])
    def test_fifo_in_include_directory_is_skipped(self, _, link):
        directory = os.path.join(self.tmpdir.name, "conf.d")
        os.mkdir(directory)
        fifo = os.path.join(self.tmpdir.name if link else directory, "pipe.conf")
        os.mkfifo(fifo)

        if link:
            os.symlink(fifo, os.path.join(directory, "link.conf"))

        path = self.write_file(
            "astools.conf", '[include]\ndirectory = "{}"\n'.format(directory)
        )
        loaded = []
        loader = threading.Thread(
            target=lambda: loaded.append(
                self.load_config_file(
                    path,
                    "-U",
                    "admin",
                    "-P",
                    "secrets:aql:password",
                    "--sa-address",
                    self.agent.address,
                )
            ),
            daemon=True,
        )
        loader.start()
        loader.join(5)
        blocked = loader.is_alive()

        if blocked:
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            loader.join(5)

        self.assertFalse(blocked, "the FIFO was opened")
        self.assertEqual(loaded[0].password, PW)

    def test_empty_legacy_cafile_next_to_ca_file_is_not_checked(self):
        """On the command line only the CA option that wins is checked, as in
        asbackup, aql and the asinfo wrapper."""
        for argv in (
            ("--sa-ca-file", "/ca.pem", "--sa-cafile", ""),
            ("--sa-cafile", "", "--sa-ca-file", "/ca.pem"),
        ):
            with self.subTest(argv=argv):
                args = self.load("-U", "admin", "-P", "admin", *argv)
                self.assertEqual(args.password, "admin")

    def test_file_that_includes_itself(self):
        path = os.path.join(self.tmpdir.name, "astools.conf")
        self.write_file("astools.conf", '[include]\nfile = "{}"\n'.format(path))
        self.assert_config_file_error_is_not_fatal(
            path, "error", "Config file parse error: " + path
        )

    def test_file_that_includes_itself_through_a_link_is_read_once(self):
        path = os.path.join(self.tmpdir.name, "astools.conf")
        link = os.path.join(self.tmpdir.name, "link.conf")
        os.symlink(path, link)
        self.write_file(
            "astools.conf",
            '[secret-agent]\nsa-port = 1\n[include]\nfile = "{}"\n'.format(link),
        )

        with patch("lib.utils.conf.logger") as logger:
            args = self.load_config_file(path)

        self.assertEqual(args.secret_agent_sections, [("secret-agent", {"sa-port": 1})])
        self.assertIn(
            "Config file parse error: {} includes itself".format(link),
            str(logger.error.call_args_list),
        )

    def assert_include_cycle_is_read_once(self, path):
        """Reaching path again is logged once, and the CA file of the file that
        included it is kept."""
        with patch("lib.utils.conf.logger") as logger:
            args = self.load_config_file(path)

        self.assertEqual(
            [c.args[0] for c in logger.error.call_args_list],
            ["Config file parse error: {} includes itself".format(path)],
        )
        self.assertEqual(
            args.secret_agent_sections,
            [("secret-agent", {}), ("secret-agent", {"sa-ca-file": "/ca.pem"})],
        )
        self.assertEqual(args.secret_agent_unparsed_files, [])

    def test_two_file_include_cycle_is_read_once(self):
        a = os.path.join(self.tmpdir.name, "a.conf")
        b = self.write_file(
            "b.conf",
            '[secret-agent]\nsa-ca-file = "/ca.pem"\n[include]\nfile = "{}"\n'.format(
                a
            ),
        )
        self.write_file("a.conf", '[include]\nfile = "{}"\n'.format(b))
        self.assert_include_cycle_is_read_once(a)

    def test_include_directory_holding_its_includer_is_read_once(self):
        directory = os.path.join(self.tmpdir.name, "conf.d")
        os.mkdir(directory)
        path = os.path.join(directory, "astools.conf")

        with open(path, "w") as f:
            f.write('[include]\ndirectory = "{}"\n'.format(directory))

        with open(os.path.join(directory, "agent.conf"), "w") as f:
            f.write('[secret-agent]\nsa-ca-file = "/ca.pem"\n')

        self.assert_include_cycle_is_read_once(path)

    def test_expanded_value_is_not_a_reference(self):
        ref = "secrets:aql:password"
        os.environ["SA_REF"] = ref
        os.environ["SA_REF_B64"] = base64.b64encode(ref.encode()).decode()
        path = self.write_file("ref", ref + "\n")

        for value in (
            "b64:" + base64.b64encode(ref.encode()).decode(),
            "env:SA_REF",
            "env-b64:SA_REF_B64",
            "file:" + path,
        ):
            with self.subTest(value=value):
                args = self.load(
                    "-U", "admin", "-P", value, "--sa-address", "127.0.0.1:1"
                )
                self.assertEqual(args.password, ref)

    def test_expanded_config_value_is_not_a_reference(self):
        ref = "secrets:aql:password"
        args = self.load(
            config=(
                '[cluster]\nuser = "admin"\npassword = "b64:{}"\n'
                '[secret-agent]\nsa-address = "127.0.0.1:1"\n'
            ).format(base64.b64encode(ref.encode()).decode())
        )
        self.assertEqual(args.password, ref)

    def test_go_cafile_spelling_in_config(self):
        with patch("lib.utils.conf.logger") as logger:
            args = self.load(
                "-U",
                "admin",
                "-P",
                "admin",
                config='[secret-agent]\nsa-ca-file = "/ca.pem"\n',
            )

        logger.critical.assert_not_called()
        self.assertEqual(args.sagent_config_errors, [])
        self.assertEqual(args.password, "admin")

    def test_c_cafile_spelling_is_deprecated_on_the_command_line(self):
        with patch("lib.utils.conf.logger") as logger:
            args = self.load("--sa-cafile", "/ca.pem")

        logger.warning.assert_called_once_with(
            "Argument %s is deprecated. %s", "--sa-cafile", "Use --sa-ca-file instead."
        )
        self.assertEqual(args.sa_cafile, "/ca.pem")

    def test_c_cafile_spelling_in_config_is_not_deprecated(self):
        with patch("lib.utils.conf.logger") as logger:
            self.load(config='[secret-agent]\nsa-cafile = "/ca.pem"\n')

        logger.warning.assert_not_called()
        logger.critical.assert_not_called()

    def test_unknown_config_key_is_rejected(self):
        with patch("lib.utils.conf.logger"):
            args = self.load(config='[secret-agent]\nsa-tls-name = "agent"\n')

        self.assertEqual(
            args.sagent_config_errors,
            [
                "Config file error: {} unknown key sa-tls-name in the [secret-agent]"
                " config section".format(os.path.join(self.tmpdir.name, "astools.conf"))
            ],
        )

    def record_requests(self):
        requests = []
        lookup = self.agent.lookup

        def record(request):
            requests.append(request)
            return lookup(request)

        self.agent.lookup = record
        return requests

    def test_user_is_never_fetched(self):
        ref = "secrets:aql:password"

        for argv, config in (
            (("-U", ref, "-P", ref), None),
            ((), '[cluster]\nuser = "{0}"\npassword = "{0}"\n'.format(ref)),
        ):
            with self.subTest(argv=argv, config=config):
                args = self.load(
                    *argv, "--sa-address", self.agent.address, config=config
                )

                self.assertEqual(args.user, ref)
                self.assertEqual(args.password, PW)

    def test_no_fetch_without_user(self):
        requests = self.record_requests()

        for argv, config, label in (
            (("-P", "secrets:aql:password"), None, "--password"),
            (
                (),
                '[cluster]\npassword = "secrets:aql:password"\n',
                "password in config file",
            ),
        ):
            with self.subTest(argv=argv, config=config):
                with self.assertLogs(conf.logger, "WARNING") as logs:
                    args = self.load(
                        *argv, "--sa-address", self.agent.address, config=config
                    )

                self.assertEqual(args.password, "secrets:aql:password")
                self.assertEqual(
                    [r.getMessage() for r in logs.records],
                    [label + ": ignored because no user is set"],
                )

        self.assertEqual(requests, [])

    def test_ca_file_beats_legacy_cafile_in_either_order(self):
        ca_file = ("--sa-ca-file", "/nonexistent/ca-file.pem")
        legacy = ("--sa-cafile", "/nonexistent/cafile.pem")

        for flags in (ca_file + legacy, legacy + ca_file):
            with self.subTest(flags=flags):
                with self.assertRaises(PasswordSourceError) as cm:
                    self.load(
                        "-U",
                        "admin",
                        "-P",
                        "secrets:aql:password",
                        "--sa-address",
                        self.agent.address,
                        *flags,
                    )

                self.assertEqual(
                    str(cm.exception),
                    '--sa-ca-file: cannot load CA file "/nonexistent/ca-file.pem": No'
                    " such file or directory",
                )

    def test_instance_section_ignores_keys_only_in_secret_agent_section(self):
        args = self.load(
            "--instance",
            "a",
            config=(
                '[cluster_a]\nuser = "admin"\npassword = "secrets:aql:password"\n'
                '[secret-agent]\nsa-ca-file = "/nonexistent/default.pem"\n'
                '[secret-agent_a]\nsa-address = "{}"\n'.format(self.agent.address)
            ),
        )
        self.assertEqual(args.password, PW)


class BadSecretAgentSectionTest(unittest.TestCase):
    """A [secret-agent] section asadm cannot use stops asadm before it asks any
    agent for a secret or connects to the cluster, as in the C tools. Any other
    config file problem does not."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)

        self.agent = FakeSecretAgent({"aql": {"password": PW_B64}}).start()
        self.addCleanup(self.agent.stop)
        self.requests = []
        lookup = self.agent.lookup

        def record(request):
            self.requests.append(request)
            return lookup(request)

        self.agent.lookup = record

        self.cluster_connections = []
        self.cluster = FakeSecretAgent(
            handler=lambda sock: self.cluster_connections.append(sock.getpeername())
        ).start()
        self.addCleanup(self.cluster.stop)

        directory = os.path.join(self.tmpdir.name, "ca")
        os.mkdir(directory)
        self.ca_file = pki.generate(directory).ca_file

    def write_file(self, name, content):
        path = os.path.join(self.tmpdir.name, name)

        with open(path, "w") as f:
            f.write(content)

        return path

    def run_asadm(self, config, *argv, password="secrets:aql:password"):
        path = self.write_file("astools.conf", config.format(ca=self.ca_file))
        home = os.path.join(self.tmpdir.name, "home")
        os.makedirs(home, exist_ok=True)

        return subprocess.run(
            [sys.executable, ASADM, "--only-config-file", path]
            + ["-h", self.cluster.address, "-U", "admin", "-P", password]
            + ["--sa-address", self.agent.address, *argv],
            capture_output=True,
            text=True,
            env=dict(os.environ, HOME=home),
            stdin=subprocess.DEVNULL,
            timeout=60,
        )

    def assert_stopped_before_any_request(self, cp):
        output = cp.stdout + cp.stderr
        self.assertNotEqual(cp.returncode, 0, output)
        self.assertEqual(self.requests, [], output)
        self.assertEqual(self.cluster_connections, [], output)

    @parameterized.expand(
        [
            ("asinfo_mode", "--asinfo-mode", "-e", "build"),
            ("execute", "-e", "info network"),
        ]
    )
    def test_unknown_key_with_ca_file(self, _, *argv):
        cp = self.run_asadm(
            '[secret-agent]\nsa-ca-file = "{ca}"\nsa-time-out = 500\n', *argv
        )
        self.assert_stopped_before_any_request(cp)
        self.assertIn("sa-time-out", cp.stderr)

    @parameterized.expand(
        [
            ("execute", "-e", "info network"),
            ("asinfo_mode", "--asinfo-mode", "-e", "build"),
        ]
    )
    def test_bad_command_line_value_without_secrets(self, _, *argv):
        cp = self.run_asadm("", *argv, "--sa-port", "0", password="admin")
        self.assert_stopped_before_any_request(cp)
        self.assertIn(
            '--sa-port: invalid value "0", expected an integer from 1 to 65535',
            cp.stderr,
        )

    def assert_reached_the_cluster(self, cp, password):
        output = cp.stdout + cp.stderr
        self.assertNotEqual(self.cluster_connections, [], output)

        if password.startswith("secrets:"):
            self.assertNotEqual(self.requests, [], output)

    @parameterized.expand(
        [
            (name, config, password)
            for name, config, passwords in (
                ("parse_error", "[cluster\n", ("admin",)),
                (
                    "unselected_section",
                    "[secret-agent_dev]\nsa-time-out = 500\n",
                    ("secrets:aql:password", "admin"),
                ),
            )
            for password in passwords
        ]
    )
    def test_other_config_problem_does_not_stop_the_run(self, _, config, password):
        cp = self.run_asadm(config, "-e", "info network", password=password)
        self.assert_reached_the_cluster(cp, password)

    @parameterized.expand(
        [
            ("execute", "-e", "info network"),
            ("asinfo_mode", "--asinfo-mode", "-e", "build"),
        ]
    )
    def test_parse_error_stops_a_secret_before_any_request(self, _, *argv):
        """The CA file sits in an include that does not parse, so fetching the
        secret would send it to the agent in plaintext."""
        include = self.write_file(
            "include.conf",
            '[secret-agent]\nsa-ca-file = "{}"\n[cluster\n'.format(self.ca_file),
        )
        cp = self.run_asadm('[include]\nfile = "{}"\n'.format(include), *argv)
        self.assert_stopped_before_any_request(cp)
        self.assertIn(refusal("--password", include), cp.stderr)

    def test_other_section_error_does_not_drop_the_ca_file(self):
        """The file's CA must not be lost with the rest of the file, so the
        plaintext agent never sees a request."""
        cp = self.run_asadm(
            '[cluster]\nhots = "127.0.0.1"\n[secret-agent]\nsa-ca-file = "{ca}"\n',
            "-e",
            "info network",
        )
        output = cp.stdout + cp.stderr
        self.assertNotEqual(cp.returncode, 0, output)
        self.assertEqual([r for r in self.requests if r is not None], [], output)
        self.assertEqual(self.cluster_connections, [], output)


class TypedPasswordTest(unittest.TestCase):
    def test_typed_password_limited_to_63_bytes(self):
        conf.check_typed_password("x" * 63, AuthMode.INTERNAL)

        for password in ("x" * 64, "é" * 32):
            with self.subTest(password=password):
                with self.assertRaises(PasswordSourceError) as cm:
                    conf.check_typed_password(password, AuthMode.INTERNAL)

                self.assertEqual(
                    str(cm.exception), "--password: password is longer than 63 bytes"
                )

    def test_typed_password_not_checked_with_pki(self):
        conf.check_typed_password("x" * 64, AuthMode.PKI)

    def test_piped_password_is_trimmed(self):
        for piped in (
            " s3cr3t \r\n",
            " s3cr3t \n",
            "\t s3cr3t ",
            "s3cr3t\r",
            "s3cr3t\nmore\n",
        ):
            with self.subTest(piped=piped), patch("sys.stdin", io.StringIO(piped)):
                self.assertEqual(conf.read_piped_password(), "s3cr3t")

    def test_piped_password_read_is_bounded(self):
        for args, read in (((), 66), ((1024,), 1027)):
            with self.subTest(args=args):
                stdin = io.StringIO("x" * 100_000)

                with patch("sys.stdin", stdin):
                    self.assertEqual(conf.read_piped_password(*args), "x" * read)

                self.assertEqual(stdin.tell(), read)

    def test_cut_off_piped_password_is_not_trimmed(self):
        piped = " " * 10 + "x" * 100_000

        with patch("sys.stdin", io.StringIO(piped)):
            self.assertEqual(conf.read_piped_password(), piped[:66])

    def test_typed_keyfile_password_accepts_the_forms(self):
        with patch.dict(os.environ, {"KP": PW}):
            self.assertEqual(conf.resolve_keyfile_password("env:KP"), PW)
            self.assertEqual(conf.resolve_keyfile_password(" \v\fenv:KP \t\r\n"), PW)
            self.assertEqual(conf.resolve_keyfile_password(" env:KP"), " env:KP")

    def test_typed_keyfile_password_limited_to_1024_bytes(self):
        self.assertEqual(conf.resolve_keyfile_password("x" * 1024), "x" * 1024)

        with self.assertRaises(PasswordSourceError) as cm:
            conf.resolve_keyfile_password("x" * 1025)

        self.assertEqual(
            str(cm.exception),
            "--tls-keyfile-password: password is longer than 1024 bytes",
        )


class PasswordHelpTest(unittest.TestCase):
    def test_help_lists_every_form(self):
        out = io.StringIO()
        with patch("sys.stdout", out):
            conf.print_config_help()

        help_text = out.getvalue()
        self.assertEqual(help_text.count("'env:<VAR>'"), 2)
        self.assertEqual(help_text.count("'env-b64:<VAR>'"), 2)
        self.assertEqual(help_text.count("'b64:<BASE64>'"), 2)
        self.assertEqual(help_text.count("'file:<PATH>'"), 2)
        self.assertEqual(help_text.count("'secrets:<resource>:<key>'"), 3)
        self.assertIn("[secret-agent]", help_text)

        for option in ("--sa-address", "--sa-port", "--sa-timeout", "--sa-ca-file"):
            self.assertIn(option, help_text)
        self.assertNotIn("--sa-cafile", help_text)
        self.assertNotIn("varaible", help_text)

    def test_usage_hides_c_cafile_spelling(self):
        err = io.StringIO()

        with patch("sys.argv", ["asadm", "--bogus"]), patch("sys.stderr", err):
            with self.assertRaises(SystemExit):
                conf.get_cli_args()

        self.assertIn("--sa-ca-file", err.getvalue())
        self.assertNotIn("--sa-cafile", err.getvalue())

    def test_help_password_block(self):
        out = io.StringIO()
        with patch("sys.stdout", out):
            conf.print_config_help()

        indent = "\n" + " " * 22
        block = (
            " -P, --password       Password used to authenticate with cluster. Default: none"
            + indent
            + indent.join(
                [
                    "It can be one of the following:",
                    "1) Environment variable: 'env:<VAR>', used exactly as set",
                    "2) Base64 encoded environment variable: 'env-b64:<VAR>'",
                    "3) Base64 encoded string: 'b64:<BASE64>'",
                    "4) File: 'file:<PATH>', the whole file less one trailing '\\n' or",
                    "   '\\r\\n'. PATH should name a regular file.",
                    "5) Aerospike Secret Agent: 'secrets:<resource>:<key>'",
                    "6) String: 'PASSWORD'",
                    "Prefixes are case-sensitive. A base64 value may be line wrapped,",
                    "and one trailing newline is dropped after decoding. A 'b64:' value",
                    "on the command line is as visible as a literal password.",
                    "A password that itself begins with 'env:', 'env-b64:', 'b64:',",
                    "'file:' or 'secrets:' must be given as 'b64:' or typed at the",
                    "prompt.",
                    "The password is read only when a user is set and the auth mode is",
                    "not PKI. It must be at most 63 bytes.",
                    "A value fetched with 'secrets:' is used as-is.",
                    "User will be prompted on command line if -P specified and no",
                    "password is given. The typed password is used as is. A password",
                    "piped on stdin has surrounding whitespace trimmed.",
                ]
            )
            + "\n"
        )
        self.assertIn(block, out.getvalue())

    def test_help_keyfile_password_block(self):
        out = io.StringIO()
        with patch("sys.stdout", out):
            conf.print_config_help()

        self.assertIn(KEYFILE_PASSWORD_HELP, out.getvalue())

    def test_help_tls_protocols_block(self):
        out = io.StringIO()
        with patch("sys.stdout", out):
            conf.print_config_help()

        self.assertIn(TLS_PROTOCOLS_HELP, out.getvalue())

    def test_help_states_the_default_protocols(self):
        self.assertIn("Default: '%s'\n" % DEFAULT_PROTOCOLS, TLS_PROTOCOLS_HELP)

    def test_help_tls_cipher_suite_block(self):
        out = io.StringIO()
        with patch("sys.stdout", out):
            conf.print_config_help()

        self.assertIn(TLS_CIPHER_SUITE_HELP, out.getvalue())

    def test_help_secret_agent_block(self):
        out = io.StringIO()
        with patch("sys.stdout", out):
            conf.print_config_help()

        self.assertIn(SECRET_AGENT_HELP, out.getvalue())

    def test_help_config_file_block_names_the_agent_sections(self):
        out = io.StringIO()
        with patch("sys.stdout", out):
            conf.print_config_help()

        for text in (
            "The following sections are read: (cluster asadm secret-agent include)\n",
            "`a` is specified sections cluster_a, asadm_a,\n"
            "                      secret-agent_a is read.\n",
        ):
            self.assertIn(text, out.getvalue())

    def test_help_timeout_block(self):
        out = io.StringIO()
        with patch("sys.stdout", out):
            conf.print_config_help()

        self.assertIn(
            " --timeout=value      Set timeout value in seconds for node level"
            " operations.\n"
            "                      Default: 1 seconds\n",
            out.getvalue(),
        )
        self.assertNotIn("TLS connection does not support timeout", out.getvalue())

    def test_help_host_names_the_ipv6_forms(self):
        out = io.StringIO()
        with patch("sys.stdout", out):
            conf.print_config_help()

        self.assertIn(
            "                      server. Default: localhost:3000\n"
            '                      An IPv6 address goes in brackets: "[<ipv6>]",\n'
            '                      "[<ipv6>]:<port>" or "[<ipv6>]:<tlsname>:<port>".\n'
            "                      Examples:\n",
            out.getvalue(),
        )


class TimeoutOptionTest(PasswordSourcesTestCase):
    """asinfo mode defaults to 5 s and ignores the [asadm] timeout; asadm
    defaults to 1 s and reads it."""

    ASADM_SECTION = "[asadm]\ntimeout = 3\n"

    def test_asinfo_mode_defaults_to_5s(self):
        self.assertEqual(self.load("--asinfo-mode").timeout, 5)

    def test_asinfo_mode_takes_the_command_line(self):
        self.assertEqual(self.load("--asinfo-mode", "--timeout", "0.5").timeout, 0.5)
        self.assertEqual(
            self.load(
                "--asinfo-mode", "--timeout", "2", config=self.ASADM_SECTION
            ).timeout,
            2,
        )

    def test_asinfo_mode_ignores_the_asadm_section(self):
        self.assertEqual(
            self.load("--asinfo-mode", config=self.ASADM_SECTION).timeout, 5
        )

    def test_asinfo_mode_from_the_config_file_defaults_to_5s(self):
        args = self.load(config="[asadm]\nasinfo-mode = true\ntimeout = 3\n")

        self.assertTrue(args.asinfo_mode)
        self.assertEqual(args.timeout, 5)

    def test_asadm_default_section_and_command_line(self):
        self.assertEqual(self.load().timeout, 1)
        self.assertEqual(self.load(config=self.ASADM_SECTION).timeout, 3)
        self.assertEqual(
            self.load("--timeout", "2", config=self.ASADM_SECTION).timeout, 2
        )


class TimeoutValueTest(unittest.TestCase):
    """A timeout that is not above zero fails every request, so it is refused."""

    def parse(self, value):
        with patch("sys.argv", ["asadm", "--timeout=" + value]):
            return conf.get_cli_args().timeout

    def test_refuses_values_not_above_zero(self):
        for value in ("0", "-1", "nan", "-inf"):
            with self.subTest(value=value):
                err = io.StringIO()

                with patch("sys.stderr", err), self.assertRaises(SystemExit) as cm:
                    self.parse(value)

                self.assertEqual(cm.exception.code, 2)
                self.assertIn(
                    'argument --timeout: invalid value "{}", expected a number'
                    " greater than 0".format(value),
                    err.getvalue(),
                )

    def test_accepts_values_above_zero(self):
        for value, expected in (("0.5", 0.5), ("2", 2), ("inf", float("inf"))):
            with self.subTest(value=value):
                self.assertEqual(self.parse(value), expected)


class ConfigTimeoutValueTest(PasswordSourcesTestCase):
    """The [asadm] timeout is refused like --timeout when it is not above zero."""

    def test_refuses_values_not_above_zero(self):
        for value in ("0", "-1"):
            with self.subTest(value=value):
                config = "[asadm]\ntimeout = {}\n".format(value)

                with patch("lib.utils.conf.logger") as logger:
                    args = self.load(config=config)

                path = os.path.join(self.tmpdir.name, "astools.conf")
                self.assertEqual(
                    [c.args[0] for c in logger.critical.call_args_list],
                    [
                        "Config file parse error: {} invalid value for timeout in"
                        " the [asadm] config section, expected an integer greater"
                        " than 0".format(path)
                    ],
                )
                self.assertEqual(args.timeout, 1)


class SeedTest(unittest.TestCase):
    def test_bracketed_ipv6_takes_the_port_option(self):
        for host in ("::1", "2001:db8::1", "fe80::1", "cafe::3102", "::ffff:127.0.0.1"):
            with self.subTest(host=host):
                self.assertEqual(
                    conf._getseeds({"host": "[" + host + "]", "port": 3100}),
                    [(host, 3100, None)],
                )

    def test_bracketed_ipv6_takes_the_tls_name_option(self):
        self.assertEqual(
            conf._getseeds(
                {"host": "[::1]", "port": 4333, "tls_enable": True, "tls_name": "t1"}
            ),
            [("::1", 4333, "t1")],
        )

    def test_unbracketed_double_colon_is_a_host_and_a_port(self):
        """As on master and in the C tools, an IPv6 address goes in brackets."""
        for host, seeds in (
            ("cafe::3102", [("cafe", 3102, "")]),
            ("db1::3000", [("db1", 3000, "")]),
        ):
            with self.subTest(host=host):
                self.assertEqual(conf._getseeds({"host": host, "port": 3100}), seeds)

    def test_other_host_forms(self):
        for host, seeds in (
            ("[::1]", [("::1", 3100, None)]),
            ("[::1]:3200", [("::1", 3200, None)]),
            ("[cafe::3102]:3200", [("cafe::3102", 3200, None)]),
            ("[::1]:t1:3200", [("::1", 3200, "t1")]),
            ("127.0.0.1", [("127.0.0.1", 3100, None)]),
            ("127.0.0.1:3200", [("127.0.0.1", 3200, None)]),
            ("127.0.0.1:t1:3200", [("127.0.0.1", 3200, "t1")]),
            ("node1:tls1:4333", [("node1", 4333, "tls1")]),
            ("host1,host2:3200", [("host1", 3100, None), ("host2", 3200, None)]),
        ):
            with self.subTest(host=host):
                self.assertEqual(conf._getseeds({"host": host, "port": 3100}), seeds)

    def test_host_parse_error_goes_to_the_log(self):
        out = io.StringIO()

        with patch("sys.stdout", out), patch("lib.utils.conf.logger") as logger:
            seeds = conf._getseeds({"host": "127.0.0.1:abc,host2", "port": 3100})

        self.assertEqual(seeds, [("host2", 3100, None)])
        self.assertEqual(out.getvalue(), "")
        logger.critical.assert_called_once()
        self.assertEqual(
            logger.critical.call_args.args[0] % logger.critical.call_args.args[1:],
            "Not able to parse host 127.0.0.1:abc: invalid literal for int() with"
            " base 10: 'abc'",
        )


class HostParseErrorModeTest(PasswordSourcesTestCase):
    """Only runs that connect use the seeds, so only they report a bad host."""

    HOST = '[cluster]\nhost = "node1:tls1"\n'
    ERROR = (
        "Not able to parse host node1:tls1: invalid literal for int() with base 10:"
        " 'tls1'"
    )

    def critical_messages(self, *argv, config):
        with patch("sys.stdout", io.StringIO()), patch(
            "lib.utils.conf.logger"
        ) as logger:
            self.load(*argv, config=config)

        return [c.args[0] % c.args[1:] for c in logger.critical.call_args_list]

    def test_collectinfo_and_log_analyzer_runs_do_not_report_it(self):
        for flag in ("-c", "-l"):
            with self.subTest(flag=flag):
                self.assertEqual(self.critical_messages(flag, config=self.HOST), [])

    def test_runs_that_connect_report_it(self):
        for argv, asadm_section in (
            ((), ""),
            (("--asinfo-mode",), ""),
            ((), "[asadm]\nasinfo-mode = true\n"),
            ((), "[asadm]\ncollectinfo = true\n"),
            ((), "[asadm]\nlog-analyzer = true\n"),
        ):
            with self.subTest(argv=argv, asadm_section=asadm_section):
                self.assertEqual(
                    self.critical_messages(*argv, config=self.HOST + asadm_section),
                    [self.ERROR],
                )


if __name__ == "__main__":
    unittest.main()
