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

import datetime
import ipaddress
import os
import socket
import tempfile
import threading
import types
import unittest
import unittest.mock
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from OpenSSL import crypto, SSL

from lib.live_cluster.client.ssl_context import SSLContext

UTC = datetime.timezone.utc


def _generate_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _generate_ca(cn="Test CA", extra_issuer_attrs=None):
    key = _generate_key()
    name_attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if extra_issuer_attrs:
        name_attrs.extend(extra_issuer_attrs)
    name = x509.Name(name_attrs)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(UTC))
        .not_valid_after(datetime.datetime.now(UTC) + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _generate_cert(
    ca_key,
    ca_cert,
    cn="test.example.com",
    san_names=None,
    serial_number=None,
    extra_subject_attrs=None,
):
    key = _generate_key()
    subject_attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if extra_subject_attrs:
        subject_attrs.extend(extra_subject_attrs)
    subject = x509.Name(subject_attrs)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial_number or x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(UTC))
        .not_valid_after(datetime.datetime.now(UTC) + datetime.timedelta(days=365))
    )
    if san_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_names), critical=False
        )
    cert = builder.sign(ca_key, hashes.SHA256())
    return key, cert


def _generate_crl(ca_key, ca_cert, revoked_serials=None):
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.issuer)
        .last_update(datetime.datetime.now(UTC))
        .next_update(datetime.datetime.now(UTC) + datetime.timedelta(days=30))
    )
    for serial in revoked_serials or []:
        revoked = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(datetime.datetime.now(UTC))
            .build()
        )
        builder = builder.add_revoked_certificate(revoked)
    return builder.sign(ca_key, hashes.SHA256())


class TestGetSubjectAltNames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.ca_cert = _generate_ca()

    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    def test_dns_names(self):
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            san_names=[
                x509.DNSName("test.example.com"),
                x509.DNSName("*.example.com"),
                x509.DNSName("other.example.org"),
            ],
        )
        alt_names = self.ssl_ctx._get_subject_alt_names(cert)
        self.assertEqual(
            alt_names, ["test.example.com", "*.example.com", "other.example.org"]
        )

    def test_ip_addresses(self):
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            san_names=[
                x509.IPAddress(ipaddress.IPv4Address("192.168.1.1")),
                x509.IPAddress(ipaddress.IPv6Address("::1")),
            ],
        )
        alt_names = self.ssl_ctx._get_subject_alt_names(cert)
        self.assertEqual(alt_names, ["192.168.1.1", "::1"])

    def test_mixed_san_types(self):
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            san_names=[
                x509.DNSName("test.example.com"),
                x509.IPAddress(ipaddress.IPv4Address("10.0.0.1")),
                x509.RFC822Name("admin@example.com"),
                x509.UniformResourceIdentifier("https://example.com"),
            ],
        )
        alt_names = self.ssl_ctx._get_subject_alt_names(cert)
        self.assertEqual(
            alt_names,
            [
                "test.example.com",
                "10.0.0.1",
                "admin@example.com",
                "https://example.com",
            ],
        )

    def test_no_san_extension(self):
        _, cert = _generate_cert(self.ca_key, self.ca_cert, san_names=None)
        alt_names = self.ssl_ctx._get_subject_alt_names(cert)
        self.assertEqual(alt_names, [])


class TestGetCommonNames(unittest.TestCase):
    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    def test_returns_cn_values(self):
        components = [("CN", "test.example.com"), ("O", "My Org")]
        result = self.ssl_ctx._get_common_names(components)
        self.assertEqual(result, ["test.example.com"])

    def test_multiple_cns(self):
        components = [("CN", "first.example.com"), ("CN", "second.example.com")]
        result = self.ssl_ctx._get_common_names(components)
        self.assertEqual(result, ["first.example.com", "second.example.com"])

    def test_no_cn(self):
        components = [("O", "My Org"), ("C", "US")]
        result = self.ssl_ctx._get_common_names(components)
        self.assertEqual(result, [])

    def test_empty_components(self):
        result = self.ssl_ctx._get_common_names([])
        self.assertEqual(result, [])

    def test_none_components(self):
        result = self.ssl_ctx._get_common_names(None)
        self.assertEqual(result, [])


class TestCertCrlCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.ca_cert = _generate_ca()

    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    def test_revoked_cert(self):
        _, cert = _generate_cert(self.ca_key, self.ca_cert, serial_number=0xABCD)
        self.ssl_ctx._crl_checklist = [0xABCD]
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._cert_crl_check(cert)
        self.assertIn("revoked", str(ctx.exception))

    def test_non_revoked_cert(self):
        _, cert = _generate_cert(self.ca_key, self.ca_cert, serial_number=0x1111)
        self.ssl_ctx._crl_checklist = [0x2222, 0x3333]
        self.ssl_ctx._cert_crl_check(cert)

    def test_empty_crl(self):
        _, cert = _generate_cert(self.ca_key, self.ca_cert, serial_number=0x1234)
        self.ssl_ctx._crl_checklist = []
        self.ssl_ctx._cert_crl_check(cert)

    def test_none_cert_raises(self):
        self.ssl_ctx._crl_checklist = [0x1234]
        with self.assertRaises(ValueError):
            self.ssl_ctx._cert_crl_check(None)


class TestMatchTlsName(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.ca_cert = _generate_ca()

    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    def test_cn_exact_match(self):
        _, cert = _generate_cert(self.ca_key, self.ca_cert, cn="server.example.com")
        self.ssl_ctx._match_tlsname(cert, "server.example.com")

    def test_san_dns_match(self):
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            cn="other.example.com",
            san_names=[x509.DNSName("server.example.com")],
        )
        self.ssl_ctx._match_tlsname(cert, "server.example.com")

    def test_san_wildcard_match(self):
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            cn="other.example.com",
            san_names=[x509.DNSName("*.example.com")],
        )
        self.ssl_ctx._match_tlsname(cert, "server.example.com")

    def test_no_match_raises(self):
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            cn="other.example.com",
            san_names=[x509.DNSName("wrong.example.com")],
        )
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._match_tlsname(cert, "server.example.com")
        self.assertIn("tls_name", str(ctx.exception))

    def test_no_cn_no_san_raises(self):
        key = _generate_key()
        cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "No CN Org")])
            )
            .issuer_name(self.ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(UTC))
            .not_valid_after(datetime.datetime.now(UTC) + datetime.timedelta(days=365))
            .sign(self.ca_key, hashes.SHA256())
        )
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._match_tlsname(cert, "server.example.com")
        self.assertIn("no appropriate commonName", str(ctx.exception))

    def test_none_cert_raises(self):
        with self.assertRaises(ValueError):
            self.ssl_ctx._match_tlsname(None, "server.example.com")


class TestParseCrlCert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.ca_cert = _generate_ca()

    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    def test_valid_crl_dir(self):
        crl = _generate_crl(self.ca_key, self.ca_cert, revoked_serials=[0x1234, 0x5678])
        crl_pem = crl.public_bytes(serialization.Encoding.PEM)

        with tempfile.TemporaryDirectory() as tmpdir:
            crl_path = os.path.join(tmpdir, "test.crl")
            with open(crl_path, "wb") as f:
                f.write(crl_pem)
            result = self.ssl_ctx._parse_crl_cert(tmpdir)

        self.assertIn(0x1234, result)
        self.assertIn(0x5678, result)

    def test_empty_crl_returns_empty_list(self):
        """A valid CRL with zero revocations should return [] not raise."""
        crl = _generate_crl(self.ca_key, self.ca_cert, revoked_serials=[])
        crl_pem = crl.public_bytes(serialization.Encoding.PEM)

        with tempfile.TemporaryDirectory() as tmpdir:
            crl_path = os.path.join(tmpdir, "test.crl")
            with open(crl_path, "wb") as f:
                f.write(crl_pem)
            result = self.ssl_ctx._parse_crl_cert(tmpdir)
        self.assertEqual(result, [])

    def test_no_capath_raises(self):
        with self.assertRaises(ValueError):
            self.ssl_ctx._parse_crl_cert(None)

    def test_invalid_dir_raises(self):
        with self.assertRaises(ValueError):
            self.ssl_ctx._parse_crl_cert("/nonexistent/path/12345")

    def test_non_crl_files_skipped(self):
        crl = _generate_crl(self.ca_key, self.ca_cert, revoked_serials=[0xABCD])
        crl_pem = crl.public_bytes(serialization.Encoding.PEM)

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "not_a_crl.txt"), "w") as f:
                f.write("this is not a CRL")
            crl_path = os.path.join(tmpdir, "valid.crl")
            with open(crl_path, "wb") as f:
                f.write(crl_pem)
            result = self.ssl_ctx._parse_crl_cert(tmpdir)

        self.assertIn(0xABCD, result)


class TestGetCertShortName(unittest.TestCase):
    def test_common_name(self):
        attr = x509.NameAttribute(NameOID.COMMON_NAME, "test")
        self.assertEqual(SSLContext._get_cert_short_name(attr), "CN")

    def test_organization(self):
        attr = x509.NameAttribute(NameOID.ORGANIZATION_NAME, "test")
        self.assertEqual(SSLContext._get_cert_short_name(attr), "O")

    def test_country(self):
        attr = x509.NameAttribute(NameOID.COUNTRY_NAME, "US")
        self.assertEqual(SSLContext._get_cert_short_name(attr), "C")

    def test_locality(self):
        attr = x509.NameAttribute(NameOID.LOCALITY_NAME, "test")
        self.assertEqual(SSLContext._get_cert_short_name(attr), "L")

    def test_state(self):
        attr = x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "test")
        self.assertEqual(SSLContext._get_cert_short_name(attr), "ST")

    def test_org_unit(self):
        attr = x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "test")
        self.assertEqual(SSLContext._get_cert_short_name(attr), "OU")


class TestParseProtocols(unittest.TestCase):
    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_default_offers_tlsv1_2_and_tlsv1_3(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"

        for protocols in (None, ""):
            with self.subTest(protocols=protocols):
                method, disabled = self.ssl_ctx._parse_protocols(protocols)

                self.assertEqual(method, "SSLv23_METHOD")
                self.assertEqual(set(disabled), {"TLSv1", "TLSv1.1"})

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_tlsv1_3_alone_turns_the_others_off(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"

        for protocols in ("TLSv1.3", "+TLSv1.3", "-all +TLSv1.3"):
            with self.subTest(protocols=protocols):
                method, disabled = self.ssl_ctx._parse_protocols(protocols)

                self.assertEqual(method, "SSLv23_METHOD")
                self.assertEqual(set(disabled), {"TLSv1", "TLSv1.1", "TLSv1.2"})

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_all_includes_tlsv1_3(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"

        method, disabled = self.ssl_ctx._parse_protocols("all -TLSv1 -TLSv1.1 -TLSv1.2")

        self.assertEqual(method, "SSLv23_METHOD")
        self.assertEqual(set(disabled), {"TLSv1", "TLSv1.1", "TLSv1.2"})

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_minus_tlsv1_3_turns_it_off(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"

        method, disabled = self.ssl_ctx._parse_protocols("all -TLSv1.3")
        self.assertEqual(method, "SSLv23_METHOD")
        self.assertEqual(disabled, ["TLSv1.3"])

        method, disabled = self.ssl_ctx._parse_protocols("TLSv1.2 TLSv1.3 -TLSv1.3")
        self.assertEqual(method, "TLSv1_2_METHOD")
        self.assertIn("TLSv1.3", disabled)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_older_versions_alone_turn_tlsv1_3_off(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"

        method, disabled = self.ssl_ctx._parse_protocols("TLSv1.1 TLSv1.2")

        self.assertEqual(method, "SSLv23_METHOD")
        self.assertEqual(set(disabled), {"TLSv1", "TLSv1.3"})

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_commas_separate_entries_as_in_the_server(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"

        for protocols in ("TLSv1.2,+TLSv1.3", "TLSv1.2, +TLSv1.3", "TLSv1.2 ,,TLSv1.3"):
            with self.subTest(protocols=protocols):
                method, disabled = self.ssl_ctx._parse_protocols(protocols)

                self.assertEqual(method, "SSLv23_METHOD")
                self.assertEqual(set(disabled), {"TLSv1", "TLSv1.1"})

        for protocols in ("-all,TLSv1.2", "TLSv1.2,", ",TLSv1.2"):
            with self.subTest(protocols=protocols):
                method, _ = self.ssl_ctx._parse_protocols(protocols)
                self.assertEqual(method, "TLSv1_2_METHOD")

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_names_ignore_case_as_in_the_server(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"

        method, disabled = self.ssl_ctx._parse_protocols("tlsv1.2 +TLSV1.3")
        self.assertEqual(method, "SSLv23_METHOD")
        self.assertEqual(set(disabled), {"TLSv1", "TLSv1.1"})

        method, disabled = self.ssl_ctx._parse_protocols("ALL")
        self.assertEqual(disabled, [])

        method, _ = self.ssl_ctx._parse_protocols("-All TlsV1.2 -sslv3")
        self.assertEqual(method, "TLSv1_2_METHOD")

        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._parse_protocols("sslv3")
        self.assertIn("SSLv3 not supported", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_tlsv1_3_above_a_gap_raises_as_in_the_server(self, mock_ssl):
        for protocols, missing in (
            ("TLSv1 TLSv1.3", "TLSv1.1"),
            ("TLSv1.1 TLSv1.3", "TLSv1.2"),
            ("TLSv1 TLSv1.2 TLSv1.3", "TLSv1.1"),
            ("all -TLSv1.2 +TLSv1.3", "TLSv1.2"),
            ("tlsv1.1,+tlsv1.3", "TLSv1.2"),
        ):
            with self.subTest(protocols=protocols):
                with self.assertRaises(Exception) as ctx:
                    self.ssl_ctx._parse_protocols(protocols)

                self.assertEqual(
                    str(ctx.exception),
                    f"--tls-protocols '{protocols}' allows TLSv1.3 and an older"
                    f" version but not {missing} between them - add {missing} or"
                    " remove the older version",
                )

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_all_with_a_gap_is_accepted_when_tlsv1_3_is_not_named(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"

        for protocols, disabled in (
            ("all -TLSv1.1", ["TLSv1.1"]),
            ("all -TLSv1.2", ["TLSv1.2"]),
            ("all -TLSv1.1 +TLSv1.2", ["TLSv1.1"]),
        ):
            with self.subTest(protocols=protocols):
                self.assertEqual(
                    self.ssl_ctx._parse_protocols(protocols),
                    ("SSLv23_METHOD", disabled),
                )

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_a_gap_is_accepted_when_tlsv1_3_is_named_then_removed(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"

        self.assertEqual(
            self.ssl_ctx._parse_protocols("TLSv1 +TLSv1.2 +TLSv1.3 -TLSv1.3"),
            ("SSLv23_METHOD", ["TLSv1.1", "TLSv1.3"]),
        )

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_unknown_version_raises(self, mock_ssl):
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._parse_protocols("TLSv1.2,TLSv1.4")
        self.assertEqual(str(ctx.exception), "Wrong protocol entry TLSv1.4")

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_single_tlsv1(self, mock_ssl):
        mock_ssl.TLSv1_METHOD = "TLSv1_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("TLSv1")
        self.assertEqual(method, "TLSv1_METHOD")
        self.assertIn("TLSv1.1", disabled)
        self.assertIn("TLSv1.2", disabled)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_single_tlsv1_1(self, mock_ssl):
        mock_ssl.TLSv1_1_METHOD = "TLSv1_1_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("TLSv1.1")
        self.assertEqual(method, "TLSv1_1_METHOD")
        self.assertIn("TLSv1", disabled)
        self.assertIn("TLSv1.2", disabled)

    def test_single_tlsv1_1_no_support_raises(self):
        fake_ssl = types.SimpleNamespace()
        with patch("lib.live_cluster.client.ssl_context.SSL", new=fake_ssl):
            with self.assertRaises(Exception) as ctx:
                self.ssl_ctx._parse_protocols("TLSv1.1")
        self.assertIn("No support to protocol TLSv1.1", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_single_tlsv1_2(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("TLSv1.2")
        self.assertEqual(method, "TLSv1_2_METHOD")
        self.assertIn("TLSv1", disabled)
        self.assertIn("TLSv1.1", disabled)

    def test_single_tlsv1_2_no_support_raises(self):
        fake_ssl = types.SimpleNamespace()
        with patch("lib.live_cluster.client.ssl_context.SSL", new=fake_ssl):
            with self.assertRaises(Exception) as ctx:
                self.ssl_ctx._parse_protocols("TLSv1.2")
        self.assertIn("No support to protocol TLSv1.2", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_plus_prefix(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("+TLSv1.2")
        self.assertEqual(method, "TLSv1_2_METHOD")

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_multiple_protocols_uses_sslv23(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("TLSv1 TLSv1.2")
        self.assertEqual(method, "SSLv23_METHOD")
        self.assertIn("TLSv1.1", disabled)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_all_keyword(self, mock_ssl):
        mock_ssl.SSLv23_METHOD = "SSLv23_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("all")
        self.assertEqual(method, "SSLv23_METHOD")
        self.assertEqual(disabled, [])

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_minus_all_then_add(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("-all TLSv1.2")
        self.assertEqual(method, "TLSv1_2_METHOD")

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_minus_all_alone_raises(self, mock_ssl):
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._parse_protocols("-all")
        self.assertIn("Wrong protocol entries", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_sslv2_raises(self, mock_ssl):
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._parse_protocols("SSLv2")
        self.assertIn("SSLv2 not supported", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_minus_sslv2_ignored(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("-SSLv2 TLSv1.2")
        self.assertEqual(method, "TLSv1_2_METHOD")

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_sslv3_raises(self, mock_ssl):
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._parse_protocols("SSLv3")
        self.assertIn("SSLv3 not supported", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_minus_sslv3_ignored(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("-SSLv3 TLSv1.2")
        self.assertEqual(method, "TLSv1_2_METHOD")

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_invalid_protocol_raises(self, mock_ssl):
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._parse_protocols("INVALID")
        self.assertIn("Wrong protocol entry", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_remove_before_add_silently_ignored(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("-TLSv1 TLSv1.2")
        self.assertEqual(method, "TLSv1_2_METHOD")

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_add_then_remove(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        method, disabled = self.ssl_ctx._parse_protocols("TLSv1 TLSv1.2 -TLSv1")
        self.assertEqual(method, "TLSv1_2_METHOD")
        self.assertIn("TLSv1", disabled)


class TestSetContextOptions(unittest.TestCase):
    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_always_disables_sslv2_and_sslv3(self, mock_ssl):
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        result = self.ssl_ctx._set_context_options(mock_ctx, [])
        mock_ctx.set_options.assert_any_call(0x01000000)
        mock_ctx.set_options.assert_any_call(0x02000000)
        self.assertEqual(result, mock_ctx)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_disables_tlsv1(self, mock_ssl):
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ssl.OP_NO_TLSv1 = 0x04000000
        mock_ctx = unittest.mock.MagicMock()
        self.ssl_ctx._set_context_options(mock_ctx, ["TLSv1"])
        mock_ctx.set_options.assert_any_call(0x04000000)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_disables_multiple_protocols(self, mock_ssl):
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ssl.OP_NO_TLSv1 = 0x04000000
        mock_ssl.OP_NO_TLSv1_1 = 0x10000000
        mock_ctx = unittest.mock.MagicMock()
        self.ssl_ctx._set_context_options(mock_ctx, ["TLSv1", "TLSv1.1"])
        mock_ctx.set_options.assert_any_call(0x04000000)
        mock_ctx.set_options.assert_any_call(0x10000000)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_disables_tlsv1_3(self, mock_ssl):
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ssl.OP_NO_TLSv1_3 = 0x20000000
        mock_ctx = unittest.mock.MagicMock()
        self.ssl_ctx._set_context_options(mock_ctx, ["TLSv1.3"])
        mock_ctx.set_options.assert_any_call(0x20000000)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_empty_disable_list_returns_ctx(self, mock_ssl):
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        result = self.ssl_ctx._set_context_options(mock_ctx, [])
        self.assertEqual(result, mock_ctx)


class TestNegotiatedVersion(unittest.TestCase):
    """R18 of the TLS 1.3 product specification, against a local server that
    allows only the versions given."""

    @classmethod
    def setUpClass(cls):
        cls.key, cls.cert = _generate_ca(cn="localhost")

    def _negotiate(self, protocols, lowest, highest, cipher_suite=None):
        server_ctx = SSL.Context(SSL.TLS_METHOD)
        server_ctx.set_min_proto_version(lowest)
        server_ctx.set_max_proto_version(highest)
        server_ctx.set_cipher_list(b"DEFAULT:@SECLEVEL=0")
        server_ctx.use_certificate(self.cert)
        server_ctx.use_privatekey(self.key)
        client_ctx = SSLContext(
            enable_tls=True,
            encrypt_only=True,
            protocols=protocols,
            cipher_suite=cipher_suite,
        ).ctx
        # Override openssl.cnf, so only SSLContext's own options pick the version.
        client_ctx.set_min_proto_version(SSL.TLS1_VERSION)
        if cipher_suite is None:
            client_ctx.set_cipher_list(b"DEFAULT:@SECLEVEL=2")

        client_sock, server_sock = socket.socketpair()
        server = SSL.Connection(server_ctx, server_sock)
        server.set_accept_state()
        client = SSL.Connection(client_ctx, client_sock)
        client.set_connect_state()
        thread = threading.Thread(target=self._accept, args=(server,), daemon=True)
        thread.start()

        try:
            client.do_handshake()
            return client.get_protocol_version_name()
        finally:
            client_sock.close()
            thread.join(5)
            server_sock.close()

    @staticmethod
    def _accept(server):
        try:
            server.do_handshake()
        except (SSL.Error, OSError):
            pass

    def test_tls_1_3_server(self):
        for protocols in (None, "TLSv1.3", "all", "TLSv1.2,+TLSv1.3"):
            with self.subTest(protocols=protocols):
                self.assertEqual(
                    self._negotiate(protocols, SSL.TLS1_3_VERSION, SSL.TLS1_3_VERSION),
                    "TLSv1.3",
                )

    def test_tls_1_3_server_refuses_tlsv1_2(self):
        with self.assertRaisesRegex(SSL.Error, "protocol version"):
            self._negotiate("TLSv1.2", SSL.TLS1_3_VERSION, SSL.TLS1_3_VERSION)

    def test_tls_1_2_server(self):
        for protocols in (None, "all", "TLSv1.2"):
            with self.subTest(protocols=protocols):
                self.assertEqual(
                    self._negotiate(protocols, SSL.TLS1_2_VERSION, SSL.TLS1_2_VERSION),
                    "TLSv1.2",
                )

    def test_tls_1_2_server_refuses_tlsv1_3(self):
        with self.assertRaisesRegex(SSL.Error, "protocol version"):
            self._negotiate("TLSv1.3", SSL.TLS1_2_VERSION, SSL.TLS1_2_VERSION)

    def test_default_refuses_tls_1_0_and_1_1_at_security_level_0(self):
        with self.assertRaisesRegex(SSL.Error, "protocol version"):
            self._negotiate(
                None, SSL.TLS1_VERSION, SSL.TLS1_1_VERSION, "DEFAULT:@SECLEVEL=0"
            )

    def test_all_reaches_a_tls_1_0_server_at_security_level_0(self):
        self.assertEqual(
            self._negotiate(
                "all", SSL.TLS1_VERSION, SSL.TLS1_VERSION, "DEFAULT:@SECLEVEL=0"
            ),
            "TLSv1",
        )

    def test_all_with_a_gap_reaches_tls_1_2_and_1_3_servers(self):
        for protocols, lowest, highest, expected in (
            ("all -TLSv1.1", SSL.TLS1_2_VERSION, SSL.TLS1_3_VERSION, "TLSv1.3"),
            ("all -TLSv1.1", SSL.TLS1_2_VERSION, SSL.TLS1_2_VERSION, "TLSv1.2"),
            ("all -TLSv1.2", SSL.TLS1_3_VERSION, SSL.TLS1_3_VERSION, "TLSv1.3"),
        ):
            with self.subTest(protocols=protocols, expected=expected):
                self.assertEqual(self._negotiate(protocols, lowest, highest), expected)

    def test_tlsv1_3_is_not_offered_when_left_out(self):
        for protocols in ("TLSv1.1 TLSv1.2", "all -TLSv1.3"):
            with self.subTest(protocols=protocols):
                self.assertEqual(
                    self._negotiate(protocols, SSL.TLS1_VERSION, SSL.TLS1_3_VERSION),
                    "TLSv1.2",
                )


class TestVerifyCb(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.ca_cert = _generate_ca(
            cn="Test CA",
            extra_issuer_attrs=[
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
            ],
        )

    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)
        self.ssl_ctx._crl_checklist = []
        self.ssl_ctx._crl_check = False
        self.ssl_ctx._crl_check_all = False

    def _make_mock_conn_and_cert(self, tls_name="test.example.com", serial=0x1234):
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            cn=tls_name,
            serial_number=serial,
        )
        mock_pyopenssl_cert = unittest.mock.MagicMock()
        mock_pyopenssl_cert.to_cryptography.return_value = cert
        mock_conn = unittest.mock.MagicMock()
        mock_conn.get_app_data.return_value = tls_name
        return mock_conn, mock_pyopenssl_cert

    def test_depth_zero_calls_match_tlsname(self):
        conn, cert = self._make_mock_conn_and_cert()
        result = self.ssl_ctx._verify_cb(conn, cert, 0, 0, True)
        self.assertTrue(result)
        conn.get_app_data.assert_called_once()

    def test_depth_nonzero_skips_match_tlsname(self):
        conn, cert = self._make_mock_conn_and_cert()
        result = self.ssl_ctx._verify_cb(conn, cert, 0, 1, True)
        self.assertTrue(result)
        conn.get_app_data.assert_not_called()

    def test_crl_check_at_depth_zero(self):
        conn, cert = self._make_mock_conn_and_cert(serial=0xABCD)
        self.ssl_ctx._crl_check = True
        self.ssl_ctx._crl_checklist = [0xABCD]
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._verify_cb(conn, cert, 0, 0, True)
        self.assertIn("revoked", str(ctx.exception))

    def test_crl_check_skipped_at_nonzero_depth(self):
        conn, cert = self._make_mock_conn_and_cert(serial=0xABCD)
        self.ssl_ctx._crl_check = True
        self.ssl_ctx._crl_checklist = [0xABCD]
        result = self.ssl_ctx._verify_cb(conn, cert, 0, 2, True)
        self.assertTrue(result)

    def test_crl_check_all_checks_at_any_depth(self):
        conn, cert = self._make_mock_conn_and_cert(serial=0xABCD)
        self.ssl_ctx._crl_check_all = True
        self.ssl_ctx._crl_checklist = [0xABCD]
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._verify_cb(conn, cert, 0, 5, True)
        self.assertIn("revoked", str(ctx.exception))

    def test_returns_ok_parameter(self):
        conn, cert = self._make_mock_conn_and_cert()
        self.assertTrue(self.ssl_ctx._verify_cb(conn, cert, 0, 1, True))
        self.assertFalse(self.ssl_ctx._verify_cb(conn, cert, 0, 1, False))


class TestCreateSSLContext(unittest.TestCase):
    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_disabled_tls_returns_early(self, mock_ssl):
        ssl_ctx = SSLContext.__new__(SSLContext)
        ssl_ctx._create_ssl_context(enable_tls=False)
        mock_ssl.Context.assert_not_called()

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_encrypt_only_sets_verify_none(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_NONE = 0
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        ssl_ctx._create_ssl_context(enable_tls=True, encrypt_only=True)
        mock_ctx.set_verify.assert_called_once()
        args = mock_ctx.set_verify.call_args[0]
        self.assertEqual(args[0], 0)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_full_auth_sets_verify_peer(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        ssl_ctx._create_ssl_context(enable_tls=True, encrypt_only=False)
        mock_ctx.set_verify.assert_called_once()
        args = mock_ctx.set_verify.call_args[0]
        self.assertEqual(args[0], 1 | 2)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_loads_ca_file(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        ssl_ctx._create_ssl_context(
            enable_tls=True, encrypt_only=False, cafile="/tmp/ca.pem"
        )
        mock_ctx.load_verify_locations.assert_called_once_with("/tmp/ca.pem", None)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_loads_ca_path(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        ssl_ctx._create_ssl_context(
            enable_tls=True, encrypt_only=False, capath="/tmp/ca_dir"
        )
        mock_ctx.load_verify_locations.assert_called_once_with(None, "/tmp/ca_dir")

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_bad_ca_file_raises(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ctx.load_verify_locations.side_effect = crypto.Error(
            [("", "", "bad cert")]
        )
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        with self.assertRaises(Exception) as ctx:
            ssl_ctx._create_ssl_context(
                enable_tls=True, encrypt_only=False, cafile="/bad/ca.pem"
            )
        self.assertIn("Failed to load CA certificate", str(ctx.exception))
        self.assertIn("cafile=/bad/ca.pem", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_bad_ca_path_raises_with_capath(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ctx.load_verify_locations.side_effect = crypto.Error(
            [("", "", "bad path")]
        )
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        with self.assertRaises(Exception) as ctx:
            ssl_ctx._create_ssl_context(
                enable_tls=True, encrypt_only=False, capath="/bad/dir"
            )
        self.assertIn("capath=/bad/dir", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_capath_as_file_raises(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        with tempfile.NamedTemporaryFile() as tmp:
            with self.assertRaises(Exception) as ctx:
                ssl_ctx._create_ssl_context(
                    enable_tls=True, encrypt_only=False, capath=tmp.name
                )
        self.assertIn(
            "--tls-capath must be a directory, not a file", str(ctx.exception)
        )
        mock_ctx.load_verify_locations.assert_not_called()

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_cafile_as_directory_raises(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(Exception) as ctx:
                ssl_ctx._create_ssl_context(
                    enable_tls=True, encrypt_only=False, cafile=tmpdir
                )
        self.assertIn(
            "--tls-cafile must be a file, not a directory", str(ctx.exception)
        )
        mock_ctx.load_verify_locations.assert_not_called()

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_certfile_as_directory_raises(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(Exception) as ctx:
                ssl_ctx._create_ssl_context(
                    enable_tls=True, encrypt_only=False, certfile=tmpdir
                )
        self.assertIn(
            "--tls-certfile must be a file, not a directory", str(ctx.exception)
        )
        mock_ctx.use_certificate_chain_file.assert_not_called()

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_keyfile_as_directory_raises(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(Exception) as ctx:
                ssl_ctx._create_ssl_context(
                    enable_tls=True, encrypt_only=False, keyfile=tmpdir
                )
        self.assertIn(
            "--tls-keyfile must be a file, not a directory", str(ctx.exception)
        )

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_bad_ca_with_both_cafile_and_capath(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ctx.load_verify_locations.side_effect = crypto.Error([("", "", "bad")])
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        with self.assertRaises(Exception) as ctx:
            ssl_ctx._create_ssl_context(
                enable_tls=True,
                encrypt_only=False,
                cafile="/ca.pem",
                capath="/ca_dir",
            )
        msg = str(ctx.exception)
        self.assertIn("cafile=/ca.pem", msg)
        self.assertIn("capath=/ca_dir", msg)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_loads_certfile(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        ssl_ctx._create_ssl_context(
            enable_tls=True, encrypt_only=False, certfile="/tmp/cert.pem"
        )
        mock_ctx.use_certificate_chain_file.assert_called_once_with("/tmp/cert.pem")

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_bad_certfile_raises(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ctx.use_certificate_chain_file.side_effect = crypto.Error(
            [("", "", "bad cert")]
        )
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        with self.assertRaises(Exception) as ctx:
            ssl_ctx._create_ssl_context(
                enable_tls=True, encrypt_only=False, certfile="/bad/cert.pem"
            )
        self.assertIn("Failed to load certificate chain file", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    @patch("lib.live_cluster.client.ssl_context.load_pem_private_key")
    @patch("lib.live_cluster.client.ssl_context.crypto")
    def test_loads_keyfile(self, mock_crypto, mock_load_key, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        mock_pkey = unittest.mock.MagicMock()
        mock_crypto.PKey.from_cryptography_key.return_value = mock_pkey
        key = _generate_key()
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(key_pem)
            keypath = f.name
        try:
            ssl_ctx = SSLContext.__new__(SSLContext)
            ssl_ctx._create_ssl_context(
                enable_tls=True, encrypt_only=False, keyfile=keypath
            )
            mock_ctx.use_privatekey.assert_called_once_with(mock_pkey)
        finally:
            os.unlink(keypath)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    @patch("lib.live_cluster.client.ssl_context.load_pem_private_key")
    @patch("lib.live_cluster.client.ssl_context.crypto")
    def test_keyfile_with_password(self, mock_crypto, mock_load_key, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        mock_pkey = unittest.mock.MagicMock()
        mock_crypto.PKey.from_cryptography_key.return_value = mock_pkey
        key = _generate_key()
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(key_pem)
            keypath = f.name
        try:
            ssl_ctx = SSLContext.__new__(SSLContext)
            ssl_ctx._create_ssl_context(
                enable_tls=True,
                encrypt_only=False,
                keyfile=keypath,
                keyfile_password="secret",
            )
            _, kwargs = mock_load_key.call_args
            self.assertEqual(kwargs["password"], b"secret")
        finally:
            os.unlink(keypath)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    @patch(
        "lib.live_cluster.client.ssl_context.load_pem_private_key",
        side_effect=IOError("not found"),
    )
    def test_keyfile_not_found_raises(self, mock_load_key, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        with self.assertRaises(Exception) as ctx:
            ssl_ctx._create_ssl_context(
                enable_tls=True, encrypt_only=False, keyfile="/missing/key.pem"
            )
        self.assertIn("Unable to locate key file", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    @patch(
        "lib.live_cluster.client.ssl_context.load_pem_private_key",
        side_effect=ValueError("bad key"),
    )
    def test_invalid_keyfile_raises(self, mock_load_key, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(b"not a real key")
            keypath = f.name
        try:
            ssl_ctx = SSLContext.__new__(SSLContext)
            with self.assertRaises(Exception) as ctx:
                ssl_ctx._create_ssl_context(
                    enable_tls=True, encrypt_only=False, keyfile=keypath
                )
            self.assertIn("Invalid key file or bad passphrase", str(ctx.exception))
        finally:
            os.unlink(keypath)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    @patch(
        "lib.live_cluster.client.ssl_context.load_pem_private_key",
        side_effect=TypeError("bad type"),
    )
    def test_bad_passphrase_type_error_raises(self, mock_load_key, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(b"dummy")
            keypath = f.name
        try:
            ssl_ctx = SSLContext.__new__(SSLContext)
            with self.assertRaises(Exception) as ctx:
                ssl_ctx._create_ssl_context(
                    enable_tls=True, encrypt_only=False, keyfile=keypath
                )
            self.assertIn("Invalid key file or bad passphrase", str(ctx.exception))
        finally:
            os.unlink(keypath)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    @patch("lib.live_cluster.client.ssl_context.load_pem_private_key")
    @patch("lib.live_cluster.client.ssl_context.crypto")
    def test_use_privatekey_failure_raises(self, mock_crypto, mock_load_key, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ssl.Error = SSL.Error
        mock_ctx = unittest.mock.MagicMock()
        mock_ctx.use_privatekey.side_effect = SSL.Error([("", "", "ctx reject")])
        mock_ssl.Context.return_value = mock_ctx
        mock_crypto.PKey.from_cryptography_key.return_value = unittest.mock.MagicMock()
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(b"dummy")
            keypath = f.name
        try:
            ssl_ctx = SSLContext.__new__(SSLContext)
            with self.assertRaises(Exception) as ctx:
                ssl_ctx._create_ssl_context(
                    enable_tls=True, encrypt_only=False, keyfile=keypath
                )
            self.assertIn("Failed to load private key", str(ctx.exception))
        finally:
            os.unlink(keypath)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    @patch("lib.live_cluster.client.ssl_context.load_pem_private_key")
    @patch("lib.live_cluster.client.ssl_context.crypto")
    def test_null_pkey_raises(self, mock_crypto, mock_load_key, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        mock_crypto.PKey.from_cryptography_key.return_value = None
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(b"dummy")
            keypath = f.name
        try:
            ssl_ctx = SSLContext.__new__(SSLContext)
            with self.assertRaises(Exception) as ctx:
                ssl_ctx._create_ssl_context(
                    enable_tls=True, encrypt_only=False, keyfile=keypath
                )
            self.assertIn("Failed to load private key", str(ctx.exception))
        finally:
            os.unlink(keypath)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_cipher_suite_set(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        ssl_ctx = SSLContext.__new__(SSLContext)
        ssl_ctx._create_ssl_context(
            enable_tls=True, encrypt_only=True, cipher_suite="AES256-SHA"
        )
        mock_ctx.set_cipher_list.assert_called_once_with("AES256-SHA")

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_invalid_keyfile_password_raises(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(b"dummy")
            keypath = f.name
        try:
            ssl_ctx = SSLContext.__new__(SSLContext)
            with self.assertRaises(Exception) as ctx:
                ssl_ctx._create_ssl_context(
                    enable_tls=True,
                    encrypt_only=False,
                    keyfile=keypath,
                    keyfile_password=12345,
                )
            self.assertIn("Invalid keyfile_password", str(ctx.exception))
        finally:
            os.unlink(keypath)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    @patch("lib.live_cluster.client.ssl_context.load_pem_private_key")
    @patch("lib.live_cluster.client.ssl_context.crypto")
    def test_keyfile_password_is_not_parsed(self, mock_crypto, mock_load_key, mock_ssl):
        """Sources resolve before SSLContext, which uses the password as given."""
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        mock_crypto.PKey.from_cryptography_key.return_value = unittest.mock.MagicMock()
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(b"dummy")
            keypath = f.name
        os.environ["_TEST_SSL_KEY_PWD"] = "env-secret"
        try:
            ssl_ctx = SSLContext.__new__(SSLContext)
            ssl_ctx._create_ssl_context(
                enable_tls=True,
                encrypt_only=False,
                keyfile=keypath,
                keyfile_password=" env:_TEST_SSL_KEY_PWD ",
            )
            _, kwargs = mock_load_key.call_args
            self.assertEqual(kwargs["password"], b" env:_TEST_SSL_KEY_PWD ")
        finally:
            del os.environ["_TEST_SSL_KEY_PWD"]
            os.unlink(keypath)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    @patch("lib.live_cluster.client.ssl_context.load_pem_private_key")
    @patch("lib.live_cluster.client.ssl_context.crypto")
    def test_generic_load_key_exception_raises(
        self, mock_crypto, mock_load_key, mock_ssl
    ):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ssl.Context.return_value = mock_ctx
        mock_crypto.Error = crypto.Error
        mock_load_key.side_effect = crypto.Error([("", "", "unexpected")])
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(b"dummy")
            keypath = f.name
        try:
            ssl_ctx = SSLContext.__new__(SSLContext)
            with self.assertRaises(Exception) as ctx:
                ssl_ctx._create_ssl_context(
                    enable_tls=True, encrypt_only=False, keyfile=keypath
                )
            self.assertIn("Failed to load private key", str(ctx.exception))
        finally:
            os.unlink(keypath)


class TestKeyfilePasswordIsLiteral(unittest.TestCase):
    """Sources resolve in conf before SSLContext, which takes the password as given."""

    KEY_PW = "s3cr3t-kp"

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        env = patch.dict(os.environ, {"ASADM_TEST_KP": self.KEY_PW})
        env.start()
        self.addCleanup(env.stop)
        self.passphrase_file = self.write("kp", (self.KEY_PW + "\n").encode())

    def write(self, name, data):
        path = os.path.join(self.tmpdir.name, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def encrypted_key(self, passphrase):
        pem = _generate_key().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase.encode()),
        )
        return self.write("key.pem", pem)

    def load(self, keyfile, keyfile_password):
        SSLContext.__new__(SSLContext)._create_ssl_context(
            enable_tls=True, keyfile=keyfile, keyfile_password=keyfile_password
        )

    def sources(self):
        return ("env:ASADM_TEST_KP", "file:" + self.passphrase_file)

    def test_literal_passphrase_loads_key(self):
        self.load(self.encrypted_key(self.KEY_PW), self.KEY_PW)

    def test_source_string_is_used_as_the_passphrase(self):
        for value in self.sources():
            with self.subTest(value=value):
                self.load(self.encrypted_key(value), value)

    def test_source_string_is_not_resolved(self):
        keyfile = self.encrypted_key(self.KEY_PW)

        for value in self.sources():
            with self.subTest(value=value):
                with self.assertRaises(Exception) as cm:
                    self.load(keyfile, value)

                self.assertIn("Invalid key file or bad passphrase", str(cm.exception))


class TestSSLContextInit(unittest.TestCase):
    def test_tls_disabled_ctx_is_none(self):
        ctx = SSLContext(enable_tls=False)
        self.assertIsNone(ctx.ctx)

    @patch("lib.live_cluster.client.ssl_context.HAVE_PYOPENSSL", False)
    def test_no_pyopenssl_raises(self):
        with self.assertRaises(ImportError) as ctx:
            SSLContext(enable_tls=True)
        self.assertIn("pyOpenSSL", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_encrypt_only_skips_crl(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_NONE = 0
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ssl.Context.return_value = unittest.mock.MagicMock()
        ctx = SSLContext(
            enable_tls=True,
            encrypt_only=True,
            crl_check=True,
        )
        self.assertEqual(ctx._crl_checklist, [])

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_full_auth_no_crl(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ssl.Context.return_value = unittest.mock.MagicMock()
        ctx = SSLContext(enable_tls=True, encrypt_only=False)
        self.assertEqual(ctx._crl_checklist, [])

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_full_auth_with_crl_check(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ssl.Context.return_value = unittest.mock.MagicMock()
        ca_key, ca_cert = _generate_ca()
        crl = _generate_crl(ca_key, ca_cert, revoked_serials=[0x1111, 0x2222])
        crl_pem = crl.public_bytes(serialization.Encoding.PEM)
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "crl.pem"), "wb") as f:
                f.write(crl_pem)
            ctx = SSLContext(
                enable_tls=True,
                encrypt_only=False,
                capath=tmpdir,
                crl_check=True,
            )
            self.assertIn(0x1111, ctx._crl_checklist)
            self.assertIn(0x2222, ctx._crl_checklist)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_full_auth_with_crl_check_all(self, mock_ssl):
        mock_ssl.TLSv1_2_METHOD = "TLSv1_2_METHOD"
        mock_ssl.VERIFY_PEER = 1
        mock_ssl.VERIFY_CLIENT_ONCE = 2
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ssl.Context.return_value = unittest.mock.MagicMock()
        ca_key, ca_cert = _generate_ca()
        crl = _generate_crl(ca_key, ca_cert, revoked_serials=[0x3333])
        crl_pem = crl.public_bytes(serialization.Encoding.PEM)
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "crl.pem"), "wb") as f:
                f.write(crl_pem)
            ctx = SSLContext(
                enable_tls=True,
                encrypt_only=False,
                capath=tmpdir,
                crl_check_all=True,
            )
            self.assertIn(0x3333, ctx._crl_checklist)


class TestMatchTlsNameEdgeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.ca_cert = _generate_ca()

    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    def test_cn_mismatch_single_name_raises(self):
        _, cert = _generate_cert(self.ca_key, self.ca_cert, cn="other.example.com")
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._match_tlsname(cert, "wrong.example.com")
        self.assertIn("tls_name", str(ctx.exception))

    def test_multiple_names_no_match_raises(self):
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            cn="first.example.com",
            san_names=[x509.DNSName("second.example.com")],
        )
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._match_tlsname(cert, "third.example.com")
        self.assertIn("tls_name", str(ctx.exception))

    def test_san_ip_no_dns_match_raises(self):
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            cn="nomatch.example.com",
            san_names=[x509.IPAddress(ipaddress.IPv4Address("10.0.0.1"))],
        )
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._match_tlsname(cert, "wrong.example.com")
        self.assertIn("tls_name", str(ctx.exception))

    def test_subject_read_failure_raises(self):
        fake_cert = types.SimpleNamespace()
        with self.assertRaises(ValueError) as ctx:
            self.ssl_ctx._match_tlsname(fake_cert, "test.example.com")
        self.assertIn("Failed to read certificate components", str(ctx.exception))


class TestParseCrlCertEdgeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.ca_cert = _generate_ca()

    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    def test_multiple_crl_files(self):
        crl1 = _generate_crl(self.ca_key, self.ca_cert, revoked_serials=[0x1111])
        crl2 = _generate_crl(self.ca_key, self.ca_cert, revoked_serials=[0x2222])
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "crl1.pem"), "wb") as f:
                f.write(crl1.public_bytes(serialization.Encoding.PEM))
            with open(os.path.join(tmpdir, "crl2.pem"), "wb") as f:
                f.write(crl2.public_bytes(serialization.Encoding.PEM))
            result = self.ssl_ctx._parse_crl_cert(tmpdir)
        self.assertIn(0x1111, result)
        self.assertIn(0x2222, result)

    def test_dir_with_only_invalid_files_raises(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "garbage.txt"), "w") as f:
                f.write("not a CRL at all")
            with self.assertRaises(ValueError) as ctx:
                self.ssl_ctx._parse_crl_cert(tmpdir)
            self.assertIn("No valid CRL", str(ctx.exception))

    def test_empty_dir_raises(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(ValueError) as ctx:
                self.ssl_ctx._parse_crl_cert(tmpdir)
            self.assertIn("No valid CRL", str(ctx.exception))

    def test_crl_with_many_revoked_certs(self):
        serials = list(range(100, 200))
        crl = _generate_crl(self.ca_key, self.ca_cert, revoked_serials=serials)
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "big_crl.pem"), "wb") as f:
                f.write(crl.public_bytes(serialization.Encoding.PEM))
            result = self.ssl_ctx._parse_crl_cert(tmpdir)
        for s in serials:
            self.assertIn(s, result)


class TestCertCrlCheckEdgeCases(unittest.TestCase):
    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    def test_none_serial_number_raises(self):
        mock_cert = unittest.mock.MagicMock()
        mock_cert.serial_number = None
        self.ssl_ctx._crl_checklist = [0x1234]
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._cert_crl_check(mock_cert)
        self.assertIn("No Serial Number", str(ctx.exception))


class TestSetContextOptionsEdgeCases(unittest.TestCase):
    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    @patch("lib.live_cluster.client.ssl_context.SSL")
    def test_sslv2_sslv3_disable_exception_swallowed(self, mock_ssl):
        mock_ssl.OP_NO_SSLv2 = 0x01000000
        mock_ssl.OP_NO_SSLv3 = 0x02000000
        mock_ctx = unittest.mock.MagicMock()
        mock_ctx.set_options.side_effect = AttributeError("no SSLv2 support")
        result = self.ssl_ctx._set_context_options(mock_ctx, [])
        self.assertEqual(result, mock_ctx)


class TestGetSubjectAltNamesEdgeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.ca_cert = _generate_ca()

    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    def test_directory_name_san(self):
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            san_names=[
                x509.DirectoryName(
                    x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dir-test")])
                ),
            ],
        )
        alt_names = self.ssl_ctx._get_subject_alt_names(cert)
        self.assertEqual(len(alt_names), 1)


class TestMatchTlsNameDnsMatchExceptions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.ca_cert = _generate_ca()

    def setUp(self):
        self.ssl_ctx = SSLContext.__new__(SSLContext)

    @patch("lib.live_cluster.client.ssl_context.ssl_util")
    def test_cn_dnsname_match_exception_swallowed(self, mock_ssl_util):
        mock_ssl_util.dnsname_match.side_effect = Exception("too many wildcards")
        _, cert = _generate_cert(self.ca_key, self.ca_cert, cn="*.*.example.com")
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._match_tlsname(cert, "a.b.example.com")
        self.assertIn("tls_name", str(ctx.exception))

    @patch("lib.live_cluster.client.ssl_context.ssl_util")
    def test_san_dnsname_match_exception_swallowed(self, mock_ssl_util):
        mock_ssl_util.dnsname_match.side_effect = Exception("too many wildcards")
        _, cert = _generate_cert(
            self.ca_key,
            self.ca_cert,
            cn="no-cn-match.example.com",
            san_names=[x509.DNSName("*.*.example.com")],
        )
        with self.assertRaises(Exception) as ctx:
            self.ssl_ctx._match_tlsname(cert, "a.b.example.com")
        self.assertIn("tls_name", str(ctx.exception))
