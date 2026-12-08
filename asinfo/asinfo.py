#!/usr/bin/env python3

# Copyright 2008-2025 Aerospike, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License")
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
####
#
# A short utility program which pings a given host and requests the 'info' about
# either all names or a certain name
#
#

import os
import re
import sys
from subprocess import Popen, PIPE
import argparse

__version__ = "$$__version__$$"

DEFAULTPASSWORD = "SomeRandomDefaultPassword"

# The last is cryptography's Python warning when the host OpenSSL can't load its
# legacy provider; asadm still runs.
WARNINGS = re.compile(
    r"WARNING: .+: ignored because no user is set"
    r"|WARNING: Config file read error : .+"
    r"|WARNING: Login failed : Security not enabled\."
    r"|.+: Warning: OpenSSL 3's legacy provider failed to load\. .+"
)


def bytes_to_str(data):
    try:
        return data.decode("utf-8")
    except Exception:
        pass

    return data


def split_warnings(err):
    if not isinstance(err, str):
        return err, []

    errors, warnings = [], []

    for line in err.splitlines():
        (warnings if WARNINGS.fullmatch(line) else errors).append(line)

    return "\n".join(errors), warnings


def positive_seconds(value):
    try:
        seconds = float(value)
    except ValueError:
        seconds = None

    if seconds is None or not seconds > 0:
        raise argparse.ArgumentTypeError(
            'invalid value "{}", expected a number greater than 0'.format(value)
        )

    return seconds


def is_error_reply(out):
    return any(line.lower().startswith("error:") for line in out.splitlines())


def print_config_help():
    print("\n")
    print("Usage: asinfo [OPTIONS]")
    print(
        "---------------------------------------------------------------------------------------\n"
    )

    print(" -V --version         Show the version of asinfo and exit")
    print(" -E --help            Show program usage.")
    print(" -v --value           Fetch single value (Default: all).")
    print(" -l --line-separator  Print in separate lines (Default: False).")
    print(
        " --timeout=value      Set timeout value in seconds.\n"
        "                      Default: 5 seconds"
    )

    print_config_file_option()
    config_file_help()


def print_config_file_option():
    print("\n")
    print("Configuration File Allowed Options")
    print("----------------------------------\n")
    print("[cluster]")
    print(
        " -h HOST, --host=HOST\n"
        '                      HOST is "<host1>[:<tlsname1>][:<port1>],..." \n'
        "                      Server seed hostnames or IP addresses. The tlsname is \n"
        "                      only used when connecting with a secure TLS enabled \n"
        "                      server. Default: localhost:3000\n"
        '                      An IPv6 address goes in brackets: "[<ipv6>]",\n'
        '                      "[<ipv6>]:<port>" or "[<ipv6>]:<tlsname>:<port>".\n'
        "                      Examples:\n"
        "                        host1\n"
        "                        host1:3000,host2:3000\n"
        "                        192.168.1.10:cert1:3000,192.168.1.20:cert2:3000"
    )
    print(
        " -p PORT, --port=PORT \n"
        "                      Server default port. Default: 3000"
    )
    print(
        " -U USER, --user=USER \n"
        "                      User name used to authenticate with cluster. Default: none"
    )
    print(
        " -P, --password\n"
        "                      Password used to authenticate with cluster. Default: none\n"
        "                      It can be one of the following:\n"
        "                      1) Environment variable: 'env:<VAR>', used exactly as set\n"
        "                      2) Base64 encoded environment variable: 'env-b64:<VAR>'\n"
        "                      3) Base64 encoded string: 'b64:<BASE64>'\n"
        "                      4) File: 'file:<PATH>', the whole file less one trailing '\\n' or\n"
        "                         '\\r\\n'. PATH should name a regular file.\n"
        "                      5) Aerospike Secret Agent: 'secrets:<resource>:<key>'\n"
        "                      6) String: 'PASSWORD'\n"
        "                      Prefixes are case-sensitive. A base64 value may be line wrapped,\n"
        "                      and one trailing newline is dropped after decoding. A 'b64:' value\n"
        "                      on the command line is as visible as a literal password.\n"
        "                      A password that itself begins with 'env:', 'env-b64:', 'b64:',\n"
        "                      'file:' or 'secrets:' must be given as 'b64:' or typed at the\n"
        "                      prompt.\n"
        "                      The password is read only when a user is set and the auth mode is\n"
        "                      not PKI. It must be at most 63 bytes.\n"
        "                      A value fetched with 'secrets:' is used as-is.\n"
        "                      User will be prompted on command line if -P specified and no\n"
        "                      password is given. The typed password is used as is."
    )
    print(
        " --auth=AUTHENTICATION_MODE \n"
        "                      Authentication mode. Values: ['EXTERNAL', 'EXTERNAL_INSECURE', 'INTERNAL', 'PKI'].\n"
        "                      Default: INTERNAL"
    )
    print(
        " --tls-enable \n"
        "                      Enable TLS on connections. By default TLS is disabled."
    )
    # Deprecated
    # print(" --tls-encrypt-only   Disable TLS certificate verification.\n")
    print(
        " -t TLS_NAME, --tls-name=TLS_NAME \n"
        "                      Specify host tlsname."
    )
    print(
        " --tls-cafile=TLS_CAFILE <path>\n"
        "                      Path to a trusted CA certificate file."
    )
    print(
        " --tls-capath=TLS_CAPATH <path>\n"
        "                      Path to a directory of trusted CA certificates."
    )
    print(
        " --tls-protocols=TLS_PROTOCOLS\n"
        "                      Set the TLS protocol selection criteria. This format\n"
        "                      is the same as Apache's SSLProtocol documented at http\n"
        "                      s://httpd.apache.org/docs/current/mod/mod_ssl.html#ssl\n"
        "                      protocol . Commas may also separate entries, as in the\n"
        "                      server's protocols setting. 'all' means TLSv1 to TLSv1.3.\n"
        "                      Default: 'TLSv1.2,+TLSv1.3'"
    )
    print(
        " --tls-cipher-suite=TLS_CIPHER_SUITE\n"
        "                      Set the TLS cipher selection criteria. The format is\n"
        "                      the same as Open_sSL's Cipher List Format documented\n"
        "                      at https://www.openssl.org/docs/man1.0.1/apps/ciphers.\n"
        "                      html\n"
        "                      Applies to TLSv1.2 and older. Use --tls-protocols\n"
        "                      TLSv1.2 to enforce it."
    )
    print(
        " --tls-keyfile=TLS_KEYFILE <path>\n"
        "                      Path to the key for mutual authentication (if\n"
        "                      Aerospike Cluster is supporting it)."
    )
    print(
        " --tls-keyfile-password=password\n"
        "                      Password to load protected tls-keyfile.\n"
        "                      It can be one of the following:\n"
        "                      1) Environment variable: 'env:<VAR>', used exactly as set\n"
        "                      2) Base64 encoded environment variable: 'env-b64:<VAR>'\n"
        "                      3) Base64 encoded string: 'b64:<BASE64>'\n"
        "                      4) File: 'file:<PATH>', the first line of the file\n"
        "                      5) Aerospike Secret Agent: 'secrets:<resource>:<key>'\n"
        "                      6) String: 'PASSWORD'\n"
        "                      Prefixes are case-sensitive. A base64 value may be line wrapped,\n"
        "                      and one trailing newline is dropped after decoding.\n"
        "                      A password that itself begins with 'env:', 'env-b64:', 'b64:',\n"
        "                      'file:' or 'secrets:' must be given as 'b64:'.\n"
        "                      Surrounding whitespace is trimmed before the form is read. A\n"
        "                      password with surrounding whitespace must be given as 'b64:'.\n"
        "                      The password is read only when a key file is set. It must be at\n"
        "                      most 1024 bytes.\n"
        "                      A value fetched with 'secrets:' is used as-is.\n"
        "                      Default: none\n"
        "                      User will be prompted on command line if --tls-keyfile-password\n"
        "                      specified and no password is given. The typed password\n"
        "                      accepts the forms above except 'secrets:'."
    )
    print(
        " --tls-certfile=TLS_CERTFILE <path>\n"
        "                      Path to the chain file for mutual authentication (if\n"
        "                      Aerospike Cluster is supporting it)."
    )
    print(
        " --tls-crl-check      Enable CRL checking for leaf certificate. An error\n"
        "                      occurs if a valid CRL files cannot be found in\n"
        "                      tls_capath."
    )
    print(
        " --tls-crl-check-all  Enable CRL checking for entire certificate chain. An\n"
        "                      error occurs if a valid CRL files cannot be found in\n"
        "                      tls_capath."
    )
    print("")
    print("[secret-agent]")
    print(" Aerospike Secret Agent used for 'secrets:<resource>:<key>' passwords.")
    print(
        " In a config file, set these in the [secret-agent] section as sa-address,\n"
        " sa-port, sa-timeout and sa-ca-file."
    )
    print(
        ' --sa-address=HOST    HOST is "<host>[:<port>]" or "[<ipv6>][:<port>]".\n'
        "                      Secret Agent hostname or IP address.\n"
        "                      Default: 127.0.0.1:3005"
    )
    print(
        " --sa-port=PORT       Secret Agent port, 1 to 65535.\n"
        "                      Overrides a port in --sa-address.\n"
        "                      Default: 3005"
    )
    print(
        " --sa-timeout=ms      Timeout in milliseconds for Secret Agent requests, an\n"
        "                      integer from 1 to 2147483647.\n"
        "                      Default: 1000"
    )
    print(
        " --sa-ca-file=path    Path to a CA certificate file. Enables TLS to the Secret\n"
        "                      Agent and verifies its certificate against this CA. The\n"
        "                      agent's hostname or IP address must be in the certificate.\n"
        "                      Default: none"
    )
    print("")


def config_file_help():
    print("\n\n")
    print(
        "Default configuration files are read from the following files in the given order:\n"
        "/etc/aerospike/astools.conf ~/.aerospike/astools.conf\n"
        "The following sections are read: (cluster secret-agent include)\n"
        "The following options effect configuration file behavior\n"
    )
    print(
        " --no-config-file\n"
        "                      Do not read any config file. Default: disabled"
    )
    print(
        " --instance <name>\n"
        "                      Section with these instance is read. e.g in case instance \n"
        "                      `a` is specified sections cluster_a, secret-agent_a are read."
    )
    print(
        " --config-file <path>\n"
        "                      Read this file after default configuration file."
    )
    print(
        " --only-config-file <path>\n"
        "                      Read only this configuration file."
    )
    print("\n")


def get_cli_args():
    parser = argparse.ArgumentParser(add_help=False, conflict_handler="resolve")
    add_fn = parser.add_argument

    add_fn("-V", "--version", action="store_true")
    add_fn("-E", "--help", action="store_true")
    add_fn("-v", "--value")
    add_fn("-l", "--line-separator", dest="line-separator", action="store_true")

    add_fn("-h", "--host")
    add_fn("-p", "--port", type=int)
    add_fn("-U", "--user")
    add_fn("-P", "--password", nargs="?")

    add_fn("--auth")
    add_fn("-t", "--tls-name")
    add_fn("--tls-enable", dest="tls-enable", action="store_true")
    add_fn("--tls-cafile", dest="tls-cafile")
    add_fn("--tls-capath", dest="tls-capath")
    add_fn("--tls-protocols", dest="tls-protocols")
    add_fn("--tls-cipher-suite", dest="tls-cipher-suite")
    add_fn("--tls-keyfile", dest="tls-keyfile")
    add_fn(
        "--tls-keyfile-password",
        nargs="?",
        dest="tls-keyfile-password",
        const=DEFAULTPASSWORD,
    )
    add_fn("--tls-certfile", dest="tls-certfile")
    add_fn("--tls-crl-check", dest="tls-crl-check", action="store_true")
    add_fn("--tls-crl-check-all", dest="tls-crl-check-all", action="store_true")

    add_fn("--sa-address", dest="sa-address")
    add_fn("--sa-port", dest="sa-port")
    add_fn("--sa-timeout", dest="sa-timeout")
    add_fn("--sa-ca-file", dest="sa-ca-file")
    add_fn("--sa-cafile", dest="sa-cafile", help=argparse.SUPPRESS)

    add_fn("--config-file", dest="config-file")
    add_fn("--instance")
    add_fn("--no-config-file", dest="no-config-file", action="store_true")
    add_fn("--only-config-file", dest="only-config-file")

    # Old style parameter with underscore
    # Todo: deprecate old style parameters
    add_fn("--tls_name")
    add_fn("--tls_enable", action="store_true")
    add_fn("--tls_cafile")
    add_fn("--tls_capath")
    add_fn("--tls_protocols")
    add_fn("--tls_cipher_suite")
    add_fn("--tls_keyfile")
    add_fn("--tls_certfile")
    add_fn("--tls_crl_check", action="store_true")
    add_fn("--tls_crl_check_all", action="store_true")

    add_fn("--timeout", type=positive_seconds)

    return parser.parse_args()


args = get_cli_args()

if args.help:
    print_config_help()
    sys.exit(0)

if args.version:
    # Same split as asadm.py's get_version(), including its unstamped-source
    # fallback: an unbuilt checkout still holds the sed placeholder, and
    # printing that verbatim is worse than saying "development". The literal
    # matches lib/utils/constants.DEFAULT_ASADM_VERSION -- not imported,
    # because asinfo.py is stdlib-only and lib/ is only on the path in the
    # built layout, which is the one case this branch does not cover.
    if __version__.startswith("$$"):
        version, build = "development", ""
    else:
        sVersion = __version__.split("-")

        version = sVersion[0]
        build = sVersion[-1] if len(sVersion) > 1 else ""

    print("Aerospike Information Tool")
    print("Version " + version)

    # Only when there is one, matching asadm. A bare version (a GA build) has
    # no build field, and printing "Build " with nothing after it is both a
    # wart and indistinguishable -- to a grep -- from a real build line.
    if build:
        print("Build " + build)

    sys.exit(0)

# asadm warns on stderr, which asinfo treats as a failure, so warn here instead.
legacy_ca_file = vars(args).pop("sa-cafile")

if legacy_ca_file is not None:
    print(
        "WARNING: Argument --sa-cafile is deprecated. Use --sa-ca-file instead.",
        file=sys.stderr,
    )

    if getattr(args, "sa-ca-file") is None:
        setattr(args, "sa-ca-file", legacy_ca_file)

if args.value == "stats":
    args.value = "statistics"

os.environ["PATH"] = (
    os.path.dirname(os.path.realpath(sys.argv[0])) + ":" + os.getenv("PATH")
)

# asadm ( >= 0.1.22)
cmd = ["asadm", "--asinfo-mode"]
asinfo_cmd = ""

# default password in asadm is DEFAULTPASSWORD, so no need to pass default
# tls-keyfile-password is by default None in asadm, so need to pass its default
pwd_args = ["password"]

for arg, val in vars(args).items():
    if arg == "value":
        if val:
            asinfo_cmd += "'%s'" % (str(val))
    else:
        if (
            val is not None
            and val is not False
            and (arg not in pwd_args or val != DEFAULTPASSWORD)
        ):
            # If not a default values then only pass to asadm.
            cmd.append("--%s" % (str(arg)))
            if val is not True:
                # If not enable/disable argument then pass value also.
                # Some values may have space in it, to make it correct we need quotes.
                cmd.append("%s" % (val))

# asinfo works with only single node (seed node)

# final asadm command
if asinfo_cmd:
    cmd.extend(["-e", asinfo_cmd])

p = Popen(cmd, stdout=PIPE, stderr=PIPE, shell=False)

try:
    out, err = p.communicate()
except KeyboardInterrupt:
    p.kill()
    p.wait()
    sys.exit(130)

out = str(bytes_to_str(out)).strip()
err, warnings = split_warnings(bytes_to_str(err))

for warning in warnings:
    print(warning, file=sys.stderr)

if out:
    print(out)

if err:
    print(str(err), file=sys.stderr)
    sys.exit(1)

if p.returncode:
    print("ERROR: asadm exited with code %d" % p.returncode, file=sys.stderr)
    sys.exit(1)

if is_error_reply(out):
    sys.exit(1)
