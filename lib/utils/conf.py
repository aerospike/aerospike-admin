# Copyright 2013-2025 Aerospike, Inc.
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

import errno
import json
import logging
import os
import re
import argparse
import stat
import sys
import toml
import copy
from jsonschema import ValidationError, validate
from collections.abc import Mapping

from lib.utils import password_source, secret_agent_conf
from lib.utils.constants import ADMIN_HOME, AuthMode

DEFAULTPASSWORD = "SomeRandomDefaultPassword"
ASINFO_DEFAULT_TIMEOUT = 5

logger = logging.getLogger(__name__)


class _Namespace(object):
    def __init__(self, adict):
        self.__dict__.update(adict)


# Default is local host without security / tls
# with timeout value of 1ms
_confdefault = {
    "cluster": {
        "host": "127.0.0.1",
        "services-alternate": False,
        "port": 3000,
        "user": None,
        "password": DEFAULTPASSWORD,
        "auth": AuthMode.INTERNAL,
        "tls-enable": False,
        "tls-name": "",
        "tls-cafile": "",
        "tls-capath": "",
        "tls-certfile": "",
        "tls-cipher-suite": "",
        "tls-crl-check": False,
        "tls-crl-check-all": False,
        "tls-keyfile": "",
        "tls-keyfile-password": None,
        "tls-protocols": "",
    },
    "asadm": {
        "services-alumni": False,
        "timeout": 1,
        "line-separator": False,
        "no-color": False,
        "out-file": "",
        "profile": False,
        "single-node": False,
        "json": False,
        "help": False,
        "version": False,
        "asinfo-mode": False,
        "collectinfo": False,
        "execute": False,
        "enable": False,
        "log-analyzer": False,
        "log-path": "",
    },
}

_confspec = """{
    "$schema": "http://json-schema.org/draft-04/schema#",
    "tile" : "toolsconf",
    "type" : "object",
    "additionalProperties" : true,
    "properties": {
       "cluster" : { "$ref" : "#/definitions/instance" },
       "asadm" : { "$ref" : "#/definitions/asadm" },
       "include" : {
            "type" : "object",
            "additionalProperties" : false,
            "properties" : {
                "file" : { "type" : "string" },
                "directory" : { "type": "string"}
           }
       }
    },
    "patternProperties": {
        "^cluster_.*$" : { "$ref" : "#/definitions/instance" },
        "^asadm_.*$" : { "$ref" : "#/definitions/asadm" }
    },
    "definitions" : {
        "asadm" : {
            "type" : "object",
            "properties" : {
                "services-alumni" : { "type" : "boolean" },
                "timeout" : { "type" : "integer", "minimum" : 0, "exclusiveMinimum" : true },

                "line-separator": { "type" : "boolean" },
                "no-color": { "type" : "boolean" },
                "out-file": { "type" : "string" },
                "profile": { "type" : "boolean" },
                "single-node": { "type" : "boolean" },

                "help": { "type" : "boolean" },
                "version": { "type" : "boolean" },
                "asinfo-mode": { "type" : "boolean" },
                "collectinfo": { "type" : "boolean" },
                "execute": { "type" : "boolean" },
                "enable": { "type" : "boolean" },
                "log-analyzer": { "type" : "boolean" },
                "log-analyser": { "type" : "boolean" },
                "log-path" : { "type" : "string" }
            },
            "additionalProperties" : false
        },
        "instance" : {
            "type" : "object",
            "additionalProperties" : false,
            "properties" : {
                "host" : {"type" : "string"},
                "services-alternate" : { "type" : "boolean" },
                "port" : {"type" : "integer"},
                "user" : { "type" : "string" },
                "password" : { "type" : "string" },
                "auth" : { "type" : "string" },
                "tls-enable" : { "type" : "boolean" },
                "tls-name": { "type" : "string" },
                "tls-cipher-suite" : { "type" : "string" },
                "tls-crl-check" : { "type" : "boolean" },
                "tls-crl-check-all" : { "type" : "boolean" },
                "tls-keyfile" : { "type" : "string" },
                "tls-keyfile-password" : { "type" : "string" },
                "tls-cafile" : { "type" : "string" },
                "tls-capath" : { "type" : "string" },
                "tls-certfile" : { "type" : "string" },
                "tls-protocols" : {"type" : "string" }
            }
        }
    }
}"""


def _getdefault():
    return copy.deepcopy(_confdefault)


class _AgentFiles:
    """What the config files say about the Secret Agent, in the order the
    files apply: a file, then the files it includes."""

    def __init__(self):
        self.sections = []
        self.errors = []
        self.unparsed = []


_EXPECTED_TYPE = {
    "string": "a string",
    "integer": "an integer",
    "boolean": "a boolean",
    "object": "a table",
}

# No file can be at such a path. os.stat raises ValueError for a path with a NUL.
_NO_SUCH_PATH = (FileNotFoundError, NotADirectoryError, ValueError)


def _parse_error(fname, e):
    """Never quotes a value from the file, which may be a password."""
    if isinstance(e, ValidationError):
        reason = _schema_error(e)
    elif isinstance(e, toml.TomlDecodeError):
        reason = "invalid TOML at line {} column {}".format(e.lineno, e.colno)
    else:
        reason = str(e).split("\n")[0]

    return "Config file parse error: " + str(fname) + " " + reason


def _schema_error(e):
    if e.validator == "additionalProperties":
        return e.message

    *section, key = [str(p) for p in e.path] or ["the file"]
    where = key

    if section:
        where = "{} in the [{}] config section".format(key, ".".join(section))

    if e.validator == "type" and str(e.validator_value) in _EXPECTED_TYPE:
        expected = _EXPECTED_TYPE[str(e.validator_value)]
        return "invalid value for {}, expected {}".format(where, expected)

    if e.validator == "minimum" and e.schema.get("exclusiveMinimum"):
        expected = _EXPECTED_TYPE[e.schema["type"]]
        return "invalid value for {}, expected {} greater than {}".format(
            where, expected, e.validator_value
        )

    return "invalid value for " + where


def _missing(path):
    try:
        os.stat(path)
    except _NO_SUCH_PATH:
        return True
    except OSError:
        pass

    return False


def _loadfile(fname, agent, instance, including=()):
    """Each file's selected [secret-agent] section is checked on its own and
    kept when the rest of the file fails to load. A file that cannot be parsed
    or followed, or an include that cannot be read, is recorded in
    agent.unparsed, so no secret is fetched without its agent settings. Returns
    None for a file that exists but cannot be read."""
    conf_dict = {}

    def unreadable_directory(e):
        if not isinstance(e, _NO_SUCH_PATH):
            logger.warning(
                "Config file read error : %s %s", e.filename, e.strerror or e
            )
            agent.unparsed.append(e.filename)

    def unreadable(e):
        logger.warning("Config file read error : %s %s", fname, e.strerror or e)

        if including:
            agent.unparsed.append(fname)

    try:
        os.stat(fname)
    except _NO_SUCH_PATH:
        return conf_dict
    except OSError as e:
        unreadable(e)
        return None

    path = os.path.realpath(fname)

    if path in including:
        raise ValueError("includes itself")

    try:
        with open(fname, encoding="utf-8") as f:
            conf_dict = toml.loads(f.read())

        _take_agent_section(conf_dict, fname, instance, agent)
        include_files = _include_paths(conf_dict, unreadable_directory)
    except OSError as e:
        unreadable(e)
        return None
    except Exception:
        agent.unparsed.append(fname)
        raise

    for f in include_files:
        try:
            included = _loadfile(f, agent, instance, including + (path,))
            _merge(conf_dict, included or {})
        except Exception as e:
            logger.error(_parse_error(f, e))

    validate(conf_dict, json.loads(_confspec))

    return conf_dict


def _include_paths(conf_dict, on_directory_error):
    """The files [include] names. A directory entry that is not a regular file
    is skipped, as in the C tools."""
    include = conf_dict.get("include", {})
    validate(
        {"include": include},
        {"properties": {"include": json.loads(_confspec)["properties"]["include"]}},
    )
    paths = []

    if "file" in include:
        paths.append(os.path.expanduser(include["file"]))

    if "directory" in include:
        paths += sorted(
            os.path.join(dp, f)
            for dp, _, fn in os.walk(
                os.path.expanduser(include["directory"]), onerror=on_directory_error
            )
            for f in fn
            if _loadable_entry(os.path.join(dp, f))
        )

    return paths


def _loadable_entry(path):
    """A regular file, or one that cannot be looked up, so that loading it
    reports why. A dangling link or a link loop is reported and skipped, as in
    the C tools."""
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.ELOOP):
            return True

        logger.warning("Config file read error : %s %s", path, e.strerror)
        return False


def _take_agent_section(conf_dict, fname, instance, agent):
    """Remove the [secret-agent] sections from conf_dict and keep the one
    --instance selects, checked. The others are ignored. An error is kept for
    asadm to report when the run connects."""
    sections = {
        name: conf_dict.pop(name)
        for name in list(conf_dict)
        if secret_agent_conf.is_section(name)
    }
    name, values = secret_agent_conf.file_section(sections, instance)

    try:
        agent.sections.append((name, secret_agent_conf.check_section(name, values)))
    except password_source.PasswordSourceError as e:
        agent.errors.append("Config file error: {} {}".format(fname, e))


def decode(v):
    if isinstance(v, str):
        if len(v) == 0:
            return None
        return v
    else:
        return v


def _flatten(conf_dict, instance=None):
    # _flatten global and asadm specific property
    # change all string key and value into utf-8

    asadm_conf = {}

    sections = []

    if instance is None:
        sections.append("asadm")
        sections.append("cluster")
    else:
        sections.append("cluster_" + str(instance))
        i = "asadm_" + str(instance)
        if i in conf_dict:
            sections.append(i)
        else:
            sections.append("asadm")

    for section in sections:
        if section in conf_dict.keys():
            for k, v in conf_dict[section].items():
                # Empty passwords are allowed do not interpret
                # it as None
                if k == "password":
                    asadm_conf[decode(k.replace("-", "_"))] = str(v)
                else:
                    asadm_conf[decode(k.replace("-", "_"))] = decode(v)

    # Backward compatibility: accept the British "log-analyser" spelling from
    # config files while standardizing on "log-analyzer" internally.
    if "log_analyser" in asadm_conf:
        asadm_conf.setdefault("log_analyzer", asadm_conf.pop("log_analyser"))

    return asadm_conf


def _merge(dct, merge_dct, ignore_false=False):
    for k, v in merge_dct.items():
        if k in dct and isinstance(dct[k], dict) and isinstance(merge_dct[k], Mapping):
            _merge(dct[k], merge_dct[k], ignore_false=ignore_false)
        else:
            if merge_dct[k] is not None and (
                not ignore_false or merge_dct[k] is not False
            ):
                dct[k] = merge_dct[k]


def _getseeds(conf, report=True):
    re_ipv6host = re.compile(r"^(\[.*\])$")
    re_ipv6hostport = re.compile(r"^(\[.*\]):(.*)$")
    re_ipv6hostnameport = re.compile(r"^(\[.*\]):(.*):(.*)$")
    re_ipv4hostport = re.compile(r"^(.*):(.*)$")
    re_ipv4hostnameport = re.compile(r"^(.*):(.*):(.*)$")

    # Set up default port and tls-name if not specified in
    # host string
    port = 3000
    if "port" in conf.keys() and conf["port"] is not None:
        port = conf["port"]

    tls_name = None
    if (
        "tls_name" in conf.keys()
        and conf["tls_name"] is not None
        and "tls_enable" in conf
        and conf["tls_enable"]
    ):
        tls_name = conf["tls_name"]

    if "host" in conf.keys() and conf["host"] is not None:
        seeds = []
        hosts = conf["host"].split(",")

        for host in hosts:
            try:
                m = re_ipv6hostnameport.match(host)
                if m and len(m.groups()) == 3:
                    g = m.groups()
                    seeds.append(
                        (
                            str(g[0]).strip("[]"),
                            int(g[2]),
                            tls_name if (tls_name is not None) else str(g[1]),
                        )
                    )
                    continue

                m = re_ipv6hostport.match(host)
                if m and len(m.groups()) == 2:
                    g = m.groups()
                    seeds.append((str(g[0]).strip("[]"), int(g[1]), tls_name))
                    continue

                m = re_ipv6host.match(host)
                if m and len(m.groups()) == 1:
                    g = m.groups()
                    seeds.append((str(g[0]).strip("[]"), port, tls_name))
                    continue

                m = re_ipv4hostnameport.match(host)
                if m and len(m.groups()) == 3:
                    g = m.groups()
                    seeds.append(
                        (
                            str(g[0]).strip("[]"),
                            int(g[2]),
                            tls_name if (tls_name is not None) else str(g[1]),
                        )
                    )
                    continue

                m = re_ipv4hostport.match(host)
                if m and len(m.groups()) == 2:
                    g = m.groups()
                    seeds.append((str(g[0]).strip("[]"), int(g[1]), tls_name))
                    continue

                # ipv4 host only
                seeds.append((str(host), port, tls_name))

            except Exception as e:
                if report:
                    logger.critical("Not able to parse host %s: %s", host, e)

        return seeds
    else:
        return []


def _positive_seconds(value):
    try:
        seconds = float(value)
    except ValueError:
        seconds = None

    if seconds is None or not seconds > 0:
        raise argparse.ArgumentTypeError(
            'invalid value "{}", expected a number greater than 0'.format(value)
        )

    return seconds


def loadconfig(cli_args):
    # order of loading is
    #
    # Default
    default_conf_dict = _getdefault()

    if cli_args.no_config_file and cli_args.only_config_file:
        logger.critical(
            "--no-config-file and only-config-file are mutually exclusive option. Please enable only one."
        )

    conf_dict = {}
    conffiles = []
    agent = _AgentFiles()

    if cli_args.only_config_file is not None or not cli_args.no_config_file:
        if cli_args.only_config_file is not None:
            # Load only config file.
            f = cli_args.only_config_file

            if not _missing(f):
                try:
                    loaded = _loadfile(f, agent, cli_args.instance)

                    if loaded is not None:
                        _merge(conf_dict, loaded)
                        conffiles.append(f)
                except Exception as e:
                    # Bail out of the primary file has parsing error.
                    logger.critical(_parse_error(f, e))
            else:
                logger.warning(
                    "Config file read error : " + str(f) + " " + "No such file"
                )

        elif not cli_args.no_config_file:
            # Read config file if no-config-file is not specified
            # -> /etc/aerospike/astools.conf
            # -> ./aerospike/astools.conf
            # -> user specified conf file
            conffiles = ["/etc/aerospike/astools.conf", ADMIN_HOME + "astools.conf"]
            if cli_args.config_file:
                if not _missing(cli_args.config_file):
                    conffiles.append(cli_args.config_file)
                else:
                    logger.warning(
                        "Config file read error : "
                        + str(cli_args.config_file)
                        + " "
                        + "No such file"
                    )

            for f in conffiles:
                try:
                    _merge(conf_dict, _loadfile(f, agent, cli_args.instance) or {})
                except Exception as e:
                    # Bail out of the primary file has parsing error.
                    logger.critical(_parse_error(f, e))

    asadm_dict = _flatten(default_conf_dict)
    file_dict = _flatten(conf_dict, cli_args.instance)
    _merge(asadm_dict, file_dict)

    # -> Command line
    cli_dict = vars(cli_args)

    # For boolean arguments, false is default value... so ignore it
    _merge(asadm_dict, cli_dict, ignore_false=True)

    if asadm_dict["asinfo_mode"] and cli_args.timeout is None:
        asadm_dict["timeout"] = ASINFO_DEFAULT_TIMEOUT

    asadm_dict["config_file_options"] = [
        key.replace("_", "-")
        for key in ("password", "tls_keyfile_password")
        if cli_dict.get(key) is None and file_dict.get(key) is not None
    ]

    try:
        asadm_dict["auth"] = AuthMode[asadm_dict["auth"].upper()]
    except Exception:
        logger.critical("Wrong authentication mode: " + str(asadm_dict["auth"]))

    # Kept apart from the merged options: the agent settings apply one file at a
    # time, as in the C tools, then the command line.
    asadm_dict["secret_agent_sections"] = agent.sections
    asadm_dict["sagent_config_errors"] = agent.errors
    asadm_dict["secret_agent_unparsed_files"] = agent.unparsed

    connects = asadm_dict["asinfo_mode"] or not (
        cli_args.collectinfo or cli_args.log_analyzer
    )

    # Find seed nods
    seeds = _getseeds(asadm_dict, report=connects)
    args = _Namespace(asadm_dict)

    # debug
    # print json.dumps(vars(args), indent=4)
    # print seeds

    if not cli_args.asinfo_mode:
        if cli_args.instance:
            sys.stderr.write("Instance:    " + cli_args.instance + "\n")

        if not cli_args.collectinfo:
            sys.stderr.write("Seed:        " + str(seeds) + "\n")

        if cli_args.no_config_file or not conffiles:
            sys.stderr.write("Config_file: None\n")
        else:
            sys.stderr.write("Config_file: " + ", ".join(reversed(conffiles)) + "\n")

        sys.stderr.flush()

    return args, seeds


def option_label(args, option):
    if option in getattr(args, "config_file_options", ()):
        return option + " in config file"

    return "--" + option


def _resolve_password(args, fetch_secret):
    # DEFAULTPASSWORD means prompt later.
    if args.auth == AuthMode.PKI or args.password in (None, DEFAULTPASSWORD):
        return

    label = option_label(args, "password")

    if args.user is None:
        if password_source.has_source(args.password, fetch_secret):
            logger.warning("%s: ignored because no user is set", label)

        return

    args.password = password_source.resolve(
        args.password, label, fetch_secret, max_len=password_source.PASSWORD_MAX_LEN
    )


def resolve_password_sources(args):
    fetch_secret = secret_agent_conf.fetcher(args)

    _resolve_password(args, fetch_secret)

    if (
        args.tls_enable
        and args.tls_keyfile
        and args.tls_keyfile_password not in (None, DEFAULTPASSWORD)
    ):
        args.tls_keyfile_password = resolve_keyfile_password(
            args.tls_keyfile_password,
            fetch_secret,
            option_label(args, "tls-keyfile-password"),
        )


def resolve_keyfile_password(value, fetch_secret=None, option="--tls-keyfile-password"):
    return password_source.resolve(
        value.strip(password_source.WHITESPACE),
        option,
        fetch_secret,
        max_len=password_source.TLS_KEYFILE_PASSWORD_MAX_LEN,
        first_line=True,
    )


def read_piped_password(max_len=password_source.PASSWORD_MAX_LEN):
    limit = max_len + len("\r\n") + 1
    line = sys.stdin.readline(limit)

    # A cut-off line stays as read so the length check rejects it.
    if len(line) == limit and not line.endswith("\n"):
        return line

    return line.strip(password_source.WHITESPACE)


def check_typed_password(password, auth_mode):
    if auth_mode != AuthMode.PKI:
        password_source.check_len(
            password, "--password", password_source.PASSWORD_MAX_LEN
        )


def print_config_help():
    print("\n")
    print("Usage: asadm [OPTIONS]")
    print(
        "---------------------------------------------------------------------------------------\n"
    )

    print(" -V --version         Show the version of asadm and exit")
    print(" -E --help            Show program usage.")
    print(
        " -e --execute         Execute a single or multiple asadm commands and exit. \n"
        "                      The input value is either string of ';' separated asadm \n"
        "                      commands or path of file which has asadm commands (ends with ';')."
    )
    print(
        " --enable             Run commands in privileged mode.  Must be used with the\n"
        "                      --execute option. Not allowed in interactive mode."
    )
    print(" -o --out-file        Path of file to write output of -e command[s].")
    print(" --no-color           Disable colored output.")
    print(
        " --single-node        Enable asadm mode to connect only seed node. \n"
        "                      By default asadm connects to all nodes in cluster."
    )
    print(" --collectinfo        Start asadm to run against offline collectinfo files.")
    print(
        " --log-analyzer       Start asadm in log-analyzer mode and analyze data from log files."
    )
    print(
        " -f --log-path=path   Path of cluster collectinfo file or directory \n"
        "                      containing collectinfo and system info files."
    )
    print(" -j --json            Output as JSON (experimental).")

    print_config_file_option()
    config_file_help()


def print_config_file_option():
    print("\n")
    print("Configuration File Allowed Options")
    print("----------------------------------\n")
    print("[cluster]")
    print(
        ' -h, --host=HOST      HOST is "<host1>[:<tlsname1>][:<port1>],..." \n'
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
        " --services-alternate Enable use of services-alternate instead of services in\n"
        "                      info request during cluster tending"
    )
    print(" -p, --port=PORT      Server default port. Default: 3000")
    print(
        " -U, --user=USER      User name used to authenticate with cluster. Default: none"
    )
    print(
        " -P, --password       Password used to authenticate with cluster. Default: none\n"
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
        "                      password is given. The typed password is used as is. A password\n"
        "                      piped on stdin has surrounding whitespace trimmed."
    )
    print(
        " --auth=AUTHENTICATION_MODE\n"
        "                      Authentication mode. Values: "
        + str(list(AuthMode))
        + ".\n"
        "                      Default: " + str(AuthMode.INTERNAL)
    )
    print(
        " --tls-enable         Enable TLS on connections. By default TLS is disabled."
    )
    print(
        " -t --tls-name=name   Default TLS name of host to verify for TLS connection,\n"
        "                      if not specified in host string. It is required if tls-enable\n"
        "                      is set."
    )
    print(" --tls-cafile=path    Path to a trusted CA certificate file.")
    print(" --tls-capath=path    Path to a directory of trusted CA certificates.")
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
        " --tls-keyfile=path   Path to the key for mutual authentication (if Aerospike\n"
        "                      Cluster is supporting it)."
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
        " --tls-certfile=path  Path to the chain file for mutual authentication (if\n"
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
    print_secret_agent_options()
    print("")
    print("[asadm]")
    print(
        " -s --services-alumni\n"
        "                      Enable use of services-alumni-list instead of services-list"
    )
    print(
        " --timeout=value      Set timeout value in seconds for node level operations.\n"
        "                      Default: 1 seconds"
    )
    print(
        " --enable             Run commands in privileged mode.  Must be used with the\n"
        "                      --execute option. Not allowed in interactive mode."
    )


def print_secret_agent_options():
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


def config_file_help():
    print("\n\n")
    print(
        "Default configuration files are read from the following files in the given order:\n"
        "/etc/aerospike/astools.conf ~/.aerospike/astools.conf\n"
        "The following sections are read: (cluster asadm secret-agent include)\n"
        "The following options effect configuration file behavior\n"
    )
    print(
        " --no-config-file\n"
        "                      Do not read any config file. Default: disabled"
    )
    print(
        " --instance=name\n"
        "                      Section with these instance is read. e.g in case instance \n"
        "                      `a` is specified sections cluster_a, asadm_a,\n"
        "                      secret-agent_a is read."
    )
    print(
        " --config-file=path\n"
        "                      Read this file after default configuration file."
    )
    print(
        " --only-config-file=path\n"
        "                      Read only this configuration file."
    )
    print("\n")


def create_deprecate_action(action, optional_msg=""):
    """
    Used to create a deprecated flag action. The DeprecateAction is useful for obvious reasons
    but the need to pass a BaseClass may not be.  This allows you to deprecate a flag that already
    has an action defined.  argparse does not allow multiple actions. So you could do:
    create_deprecate_action(argparse._StoreAction)

    action - A argparse.Action class not an instance.
    optional_msg - Message to be printed after deprecation warning.
    """

    class DeprecateAction(action):
        def __call__(self, parser, namespace, values, option_string=None):
            logger.warning("Argument %s is deprecated. %s", option_string, optional_msg)
            super().__call__(parser, namespace, values, option_string)

    return DeprecateAction


def get_cli_args():
    parser = argparse.ArgumentParser(add_help=False, conflict_handler="resolve")
    add_fn = parser.add_argument

    add_fn("-V", "--version", action="store_true")
    add_fn("-E", "--help", action="store_true")
    add_fn("-e", "--execute")
    add_fn("--enable", action="store_true")
    add_fn("-o", "--out-file")
    add_fn("-c", "--collectinfo", action="store_true")
    # "--log-analyser" (British spelling) is kept as a silent, backward-compatible
    # alias. "--log-analyzer" is the canonical spelling and both set log_analyzer.
    add_fn(
        "-l",
        "--log-analyzer",
        "--log-analyser",
        action="store_true",
        dest="log_analyzer",
    )
    add_fn("-f", "--log-path")
    add_fn("-j", "--json", action="store_true")
    add_fn("--no-color", action="store_true")
    add_fn("--debug", action="store_true")
    add_fn("--profile", action="store_true")
    add_fn("--single-node", action="store_true")
    add_fn("--line-separator", action="store_true")

    add_fn("-h", "--host")
    add_fn("-a", "--services-alternate", action="store_true")
    add_fn("-p", "--port", type=int)
    add_fn("-U", "--user")
    add_fn("-P", "--password", nargs="?", const=DEFAULTPASSWORD)

    add_fn("--auth")
    add_fn("--tls-enable", action="store_true")
    add_fn("--tls-cafile")
    add_fn("--tls-capath")
    add_fn("--tls-protocols")
    add_fn("--tls-cipher-suite")
    add_fn("--tls-keyfile")
    add_fn("--tls-keyfile-password", nargs="?", const=DEFAULTPASSWORD)
    add_fn("--tls-certfile")
    add_fn("--tls-crl-check", action="store_true")
    add_fn("--tls-crl-check-all", action="store_true")

    add_fn("-t", "--tls-name")
    add_fn("-s", "--services-alumni", action="store_true")
    add_fn("--timeout", type=_positive_seconds)

    add_fn("--sa-address")
    add_fn("--sa-port")
    add_fn("--sa-timeout")
    add_fn("--sa-ca-file")
    add_fn(
        "--sa-cafile",
        action=create_deprecate_action(
            argparse._StoreAction, "Use --sa-ca-file instead."
        ),
        help=argparse.SUPPRESS,
    )

    add_fn("--config-file")
    add_fn("--instance")
    add_fn("--no-config-file", action="store_true")
    add_fn("--only-config-file")

    # Old style parameter with underscore
    # And parameters which needs to be passed through
    # asinfo (they come with underscore).
    add_fn("--line_separator", action="store_true")
    add_fn("--log_analyzer", "--log_analyser", action="store_true", dest="log_analyzer")
    add_fn("--file_path", dest="log_path")
    add_fn("--asinfo_mode", action="store_true")
    add_fn("--asinfo-mode", action="store_true")
    add_fn("--out_file")
    add_fn("--no_color", action="store_true")
    add_fn("--services_alumni", action="store_true")
    add_fn("--services_alternate", action="store_true")
    add_fn("--single_node_cluster", dest="single_node", action="store_true")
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

    ### collectinfo options ###
    # Accepted for compatibility with existing scripts. Partition map data is
    # always collected (TOOLS-4157), so this has no effect.
    add_fn("--pmap", action="store_true")

    return parser.parse_args()
