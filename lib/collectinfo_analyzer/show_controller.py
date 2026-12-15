# Copyright 2021-2025 Aerospike, Inc.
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

import logging
import os
from base64 import b64decode
from lib.collectinfo_analyzer.get_controller import (
    GetAclController,
    GetClusterMetadataController,
    GetConfigController,
    GetStatisticsController,
)
from lib.live_cluster.collectusage_controller import (
    UsageUnavailable,
    older_servers_message,
    unavailable_message,
)
from lib.live_cluster.get_controller import (
    filter_jobs,
    flip_jobs_modifier_help,
    for_jobs_modifier_help,
    jobs_usage_extras,
    like_jobs_modifier_help,
    parse_jobs_mods,
    where_jobs_modifier_help,
)
from lib.utils import common, constants, usage_export, util, version
from lib.base_controller import CommandHelp, CommandName, ModifierHelp
from .collectinfo_command_controller import (
    CollectinfoCommandController,
    has_node_data,
    warn_no_data,
)

logger = logging.getLogger(__name__)


def _has_xdr_namespace_data(data: dict) -> bool:
    """Whether any dc holds a namespace; a for filter keeps a dc whose namespaces it removed."""
    return any(
        namespaces and not isinstance(namespaces, Exception)
        for nodes in data.values()
        for dcs in nodes.values()
        if isinstance(dcs, dict)
        for namespaces in dcs.values()
    )


Modifiers = constants.Modifiers
ModifierUsage = constants.ModifierUsage

for_ns_modifier_help = ModifierHelp(
    Modifiers.FOR,
    "Filter by namespace using a substring match",
)

diff_row_modifier_help = ModifierHelp(
    Modifiers.DIFF,
    "Only display rows and values that differ between nodes.",
)
diff_col_modifier_help = ModifierHelp(
    Modifiers.DIFF,
    "Only display columns and values that differ between nodes.",
)

like_stat_modifier_help = ModifierHelp(
    Modifiers.LIKE, "Filter by statistic substring match"
)
like_config_modifier_help = ModifierHelp(
    Modifiers.LIKE, "Filter by configuration parameter substring match"
)
like_stat_usage = f"{Modifiers.LIKE} <stat-substring>"
like_config_usage = f"{Modifiers.LIKE} <config-substring>"


@CommandHelp(
    "A collection of commands used to display information about the Aerospike cluster"
)
class ShowController(CollectinfoCommandController):
    def __init__(self):
        self.controller_map = {
            "distribution": ShowDistributionController,
            "pmap": ShowPmapController,
            "best-practices": ShowBestPracticesController,
            "jobs": ShowJobsController,
            "racks": ShowRacksController,
            "roster": ShowRosterController,
            "roles": ShowRolesController,
            "users": ShowUsersController,
            "user-agents": ShowUserAgentsController,
            "udfs": ShowUdfsController,
            "stop-writes": ShowStopWritesController,
            "sindex": ShowSIndexController,
            "config": ShowConfigController,
            "latencies": ShowLatenciesController,
            "statistics": ShowStatisticsController,
            "masking": ShowMaskingController,
            "usage": ShowUsageController,
        }
        self.aliases = {"stats": "statistics"}
        self.modifiers = set()


@CommandHelp(
    "Displays the bundle's usage records: one row per sample, then each namespace in the latest sample.",
    "License Usage is data used / replication factor / compression ratio, as in 'info summary'.",
    "The SC and AP columns split the totals by namespace mode. '--' means a namespace's mode was not recorded.",
    short_msg="Displays the bundle's usage records",
)
class ShowUsageController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set()

    def _servers_predate_usage_reporting(self) -> bool:
        first = version.LooseVersion(constants.SERVER_USAGE_REPORTING_FIRST_VERSION)

        return any(
            version.LooseVersion(build) < first
            for builds in self.log_handler.info_meta_data(stanza="asd_build").values()
            for build in util.filter_exceptions(builds).values()
        )

    def _namespaces(self) -> list[str]:
        return sorted(
            {
                namespace
                for nodes in self.log_handler.info_namespaces().values()
                for namespaces in util.filter_exceptions(nodes).values()
                for namespace in namespaces
            }
        )

    def _do_default(self, line):
        files = sorted(
            self.log_handler.bundle_files(
                ("_" + constants.COLLECTINFO_USAGE_FILENAME,)
            ),
            key=os.path.basename,
            reverse=True,
        )

        if not files:
            usage = (self.log_handler.collectinfo_meta.get("collection") or {}).get(
                "usage"
            )

            if self._servers_predate_usage_reporting():
                logger.warning(older_servers_message("show usage"))
            elif (
                isinstance(usage, dict)
                and usage.get("status") == "unsupported"
                and "reply" in usage
            ):
                logger.warning(
                    unavailable_message(
                        "show usage",
                        UsageUnavailable(
                            usage.get("node", ""), usage["reply"], supported=False
                        ),
                    )
                )
            else:
                warn_no_data("show usage", "usage file")

            return

        try:
            with open(files[0], "rb") as f:
                document = f.read()
        except OSError as e:
            logger.error("show usage: cannot read %s: %s", files[0], e)
            return

        try:
            data = usage_export.parse(document)
        except ValueError:
            self.view.print_result(document.decode("utf-8", "replace"))
            return

        self.view.show_usage(data, namespaces=self._namespaces())


repeat_modifier_help = ModifierHelp(
    "-r",
    "Repeat output table title and row header after every <terminal width> columns.",
    default="False",
)
flip_config_modifier = ModifierHelp(
    "--flip",
    "Flip output table to show Nodes on Y axis and config on X axis.",
)


@CommandHelp(
    "A collection of commands that display configuration settings",
    usage=f"[-r] [--flip] [{Modifiers.DIFF}] [{like_config_usage}]",
    modifiers=(
        repeat_modifier_help,
        flip_config_modifier,
        diff_row_modifier_help,
        like_config_modifier_help,
    ),
)
class ShowConfigController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set([Modifiers.LIKE, Modifiers.DIFF, Modifiers.FOR])
        self.controller_map = {"xdr": ShowConfigXDRController}
        self.getter = GetConfigController(self.log_handler)

    @CommandHelp(
        "Displays security, service, network, and namespace configuration",
    )
    def _do_default(self, line):
        self.do_security(line[:], default=True)
        self.do_service(line[:])
        self.do_network(line[:])
        self.do_namespace(line[:])

    @CommandHelp(
        "Displays security configuration",
        usage=f"[-r] [--flip] [{Modifiers.DIFF}] [{like_config_usage}]",
        modifiers=(
            repeat_modifier_help,
            flip_config_modifier,
            diff_row_modifier_help,
            like_config_modifier_help,
        ),
    )
    def do_security(self, line, default=False):
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        security_configs = self.log_handler.info_getconfig(
            stanza=constants.CONFIG_SECURITY
        )

        if not default and not has_node_data(security_configs):
            warn_no_data("show config security", "security configuration")

        for timestamp in sorted(security_configs.keys()):
            self.view.show_config(
                "Security Configuration",
                security_configs[timestamp],
                self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                timestamp=timestamp,
                **self.mods,
            )

    @CommandHelp(
        "Displays service configuration",
        usage=f"[-r] [--flip] [{Modifiers.DIFF}] [{like_config_usage}]",
        modifiers=(
            repeat_modifier_help,
            flip_config_modifier,
            diff_row_modifier_help,
            like_config_modifier_help,
        ),
    )
    def do_service(self, line):
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        service_configs = self.log_handler.info_getconfig(
            stanza=constants.CONFIG_SERVICE
        )

        if not has_node_data(service_configs):
            warn_no_data("show config service", "service configuration")

        for timestamp in sorted(service_configs.keys()):
            self.view.show_config(
                "Service Configuration",
                service_configs[timestamp],
                self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                timestamp=timestamp,
                **self.mods,
            )

    @CommandHelp(
        "Displays network configuration",
        usage=f"[-r] [--flip] [{Modifiers.DIFF}] [{like_config_usage}]",
        modifiers=(
            repeat_modifier_help,
            flip_config_modifier,
            diff_row_modifier_help,
            like_config_modifier_help,
        ),
    )
    def do_network(self, line):
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        network_configs = self.log_handler.info_getconfig(
            stanza=constants.CONFIG_NETWORK
        )

        if not has_node_data(network_configs):
            warn_no_data("show config network", "network configuration")

        for timestamp in sorted(network_configs.keys()):
            self.view.show_config(
                "Network Configuration",
                network_configs[timestamp],
                self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                timestamp=timestamp,
                **self.mods,
            )

    @CommandHelp(
        "Displays namespace configuration.",
        usage=f"[-r] [--flip] [{Modifiers.DIFF}] [{Modifiers.FOR} <ns-substring>] [{like_config_usage}]",
        modifiers=(
            repeat_modifier_help,
            flip_config_modifier,
            diff_row_modifier_help,
            for_ns_modifier_help,
            like_config_modifier_help,
        ),
    )
    def do_namespace(self, line):
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        ns_configs = self.log_handler.info_getconfig(
            stanza=constants.CONFIG_NAMESPACE, flip=True
        )

        if not any(ns_configs.values()):
            warn_no_data("show config namespace", "namespace configuration")

        for timestamp in sorted(ns_configs.keys()):
            for ns, configs in ns_configs[timestamp].items():
                self.view.show_config(
                    "%s Namespace Configuration" % (ns),
                    configs,
                    self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                    title_every_nth=title_every_nth,
                    flip_output=flip_output,
                    timestamp=timestamp,
                    **self.mods,
                )

    # pre 5.0
    @CommandHelp(
        "DEPRECATED: Replaced by 'show config xdr' Displays datacenter configuration.",
        usage=f"[-r] [--flip] [{Modifiers.DIFF}] [{like_config_usage}]",
        modifiers=(
            repeat_modifier_help,
            flip_config_modifier,
            diff_row_modifier_help,
            like_config_modifier_help,
        ),
        hide=True,
    )
    def do_dc(self, line):
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        xdr_dc_configs = self.getter.get_xdr_dcs(for_mods=self.mods["for"])

        if not has_node_data(xdr_dc_configs):
            warn_no_data(
                "show config dc", "XDR DC configuration", " ".join(self.mods["for"])
            )

        for timestamp in xdr_dc_configs.keys():
            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)
            self.view.show_xdr_dc_config(
                xdr_dc_configs[timestamp],
                cinfo_log,
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                **self.mods,
            )

        logger.warning(
            "The 'show config dc' command is deprecated. Please use 'show config xdr dc' instead."
        )


@CommandHelp(
    "A collection of commands that display xdr configuration",
    modifiers=(
        repeat_modifier_help,
        flip_config_modifier,
        diff_row_modifier_help,
        ModifierHelp(
            Modifiers.FOR,
            "Filter by datacenter or namespace substring match",
        ),
        like_config_modifier_help,
    ),
    usage=f"[-r] [--flip] [{Modifiers.DIFF}] [{Modifiers.FOR} <dc-substring>|<ns-substring>] [{like_config_usage}]",
)
class ShowConfigXDRController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["like", "diff", "for"])
        self.getter = GetConfigController(self.log_handler)

    @CommandHelp(
        "Displays xdr, xdr datacenter, and xdr namespace configuration",
    )
    def _do_default(self, line):
        """A for filter names a dc or namespace, which the xdr context has none of."""
        shown = self._do_xdr(line[:], default=True) and not self.mods["for"]
        shown = self.do_dc(line[:], default=True) or shown
        shown = self.do_namespace(line[:], default=True) or shown

        if shown:
            return

        if self.mods["for"]:
            what = "XDR DC or namespace configuration"
        else:
            what = "XDR configuration"

        warn_no_data("show config xdr", what, " ".join(self.mods["for"]))

    def _do_xdr(self, line, default=False):
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        xdr_configs = self.getter.get_xdr()
        shown = has_node_data(xdr_configs)

        if not default and not shown:
            warn_no_data("show config xdr", "XDR configuration")

        for timestamp in xdr_configs.keys():
            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)

            self.view.show_config(
                "XDR Configuration",
                xdr_configs[timestamp],
                cinfo_log,
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                timestamp=timestamp,
                **self.mods,
            )

        return shown

    @CommandHelp(
        "Displays xdr datacenter configuration",
        short_msg="Displays xdr datacenter configuration",
        modifiers=(
            repeat_modifier_help,
            flip_config_modifier,
            diff_row_modifier_help,
            ModifierHelp(Modifiers.FOR, "Filter by datacenter substring match"),
            like_config_modifier_help,
        ),
        usage=f"[-r] [--flip] [{Modifiers.DIFF}] [{Modifiers.FOR} <dc-substring>] [{like_config_usage}]",
    )
    def do_dc(self, line, default=False):
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        xdr_dc_configs = self.getter.get_xdr_dcs(for_mods=self.mods["for"])
        shown = has_node_data(xdr_dc_configs)

        if not default and not shown:
            warn_no_data(
                "show config xdr dc",
                "XDR DC configuration",
                " ".join(self.mods["for"]),
            )

        for timestamp in xdr_dc_configs.keys():
            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)
            self.view.show_xdr_dc_config(
                xdr_dc_configs[timestamp],
                cinfo_log,
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                timestamp=timestamp,
                **self.mods,
            )

        return shown

    @CommandHelp(
        "Displays xdr namespace configuration",
        modifiers=(
            repeat_modifier_help,
            flip_config_modifier,
            diff_row_modifier_help,
            ModifierHelp(
                Modifiers.FOR,
                "Filter by namespace substring match then by datacenter substring match",
            ),
            like_config_modifier_help,
        ),
        usage=f"[-r] [--flip] [{Modifiers.DIFF}] [{Modifiers.FOR} <ns-substring> [<dc-substring>]] [{like_config_usage}]",
    )
    def do_namespace(self, line, default=False):
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        xdr_ns_configs = self.getter.get_xdr_namespaces(for_mods=self.mods["for"])
        shown = _has_xdr_namespace_data(xdr_ns_configs)

        if not default and not shown:
            warn_no_data(
                "show config xdr namespace",
                "XDR namespace configuration",
                " ".join(self.mods["for"]),
            )

        for timestamp in xdr_ns_configs.keys():
            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)
            self.view.show_xdr_ns_config(
                xdr_ns_configs[timestamp],
                cinfo_log,
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                timestamp=timestamp,
                **self.mods,
            )

        return shown

    @CommandHelp(
        "Displays configured xdr filters",
        modifiers=(
            repeat_modifier_help,
            flip_config_modifier,
            diff_col_modifier_help,
            ModifierHelp(
                Modifiers.FOR,
                "Filter by datacenter substring match then by namespace substring match",
            ),
        ),
        usage=f"[-r] [--flip] [{Modifiers.DIFF}] [{Modifiers.FOR} <dc-substring> [<ns-substring>]]",
    )
    def do_filter(self, line):
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        xdr_filters = self.getter.get_xdr_filters(for_mods=self.mods["for"])

        if not has_node_data(xdr_filters):
            warn_no_data(
                "show config xdr filter", "XDR filters", " ".join(self.mods["for"])
            )

        for timestamp in xdr_filters.keys():
            self.view.show_xdr_filters(
                xdr_filters[timestamp],
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                timestamp=timestamp,
                **self.mods,
            )


@CommandHelp(
    "A collection of commands that display the distribution of object sizes",
    "and time to live for node and a namespace.",
    short_msg="A collection of commands that display the distribution of object sizes and time to live",
    usage=f"[{Modifiers.FOR} <ns-substring>]",
    modifiers=(for_ns_modifier_help,),
)
class ShowDistributionController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["for"])

    @CommandHelp("Shows the distributions of Time to Live and Object Size")
    def _do_default(self, line):
        shown = self.do_time_to_live(line, default=True)
        shown = self.do_object_size(line, default=True) or shown

        if not shown:
            warn_no_data(
                "show distribution", "distribution data", " ".join(self.mods["for"])
            )

    def _namespaces_shown(self, hist_output) -> bool:
        """Whether the view, which keeps only the namespaces matching for, renders any."""
        namespaces = util.filter_list(list(hist_output.keys()), self.mods["for"])

        return any(
            hist_output[namespace] and not isinstance(hist_output[namespace], Exception)
            for namespace in namespaces
        )

    def _do_distribution(
        self, command, what, histogram_name, title, unit, default=False
    ):
        histogram = self.log_handler.info_histogram(histogram_name)
        shown = False

        for timestamp in sorted(histogram.keys()):
            if not histogram[timestamp]:
                continue
            hist_output = common.create_histogram_output(
                histogram_name, histogram[timestamp]
            )
            shown = self._namespaces_shown(hist_output) or shown
            self.view.show_distribution(
                title,
                hist_output,
                unit,
                histogram_name,
                self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                timestamp=timestamp,
                like=self.mods["for"],
            )

        if not default and not shown:
            warn_no_data(command, what, " ".join(self.mods["for"]))

        return shown

    @CommandHelp(
        "Shows the distribution of TTLs for namespaces",
        modifiers=(for_ns_modifier_help,),
        short_msg="Displays the distribution of Object sizes for namespace",
        usage=f"[{Modifiers.FOR} <ns-substring>]",
    )
    def do_time_to_live(self, line, default=False):
        return self._do_distribution(
            "show distribution time_to_live",
            "TTL distribution data",
            "ttl",
            "TTL Distribution",
            "Seconds",
            default,
        )

    @CommandHelp(
        "Displays the distribution of Object sizes for namespaces",
        modifiers=(
            ModifierHelp(
                "-b",
                "Force to show byte-wise distribution of Object Sizes.",
                default="Record block wise distribution in percentage",
            ),
            ModifierHelp(
                "-k",
                "Maximum number of buckets to show if -b is set. It distributes objects in the same size k buckets and displays only buckets that have objects in them.",
                default="5",
            ),
            for_ns_modifier_help,
        ),
        short_msg="Displays the distribution of Object sizes for namespace",
        usage=f"[-b] [-k <num-buckets>] [{Modifiers.FOR} <ns-substring>]",
    )
    def do_object_size(self, line, default=False):
        byte_distribution = util.check_arg_and_delete_from_mods(
            line=line, arg="-b", default=False, modifiers=self.modifiers, mods=self.mods
        )
        bucket_count = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-k",
            return_type=int,
            default=5,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        command = "show distribution object_size"
        what = "object size distribution data"
        histogram_name = "objsz"
        if not byte_distribution:
            return self._do_distribution(
                command,
                what,
                histogram_name,
                "Object Size Distribution",
                "Record Blocks",
                default,
            )

        histogram = self.log_handler.info_histogram(
            histogram_name, byte_distribution=True
        )
        builds = self.log_handler.info_meta_data(stanza="asd_build")
        shown = False

        for timestamp in histogram:
            hist_output = common.create_histogram_output(
                histogram_name,
                histogram[timestamp],
                byte_distribution=True,
                bucket_count=bucket_count,
                builds=builds,
            )
            shown = self._namespaces_shown(hist_output) or shown
            self.view.show_object_distribution(
                "Object Size Distribution",
                hist_output,
                "Bytes",
                "objsz",
                bucket_count,
                True,
                self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                timestamp=timestamp,
                loganalyzer_mode=True,
                like=self.mods["for"],
            )

        if not default and not shown:
            warn_no_data(command, what, " ".join(self.mods["for"]))

        return shown


@CommandHelp(
    "Displays latency information for the Aerospike cluster.",
    modifiers=(
        for_ns_modifier_help,
        ModifierHelp(Modifiers.LIKE, "Filter by histogram name substring match"),
    ),
    short_msg="Displays the server latency histograms",
    usage=f"[{Modifiers.FOR} <ns-substring>] [like <histogram-substring>]",
)
class ShowLatenciesController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["like", "for"])

    @CommandHelp(
        "Displays latency information for Aerospike cluster.",
    )
    def _do_default(self, line):
        namespaces = {}
        if self.mods["for"]:
            namespaces = self.log_handler.info_namespaces()

        latency = self.log_handler.info_latency()

        if not has_node_data(latency):
            warn_no_data("show latencies", "latency data")

        for timestamp in sorted(latency.keys()):
            namespace_set = set()
            _latency = {}
            if timestamp in namespaces:
                for _namespace in namespaces[timestamp].values():
                    if isinstance(_namespace, Exception):
                        continue
                    namespace_set.update(_namespace)
                namespace_set = set(util.filter_list(namespace_set, self.mods["for"]))

                for node_id, node_data in latency[timestamp].items():
                    if not node_data or isinstance(node_data, Exception):
                        continue
                    if node_id not in _latency:
                        _latency[node_id] = {}
                    for hist_name, hist_data in node_data.items():
                        if not hist_data or isinstance(hist_data, Exception):
                            continue

                        if hist_name not in _latency[node_id]:
                            _latency[node_id][hist_name] = {}

                        for _type, _type_data in hist_data.items():
                            _latency[node_id][hist_name][_type] = {}
                            if _type != "namespace":
                                _latency[node_id][hist_name][_type] = _type_data
                                continue

                            for _ns, _ns_data in _type_data.items():
                                if _ns in namespace_set:
                                    _latency[node_id][hist_name][_type][_ns] = _ns_data

            else:
                _latency = latency[timestamp]

            self.view.show_latency(
                _latency,
                self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                show_ns_details=True if namespace_set else False,
                timestamp=timestamp,
                **self.mods,
            )


total_modifier_help = ModifierHelp(
    "-t",
    "Set to show total column at the end. It contains node wise sum for statistics.",
)

flip_stats_modifier_help = flip_config_modifier
flip_stats_modifier_help.msg = (
    "Flip output table to show Nodes on Y axis and config on X axis."
)


@CommandHelp(
    "A collection of commands that displays runtime statistics",
    usage=f"[-rt] [--flip] [{ModifierUsage.LIKE}]",
    modifiers=(
        total_modifier_help,
        repeat_modifier_help,
        flip_stats_modifier_help,
        like_stat_modifier_help,
    ),
)
class ShowStatisticsController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["like", "for"])
        self.controller_map = {"xdr": ShowStatisticsXDRController}
        self.getter = GetStatisticsController(
            self.log_handler
        )  # TODO: Use this getter for more than just xdr
        self.meta_getter = GetClusterMetadataController(self.log_handler)

    @CommandHelp(
        "Displays bin, set, service, and namespace statistics",
    )
    def _do_default(self, line):
        self.do_sets(line[:], default=True)
        self.do_service(line[:])
        self.do_namespace(line[:])

    @CommandHelp(
        "Displays service statistics",
        usage=f"[-rt] [--flip] [{ModifierUsage.LIKE}]",
        modifiers=(
            total_modifier_help,
            repeat_modifier_help,
            flip_stats_modifier_help,
            like_stat_modifier_help,
        ),
    )
    def do_service(self, line):
        show_total = util.check_arg_and_delete_from_mods(
            line=line, arg="-t", default=False, modifiers=self.modifiers, mods=self.mods
        )

        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        service_stats = self.log_handler.info_statistics(stanza=constants.STAT_SERVICE)

        if not has_node_data(service_stats):
            warn_no_data("show statistics service", "service statistics")

        for timestamp in sorted(service_stats.keys()):
            self.view.show_config(
                "Service Statistics",
                service_stats[timestamp],
                self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                show_total=show_total,
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                timestamp=timestamp,
                **self.mods,
            )

    @CommandHelp(
        "Displays namespace statistics",
        usage=f"[-rt] [--flip] [{Modifiers.FOR} <ns-substring>] [{ModifierUsage.LIKE}]",
        modifiers=(
            total_modifier_help,
            repeat_modifier_help,
            flip_stats_modifier_help,
            for_ns_modifier_help,
            like_stat_modifier_help,
        ),
    )
    def do_namespace(self, line):
        show_total = util.check_arg_and_delete_from_mods(
            line=line, arg="-t", default=False, modifiers=self.modifiers, mods=self.mods
        )

        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        ns_stats = self.log_handler.info_statistics(
            stanza=constants.STAT_NAMESPACE, flip=True
        )
        shown = False

        for timestamp in sorted(ns_stats.keys()):
            namespace_list = util.filter_list(
                ns_stats[timestamp].keys(), self.mods["for"]
            )
            for ns in sorted(namespace_list):
                shown = True
                stats = ns_stats[timestamp][ns]
                self.view.show_stats(
                    "%s Namespace Statistics" % (ns),
                    stats,
                    self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                    show_total=show_total,
                    title_every_nth=title_every_nth,
                    flip_output=flip_output,
                    timestamp=timestamp,
                    **self.mods,
                )

        if not shown:
            warn_no_data(
                "show statistics namespace",
                "namespace statistics",
                " ".join(self.mods["for"]),
            )

    @CommandHelp(
        "Displays set statistics",
        usage=f"[-rt] [--flip] [{Modifiers.FOR} <ns-substring> [<set-substring>]] [{ModifierUsage.LIKE}]",
        modifiers=(
            total_modifier_help,
            repeat_modifier_help,
            flip_stats_modifier_help,
            ModifierHelp(
                Modifiers.FOR,
                "Filter first by namespace substring match and then by set substring match",
            ),
            like_stat_modifier_help,
        ),
    )
    def do_sets(self, line, default=False):
        show_total = util.check_arg_and_delete_from_mods(
            line=line, arg="-t", default=False, modifiers=self.modifiers, mods=self.mods
        )

        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        set_stats = self.getter.get_sets(for_mods=self.mods["for"], flip=True)

        if not default and not any(set_stats.values()):
            warn_no_data(
                "show statistics sets", "set statistics", " ".join(self.mods["for"])
            )

        for timestamp in sorted(set_stats.keys()):
            for key, stats in set_stats[timestamp].items():
                ns, set_ = key
                self.view.show_stats(
                    "%s %s Set Statistics" % (ns, set_),
                    stats,
                    self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                    show_total=show_total,
                    title_every_nth=title_every_nth,
                    flip_output=flip_output,
                    timestamp=timestamp,
                    **self.mods,
                )

    @CommandHelp(
        "Displays bin statistics",
        usage=f"[-rt] [--flip] [{Modifiers.FOR} <ns-substring>] [{ModifierUsage.LIKE}]",
        modifiers=(
            total_modifier_help,
            repeat_modifier_help,
            flip_stats_modifier_help,
            for_ns_modifier_help,
            like_stat_modifier_help,
        ),
    )
    def do_bins(self, line):
        show_total = util.check_arg_and_delete_from_mods(
            line=line, arg="-t", default=False, modifiers=self.modifiers, mods=self.mods
        )

        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        builds = self.meta_getter.get_builds()

        for timestamp in sorted(builds.keys()):
            nodes_builds = builds[timestamp]
            if any(
                [
                    version.LooseVersion(build)
                    >= version.LooseVersion(constants.SERVER_INFO_BINS_REMOVAL_VERSION)
                    for build in nodes_builds.values()
                ]
            ):
                logger.error(
                    f"Server version {constants.SERVER_INFO_BINS_REMOVAL_VERSION} removed namespace bin-name limits and statistics."
                )

        new_bin_stats = self.log_handler.info_statistics(
            stanza=constants.STAT_BINS, flip=True
        )
        shown = False

        for timestamp in sorted(new_bin_stats.keys()):
            if not new_bin_stats[timestamp] or isinstance(
                new_bin_stats[timestamp], Exception
            ):
                continue

            namespace_set = set(
                util.filter_list(new_bin_stats[timestamp].keys(), self.mods["for"])
            )

            for ns, stats in new_bin_stats[timestamp].items():
                if ns not in namespace_set:
                    continue

                shown = True
                self.view.show_stats(
                    "%s Bin Statistics" % (ns),
                    stats,
                    self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                    show_total=show_total,
                    title_every_nth=title_every_nth,
                    flip_output=flip_output,
                    timestamp=timestamp,
                    **self.mods,
                )

        if not shown:
            warn_no_data(
                "show statistics bins", "bin statistics", " ".join(self.mods["for"])
            )

    # pre 5.0
    @CommandHelp(
        "DEPRECATED: Replaced by 'show statistics xdr dc.' Displays datacenter statistics.",
        usage=f"[-rt] [--flip] [{ModifierUsage.LIKE}]",
        modifiers=(
            total_modifier_help,
            repeat_modifier_help,
            flip_stats_modifier_help,
            like_stat_modifier_help,
        ),
        hide=True,
    )
    def do_dc(self, line):
        show_total = util.check_arg_and_delete_from_mods(
            line=line, arg="-t", default=False, modifiers=self.modifiers, mods=self.mods
        )

        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        xdr_dc_stats = self.getter.get_xdr_dcs()

        if not has_node_data(xdr_dc_stats):
            warn_no_data("show statistics dc", "XDR DC statistics")

        for timestamp in xdr_dc_stats.keys():
            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)

            self.view.show_xdr_dc_stats(
                xdr_dc_stats[timestamp],
                cinfo_log,
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                show_total=show_total,
                timestamp=timestamp,
                **self.mods,
            )

        logger.warning(
            "'show statistics dc' is deprecated. Please use 'show statistics xdr dc' instead."
        )

    @CommandHelp(
        "Displays sindex statistics",
        usage=f"[-rt] [--flip] [{Modifiers.FOR} <ns-substring> [<sindex-substring>]] [{ModifierUsage.LIKE}]",
        modifiers=(
            total_modifier_help,
            repeat_modifier_help,
            flip_stats_modifier_help,
            ModifierHelp(
                Modifiers.FOR,
                "Filter first by namespace substring and then by sindex substring",
            ),
            like_stat_modifier_help,
        ),
    )
    def do_sindex(self, line):
        show_total = util.check_arg_and_delete_from_mods(
            line=line, arg="-t", default=False, modifiers=self.modifiers, mods=self.mods
        )

        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        sindex_stats = self.log_handler.info_statistics(
            stanza=constants.STAT_SINDEX, flip=True
        )
        shown = False

        for timestamp in sorted(sindex_stats.keys()):
            if not sindex_stats[timestamp] or isinstance(
                sindex_stats[timestamp], Exception
            ):
                continue

            namespace_set = {
                ns_set_sindex.split()[0]
                for ns_set_sindex in sindex_stats[timestamp].keys()
            }
            try:
                namespace_set = set(
                    util.filter_list(namespace_set, self.mods["for"][:1])
                )
            except Exception:
                pass

            sindex_set = {
                ns_set_sindex.split()[2]
                for ns_set_sindex in sindex_stats[timestamp].keys()
            }
            try:
                sindex_set = set(util.filter_list(sindex_set, self.mods["for"][1:2]))
            except Exception:
                pass

            for sindex, stats in sindex_stats[timestamp].items():
                ns, set_, si = sindex.split()
                if ns not in namespace_set or si not in sindex_set:
                    continue

                shown = True
                self.view.show_stats(
                    "%s SIndex Statistics" % (sindex),
                    stats,
                    self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                    show_total=show_total,
                    title_every_nth=title_every_nth,
                    flip_output=flip_output,
                    timestamp=timestamp,
                    **self.mods,
                )

        if not shown:
            warn_no_data(
                "show statistics sindex",
                "sindex statistics",
                " ".join(self.mods["for"]),
            )


@CommandHelp(
    "A collection of commands that display xdr statistics for different contexts",
    usage=f"[-rt] [--flip] [{Modifiers.DIFF}] [{Modifiers.FOR} <dc>|<ns>]] [{ModifierUsage.LIKE}]",
    modifiers=(
        total_modifier_help,
        repeat_modifier_help,
        flip_stats_modifier_help,
        diff_row_modifier_help,
        like_stat_modifier_help,
        ModifierHelp(
            Modifiers.FOR, "Filter by datacenter or namespace substring match"
        ),
    ),
)
class ShowStatisticsXDRController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["like", "diff", "for"])
        self.getter = GetStatisticsController(self.log_handler)

    @CommandHelp(
        "Displays xdr, xdr datacenter, and xdr namespace statistics",
    )
    def _do_default(self, line):
        """A for filter names a dc or namespace, which the xdr context has none of."""
        shown = self._do_xdr(line[:]) and not self.mods["for"]
        shown = self.do_dc(line[:], default=True) or shown
        shown = self.do_namespace(line[:], default=True) or shown

        if shown:
            return

        if self.mods["for"]:
            what = "XDR DC or namespace statistics"
        else:
            what = "XDR statistics"

        warn_no_data("show statistics xdr", what, " ".join(self.mods["for"]))

    def _do_xdr(self, line):
        show_total = util.check_arg_and_delete_from_mods(
            line=line, arg="-t", default=False, modifiers=self.modifiers, mods=self.mods
        )
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        xdr_stats = self.getter.get_xdr()

        for timestamp in xdr_stats.keys():
            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)

            # There are no XDR level stats for XDR 5. This will not print anything
            # if it is empty
            self.view.show_stats(
                "XDR Statistics",
                xdr_stats[timestamp],
                cinfo_log,
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                show_total=show_total,
                timestamp=timestamp,
                **self.mods,
            )

        return has_node_data(xdr_stats)

    @CommandHelp(
        "Displays xdr datacenter statistics",
        usage=f"[-rt] [--flip] [{Modifiers.DIFF}] [{Modifiers.FOR} <dc-substring>]] [{ModifierUsage.LIKE}]",
        modifiers=(
            total_modifier_help,
            repeat_modifier_help,
            flip_stats_modifier_help,
            diff_row_modifier_help,
            like_stat_modifier_help,
            ModifierHelp(Modifiers.FOR, "Filter by datacenter substring match"),
        ),
    )
    def do_dc(self, line, default=False):
        show_total = util.check_arg_and_delete_from_mods(
            line=line, arg="-t", default=False, modifiers=self.modifiers, mods=self.mods
        )
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        xdr_dc_stats = self.getter.get_xdr_dcs(for_mods=self.mods["for"])
        shown = has_node_data(xdr_dc_stats)

        if not default and not shown:
            warn_no_data(
                "show statistics xdr dc",
                "XDR DC statistics",
                " ".join(self.mods["for"]),
            )

        for timestamp in xdr_dc_stats.keys():
            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)

            self.view.show_xdr_dc_stats(
                xdr_dc_stats[timestamp],
                cinfo_log,
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                show_total=show_total,
                timestamp=timestamp,
                **self.mods,
            )

        return shown

    @CommandHelp(
        "Displays xdr namespace statistics",
        usage=f"[-rt] [--flip] [--by-dc] [{Modifiers.DIFF}] [{Modifiers.FOR} <dc-substring> [<ns-substring>]] [{ModifierUsage.LIKE}]",
        modifiers=(
            total_modifier_help,
            repeat_modifier_help,
            flip_stats_modifier_help,
            ModifierHelp(
                "--by-dc",
                "Display each datacenter as a new table rather than each namespace. This makes it easier to identify issues belonging to a particular namespace.",
                default="False",
            ),
            diff_row_modifier_help,
            like_stat_modifier_help,
            ModifierHelp(
                Modifiers.FOR,
                "Filter first by datacenter and then by namespace substring match",
            ),
        ),
    )
    def do_namespace(self, line, default=False):
        show_total = util.check_arg_and_delete_from_mods(
            line=line, arg="-t", default=False, modifiers=self.modifiers, mods=self.mods
        )
        title_every_nth = util.get_arg_and_delete_from_mods(
            line=line,
            arg="-r",
            return_type=int,
            default=0,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        by_dc = util.check_arg_and_delete_from_mods(
            line=line,
            arg="--by-dc",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        xdr_ns_stats = self.getter.get_xdr_namespaces(for_mods=self.mods["for"])
        shown = _has_xdr_namespace_data(xdr_ns_stats)

        if not default and not shown:
            warn_no_data(
                "show statistics xdr namespace",
                "XDR namespace statistics",
                " ".join(self.mods["for"]),
            )

        for timestamp in xdr_ns_stats.keys():
            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)

            self.view.show_xdr_ns_stats(
                xdr_ns_stats[timestamp],
                cinfo_log,
                title_every_nth=title_every_nth,
                flip_output=flip_output,
                show_total=show_total,
                by_dc=by_dc,
                timestamp=timestamp,
                **self.mods,
            )

        return shown


@CommandHelp("Displays partition map analysis of Aerospike cluster.")
class ShowPmapController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set()

    def _do_default(self, line):
        pmap_data = self.log_handler.info_pmap()

        if not has_node_data(pmap_data):
            warn_no_data("show pmap", "partition map data")

        for timestamp in sorted(pmap_data.keys()):
            if not has_node_data({timestamp: pmap_data[timestamp]}):
                continue

            self.view.show_pmap(
                pmap_data[timestamp],
                self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                timestamp=timestamp,
            )


@CommandHelp(
    "A collection of commands that display user configuration and statistics",
    usage="[<username>]",
    modifiers=(ModifierHelp("user", "Display output for a single user."),),
)
class ShowUsersController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["like"])
        self.controller_map = {"statistics": ShowUsersStatsController}
        self.getter = GetAclController(self.log_handler)

    @CommandHelp(
        "Displays users and their assigned roles and quotas",
    )
    def _do_default(self, line):
        user = None

        if line and line[0] not in self.modifiers:
            user = line.pop(0)

        users_data = None

        if user is None:
            users_data = self.getter.get_users(nodes="principal")
        else:
            users_data = self.getter.get_user(user, nodes="principal")

        shown = False

        for timestamp in sorted(users_data.keys()):
            if not users_data[timestamp]:
                continue

            data = list(users_data[timestamp].values())[0]
            shown = shown or any(util.filter_list(list(data), self.mods["like"]))
            self.view.show_users(data, timestamp=timestamp, **self.mods)

        if shown:
            return

        if user and not has_node_data(users_data):
            warn_no_data("show users", f"user named '{user}'")
        else:
            warn_no_data("show users", "users", " ".join(self.mods["like"]))


@CommandHelp(
    "Displays users, open connections, and quota usage for the Aerospike cluster.",
    modifiers=(ModifierHelp("user", "Display output for a single user."),),
    short_msg="Displays users, open connections, and quota usage",
    usage="[<username>]",
)
class ShowUsersStatsController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["like"])
        self.getter = GetAclController(self.log_handler)

    async def _do_default(self, line):
        user = None

        if line and line[0] not in self.modifiers:
            user = line.pop(0)

        users_data = None

        if user is None:
            users_data = self.getter.get_users()
        else:
            users_data = self.getter.get_user(user)

        shown = False

        for timestamp in sorted(users_data.keys()):
            usernames = [
                name
                for node_users in users_data[timestamp].values()
                for name in node_users
            ]

            if not any(util.filter_list(usernames, self.mods["like"])):
                continue

            shown = True
            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)

            self.view.show_users_stats(
                cinfo_log, users_data[timestamp], timestamp=timestamp, **self.mods
            )

        if shown:
            return

        if user and not has_node_data(users_data):
            warn_no_data("show users statistics", f"user named '{user}'")
        else:
            warn_no_data("show users statistics", "users", " ".join(self.mods["like"]))


@CommandHelp(
    "Displays roles and their assigned privileges, allowlist, and quotas for the Aerospike cluster.",
    modifiers=(ModifierHelp("role", "Display output for a single role"),),
    short_msg="Displays roles and their assigned privileges, allowlist, and quotas",
    usage="[role]",
)
class ShowRolesController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["like"])

    def _do_default(self, line):
        roles_data = self.log_handler.admin_acl(stanza=constants.ADMIN_ROLES)

        if not has_node_data(roles_data):
            warn_no_data("show roles", "roles")

        for timestamp in sorted(roles_data.keys()):
            if not roles_data[timestamp]:
                continue

            data = list(roles_data[timestamp].values())[0]
            self.view.show_roles(data, timestamp=timestamp, **self.mods)


@CommandHelp(
    "Displays UDF modules along with metadata.",
    modifiers=(
        ModifierHelp(Modifiers.LIKE, "Filter UDFs by name using a substring match"),
    ),
    usage=f"[{ModifierUsage.LIKE}]",
)
class ShowUdfsController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["like"])

    def _do_default(self, line):
        # Show all UDFs
        udf_data = self.log_handler.info_meta_data(stanza=constants.METADATA_UDF)

        if not has_node_data(udf_data):
            warn_no_data("show udfs", "UDF modules")

        for timestamp in sorted(udf_data.keys()):
            if not udf_data[timestamp]:
                continue

            node_id_to_ip = self.log_handler.get_node_id_to_ip_mapping(timestamp)
            principal_id = self.log_handler.get_principal(timestamp)

            try:
                principal_ip = node_id_to_ip[principal_id]
                data = udf_data[timestamp][principal_ip]
                self.view.show_udfs(data, timestamp=timestamp, **self.mods)
            except KeyError:
                data = list(udf_data[timestamp].values())[0]
                self.view.show_udfs(data, timestamp=timestamp, **self.mods)
                logger.warning(
                    f"No UDF data found for principal node {principal_id}. Using a random node instead."
                )


@CommandHelp(
    "Displays secondary indexes and static metadata.",
    modifiers=(
        ModifierHelp(Modifiers.LIKE, "Filter indexes by name using a substring match"),
    ),
    usage=f"[{ModifierUsage.LIKE}]",
)
class ShowSIndexController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["like"])

    def _do_default(self, line):
        sindexes_data = self.log_handler.info_statistics(stanza=constants.STAT_SINDEX)

        if not has_node_data(sindexes_data):
            warn_no_data("show sindex", "secondary indexes")

        for timestamp in sorted(sindexes_data.keys()):
            if not sindexes_data[timestamp]:
                continue

            node_id_to_ip = self.log_handler.get_node_id_to_ip_mapping(timestamp)
            principal_id = self.log_handler.get_principal(timestamp)

            try:
                principal_ip = node_id_to_ip[principal_id]
                data = sindexes_data[timestamp][principal_ip]
                formatted_data = list(data.values())
                self.view.show_sindex(formatted_data, timestamp=timestamp, **self.mods)
            except KeyError:
                data = list(sindexes_data[timestamp].values())[0]
                formatted_data = list(data.values())
                self.view.show_sindex(formatted_data, timestamp=timestamp, **self.mods)
                logger.warning(
                    f"No sindex data found for principal node {principal_id}. Using a random node instead."
                )


@CommandHelp(
    'Displays roster information per node. For easier viewing run "page on" first.',
    modifiers=(
        ModifierHelp(
            "--flip", "Flip output table to show nodes on X axis and roster on Y axis."
        ),
        diff_col_modifier_help,
        for_ns_modifier_help,
    ),
    usage=f"[--flip] [{Modifiers.DIFF}] [{Modifiers.FOR} <ns-substring>]",
    short_msg="Displays roster information per node",
)
class ShowRosterController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["like", "diff", "for"])

    def _do_default(self, line):
        flip_output = util.check_arg_and_delete_from_mods(
            line=line,
            arg="-flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        ) or util.check_arg_and_delete_from_mods(
            line=line,
            arg="--flip",
            default=False,
            modifiers=self.modifiers,
            mods=self.mods,
        )

        roster_configs = self.log_handler.info_getconfig(stanza=constants.CONFIG_ROSTER)

        if not has_node_data(roster_configs):
            warn_no_data("show roster", "roster data")

        for timestamp in roster_configs:
            self.view.show_roster(
                roster_configs[timestamp],
                self.log_handler.get_cinfo_log_at(timestamp=timestamp),
                flip=flip_output,
                **self.mods,
            )


@CommandHelp(
    'Displays any of Aerospike\'s violated "best-practices".',
)
class ShowBestPracticesController(CollectinfoCommandController):
    def __init__(self):
        pass

    def _do_default(self, line):
        best_practices = self.log_handler.info_meta_data(
            stanza=constants.METADATA_PRACTICES
        )

        if not any(
            isinstance(failed, list)
            for nodes in best_practices.values()
            for failed in nodes.values()
        ):
            warn_no_data("show best-practices", "best-practices data")

        for timestamp in sorted(best_practices.keys()):
            if not best_practices[timestamp]:
                continue

            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)

            self.view.show_best_practices(
                cinfo_log, best_practices[timestamp], timestamp=timestamp, **self.mods
            )


@CommandHelp(
    "A collection of commands that display jobs and associated metadata",
)
class ShowJobsController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set([Modifiers.LIKE, Modifiers.FOR, "trid"])

    @CommandHelp(
        "Displays scans, queries, and sindex-builder jobs.",
    )
    def _do_default(self, line):
        shown = self.do_scans(line[:], default=True)
        shown = self.do_queries(line[:], default=True) or shown
        shown = self.do_sindex_builder(line[:], default=True) or shown

        if not shown:
            filtered = self.mods[Modifiers.FOR] or any(
                arg in line for arg in ("-where", "--where")
            )
            warn_no_data("show jobs", "jobs", "the given filters" if filtered else "")

    def _job_helper(self, module, title, line, default=False):
        flip_output, where = parse_jobs_mods(line, self.modifiers, self.mods)
        for_mods = self.mods[Modifiers.FOR]

        jobs_data = self.log_handler.info_meta_data(stanza=constants.METADATA_JOBS)
        shown = False

        for timestamp in sorted(jobs_data.keys()):
            if not jobs_data[timestamp]:
                continue

            jobs_data = util.flip_keys(jobs_data[timestamp])
            scan_data = jobs_data.get(module)
            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)

            scan_data = filter_jobs(scan_data, for_mods=for_mods, where=where)
            shown = shown or has_node_data({timestamp: scan_data or {}})

            self.view.show_jobs(
                title,
                cinfo_log,
                scan_data,
                flip_output=flip_output,
                **self.mods,
            )

        if not shown and not default:
            warn_no_data(
                "show jobs",
                title.lower(),
                "the given filters" if for_mods or where else "",
            )

        return shown

    @CommandHelp(
        f'Displays scan jobs. For easier viewing run "page on" first. Removed in server v. {constants.SERVER_QUERIES_ABORT_ALL_FIRST_VERSION} and later.',
        modifiers=(
            flip_jobs_modifier_help,
            where_jobs_modifier_help,
            for_jobs_modifier_help,
            like_jobs_modifier_help,
            ModifierHelp("trid", "List of transaction IDs to filter for."),
        ),
        usage=f"{jobs_usage_extras} [trid <trid1> [<trid2>]]",
        short_msg=f"Displays scan jobs. Removed in server v. {constants.SERVER_QUERIES_ABORT_ALL_FIRST_VERSION} and later",
    )
    def do_scans(self, line, default=False):
        return self._job_helper(constants.JobType.SCAN, "Scan Jobs", line, default)

    @CommandHelp(
        'Displays query jobs. For easier viewing run "page on" first.',
        modifiers=(
            flip_jobs_modifier_help,
            where_jobs_modifier_help,
            for_jobs_modifier_help,
            like_jobs_modifier_help,
            ModifierHelp("trid", "List of transaction IDs to filter for."),
        ),
        usage=f"{jobs_usage_extras} [trid <trid1> [<trid2>]]",
        short_msg="Displays query jobs",
    )
    def do_queries(self, line, default=False):
        return self._job_helper(constants.JobType.QUERY, "Query Jobs", line, default)

    # TODO: Should be removed eventually. "sindex-builder" was removed in server 5.7.
    # So should probably be removed when server 7.0 is supported.
    @CommandHelp(
        "Displays sindex-builder jobs. Removed in server v. {} and later.".format(
            constants.SERVER_SINDEX_BUILDER_REMOVED_VERSION
        ),
        modifiers=(
            flip_jobs_modifier_help,
            where_jobs_modifier_help,
            for_jobs_modifier_help,
            like_jobs_modifier_help,
            ModifierHelp("trid", "List of transaction IDs to filter for."),
        ),
        usage=f"{jobs_usage_extras} [trid <trid1> [<trid2>]]",
        short_msg="Displays sindex-builder jobs. Removed in server v. {} and later".format(
            constants.SERVER_SINDEX_BUILDER_REMOVED_VERSION
        ),
    )
    @CommandName("sindex-builder")
    def do_sindex_builder(self, line, default=False):
        return self._job_helper(
            constants.JobType.SINDEX_BUILDER, "SIndex Builder Jobs", line, default
        )


@CommandHelp(
    "Displays rack information for a rack-aware cluster",
)
class ShowRacksController(CollectinfoCommandController):
    def __init__(self):
        pass

    def _do_default(self, line):
        racks_data = self.log_handler.info_getconfig(stanza=constants.CONFIG_RACKS)

        if not has_node_data(racks_data):
            warn_no_data("show racks", "rack data")

        for timestamp, data in racks_data.items():
            if not data:
                continue

            node_id_to_ip = self.log_handler.get_node_id_to_ip_mapping(timestamp)
            principal_id = self.log_handler.get_principal(timestamp)

            try:
                principal_ip = node_id_to_ip[principal_id]
                data = {principal_ip: data[principal_ip]}
                self.view.show_racks(data, timestamp=timestamp, **self.mods)
            except KeyError:
                data = {1: list(data.values())[0]}
                self.view.show_racks(data, timestamp=timestamp, **self.mods)
                logger.warning(
                    f"No racks data found for principal node {principal_id}. Using a random node instead."
                )


@CommandHelp(
    "Displays all metrics that could trigger stop-writes",
    modifiers=(for_ns_modifier_help,),
    usage=f"[{Modifiers.FOR} <ns-substring>]",
)
class ShowStopWritesController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["for"])
        self.config_getter = GetConfigController(self.log_handler)
        self.stat_getter = GetStatisticsController(self.log_handler)

    async def _do_default(self, line):
        service_stats = self.stat_getter.get_service()
        ns_stats = self.stat_getter.get_namespace()
        ns_configs = self.config_getter.get_namespace()

        if len(self.mods["for"]) < 2:
            ns_stats = self.stat_getter.get_namespace(for_mods=self.mods["for"])
            ns_configs = self.config_getter.get_namespace(for_mods=self.mods["for"])
        else:
            ns_stats = {}
            ns_configs = {}

        set_stats = self.stat_getter.get_sets(for_mods=self.mods["for"])
        set_configs = self.config_getter.get_sets(for_mods=self.mods["for"])

        if not has_node_data(service_stats):
            warn_no_data("show stop-writes", "service statistics")

        for timestamp in sorted(service_stats.keys()):
            if not service_stats[timestamp]:
                continue

            cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=timestamp)

            return self.view.show_stop_writes(
                common.create_stop_writes_summary(
                    service_stats[timestamp],
                    ns_stats[timestamp] if ns_stats else {},
                    ns_configs[timestamp] if ns_configs else {},
                    set_stats[timestamp] if set_stats else {},
                    set_configs[timestamp] if set_configs else {},
                ),
                cinfo_log,
                **self.mods,
            )


@CommandHelp("Display user agent information")
class ShowUserAgentsController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set()

    async def _do_default(self, line):
        """Display user agents information from collectinfo"""
        from .get_controller import GetUserAgentsController

        getter = GetUserAgentsController(self.log_handler)
        user_agents_data = getter.get_user_agents()

        # Get the latest timestamp
        if not user_agents_data:
            warn_no_data("show user-agents", "user agents")
            return

        latest_timestamp = max(user_agents_data.keys())
        data = user_agents_data[latest_timestamp]

        if not has_node_data({latest_timestamp: data}):
            warn_no_data("show user-agents", "user agents")

        # Process the data (base64 decode, etc.) similar to live cluster
        processed_data = {}
        for node, agents in data.items():
            if isinstance(agents, Exception):
                processed_data[node] = agents
                continue

            processed_data[node] = []
            if not agents:
                continue

            for agent in agents:
                try:
                    # Get user-agent and count from the agent dict
                    user_agent = agent["user-agent"]
                    count = agent["count"]

                    # Decode base64 user agent
                    decoded_ua = b64decode(user_agent).decode("utf-8")
                    # Split by comma to get format-version, client-version, and app-id
                    ua_parts = decoded_ua.split(",")

                    if len(ua_parts) < 3:
                        # If we don't have enough parts, mark as unknown
                        version = "unknown"
                        app_id = "unknown"
                    else:
                        # First part is format-version which we ignore
                        # Second part is client-version
                        version = ua_parts[1].strip()
                        # Last part is app-id
                        app_id = ua_parts[-1].strip()

                    processed_data[node].append(
                        {
                            "client_version": version,
                            "app_id": app_id,
                            "count": int(count),
                        }
                    )
                except Exception as e:
                    logger.error(f"Error processing user agent data: {e}")
                    continue

        cinfo_log = self.log_handler.get_cinfo_log_at(timestamp=latest_timestamp)
        return self.view.show_user_agents(cinfo_log, processed_data, **self.mods)


@CommandHelp(
    "Display masking rules.",
    "Shows all configured data masking rules from collectinfo. Rules can be filtered by namespace",
    "and set. Enforced is the overlap state the principal reported: False marks a",
    "rule that an enforced rule overlaps.",
    modifiers=(
        ModifierHelp("namespace", "Filter by namespace"),
        ModifierHelp("set", "Filter by set"),
    ),
    usage="[namespace <namespace>] [set <set>]",
    short_msg="Display masking rules",
)
class ShowMaskingController(CollectinfoCommandController):
    def __init__(self):
        self.modifiers = set(["namespace", "set"])

    def _do_default(self, line):
        """Display masking rules information from collectinfo"""
        from .get_controller import GetMaskingRulesController

        # Parse optional namespace and set parameters in any order
        namespace = None
        set_name = None

        # Parse parameters from line arguments
        while line:
            if line[0] == "namespace" and len(line) > 1:
                line.pop(0)  # Remove "namespace" keyword
                namespace = line.pop(0)  # Get the namespace value
            elif line[0] == "set" and len(line) > 1:
                line.pop(0)  # Remove "set" keyword
                set_name = line.pop(0)  # Get the set value
            else:
                # Unknown argument, skip it
                line.pop(0)

        getter = GetMaskingRulesController(self.log_handler)
        masking_data = getter.get_masking_rules()

        # Get the latest timestamp
        if not masking_data:
            warn_no_data("show masking", "masking rules")
            return

        latest_timestamp = max(masking_data.keys())
        data = masking_data[latest_timestamp]

        # Get data from any available node (masking rules are cluster-wide)
        masking_rules = None
        for node_data in data.values():
            if not isinstance(node_data, Exception) and node_data:
                masking_rules = node_data
                break

        if not masking_rules:
            warn_no_data("show masking", "masking rules")
            return

        # Older asadm split rules at ':' and stored the pieces as rules of their own.
        merged_rules = []
        pending = {}
        for piece in reversed(masking_rules):
            rule = dict(piece)
            for key, value in pending.items():
                rule.setdefault(key, value)
            if util.is_complete_masking_rule(rule):
                merged_rules.append(rule)
                pending = {}
            else:
                pending = rule
        if pending:
            merged_rules.append(pending)
        merged_rules.reverse()
        masking_rules = merged_rules

        # Apply filtering if specified
        if namespace or set_name:
            filtered_rules = []
            for rule in masking_rules:
                rule_ns = rule.get("ns") or rule.get("namespace", "")
                rule_set = rule.get("set", "")

                if namespace and namespace != rule_ns:
                    continue
                if set_name and set_name != rule_set:
                    continue

                filtered_rules.append(rule)
            masking_rules = filtered_rules

            if not masking_rules:
                filter_desc = " ".join(
                    f"{mod} {value}"
                    for mod, value in (("namespace", namespace), ("set", set_name))
                    if value
                )
                warn_no_data("show masking", "masking rules", filter_desc)

        return self.view.show_masking_rules(
            masking_rules, timestamp=latest_timestamp, **self.mods
        )
