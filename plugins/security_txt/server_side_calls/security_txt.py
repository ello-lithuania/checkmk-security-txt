#!/usr/bin/env python3
# Copyright (C) 2026 kokybiskasvetaine.lt
# License: GNU General Public License v2

from collections.abc import Iterable, Mapping

from cmk.server_side_calls.v1 import (
    ActiveCheckCommand,
    ActiveCheckConfig,
    HostConfig,
    noop_parser,
    replace_macros,
)

_STATES = {"ok": "0", "warn": "1", "crit": "2", "unknown": "3"}


def _commands(
    params: Mapping[str, object], host_config: HostConfig
) -> Iterable[ActiveCheckCommand]:
    host = replace_macros(str(params["host"]), host_config.macros)
    arguments = ["--host", host]
    if "port" in params:
        arguments += ["--port", str(params["port"])]
    if "timeout" in params:
        arguments += ["--timeout", str(params["timeout"])]
    match params.get("expires"):
        case ("fixed", (warn, crit)):
            arguments += ["--expires", str(warn), str(crit)]
    if "missing" in params:
        arguments += ["--missing-state", _STATES[str(params["missing"])]]
    yield ActiveCheckCommand(
        service_description=f"security.txt {host}", command_arguments=arguments
    )


active_check_security_txt = ActiveCheckConfig(
    name="security_txt", parameter_parser=noop_parser, commands_function=_commands
)
