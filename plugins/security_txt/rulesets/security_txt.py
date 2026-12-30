#!/usr/bin/env python3
# Copyright (C) 2026 kokybiskasvetaine.lt
# License: GNU General Public License v2

from cmk.rulesets.v1 import Help, Label, Title
from cmk.rulesets.v1.form_specs import (
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    LevelDirection,
    SimpleLevels,
    SingleChoice,
    SingleChoiceElement,
    String,
    TimeMagnitude,
    TimeSpan,
    validators,
)
from cmk.rulesets.v1.rule_specs import ActiveCheck, Topic

_DAY = 86400.0


def _form() -> Dictionary:
    return Dictionary(
        help_text=Help(
            "Reads /.well-known/security.txt of a web site over HTTPS and checks it "
            "against RFC 9116: the contact, the expiry date and the form of the fields."
        ),
        elements={
            "host": DictElement(
                required=True,
                parameter_form=String(
                    title=Title("Host name of the web site"),
                    help_text=Help("Without https:// and without a path. Macros are allowed."),
                    prefill=DefaultValue("$HOSTNAME$"),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "expires": DictElement(
                required=True,
                parameter_form=SimpleLevels(
                    title=Title("Remaining time until the file expires"),
                    form_spec_template=TimeSpan(displayed_magnitudes=[TimeMagnitude.DAY]),
                    level_direction=LevelDirection.LOWER,
                    prefill_fixed_levels=DefaultValue((30 * _DAY, 7 * _DAY)),
                ),
            ),
            "missing": DictElement(
                parameter_form=SingleChoice(
                    title=Title("State if there is no security.txt"),
                    elements=[
                        SingleChoiceElement("ok", Title("OK")),
                        SingleChoiceElement("warn", Title("WARN")),
                        SingleChoiceElement("crit", Title("CRIT")),
                        SingleChoiceElement("unknown", Title("UNKNOWN")),
                    ],
                    prefill=DefaultValue("crit"),
                ),
            ),
            "port": DictElement(
                parameter_form=Integer(
                    title=Title("TCP port"),
                    prefill=DefaultValue(443),
                    custom_validate=(validators.NetworkPort(),),
                ),
            ),
            "timeout": DictElement(
                parameter_form=Integer(
                    title=Title("Connection timeout"),
                    label=Label("seconds"),
                    prefill=DefaultValue(10),
                    custom_validate=(validators.NumberInRange(min_value=1, max_value=50),),
                ),
            ),
        },
    )


rule_spec_security_txt = ActiveCheck(
    name="security_txt",
    title=Title("Check security.txt of a web site"),
    topic=Topic.NETWORKING,
    parameter_form=_form,
)
