#!/usr/bin/env python3
# Copyright (C) 2026 kokybiskasvetaine.lt
# License: GNU General Public License v2

from cmk.graphing.v1 import metrics, Title

metric_security_txt_remaining = metrics.Metric(
    name="security_txt_remaining",
    title=Title("Remaining time until security.txt expires"),
    unit=metrics.Unit(metrics.TimeNotation()),
    color=metrics.Color.BLUE,
)
