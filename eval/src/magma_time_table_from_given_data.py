#!/usr/bin/env python3
"""Emit the colored Magma reach/trigger table from the values supplied with the paper.

Each value is written as reach / trigger.  The first value is time to reach and the second value is time to trigger
the bug.  The source values are the table supplied by the author,
so this script does not infer timing from aggregate coverage data.
"""
from __future__ import annotations
from pathlib import Path

ROWS = r"""
PNG001|0m / X|10m / X|0m / X|0m / X
PNG003|0m / 0m|0m / 10m|0m / 9h32m|0m / 0m
PNG004|0m / X|11m / X|X / X|0m / X
PNG005|0m / X|10m / X|0m / X|0m / X
PNG006|0m / 1m|10m / 11m|0m / 0m|0m / 0m
PNG007|0m / 1h4m|10m / 11m|0m / X|0m / 2h30m
SND001|0m / 12m|0m / 21m|0m / 6m|0m / 0m
SND005|0m / 31m|0m / 12m|0m / 21m|0m / 0m
SND006|0m / 2h8m|0m / X|0m / 24m|0m / 3m
SND007|0m / 6h56m|0m / X|0m / 21m|0m / 1m
SND016|0m / X|0m / X|0m / 7h45m|0m / 1h3m
SND017|38m / 12h35m|1h35m / X|0m / 0m|0m / 0m
SND020|2h49m / X|1h35m / X|0m / 0m|0m / 1m
SND024|9m / 29m|0m / 12m|0m / 6m|0m / 0m
TIF001|X / X|X / X|X / X|2h22m / X
TIF002|2h48m / 18h51m|X / X|1h59m / 23h32m|35m / 1h52m
TIF003|0m / X|0m / X|0m / X|0m / X
TIF007|0m / 0m|11m / 11m|0m / 1m|0m / 0m
TIF008|X / X|X / X|X / X|1h1m / 3h55m
TIF010|27m / X|26m / X|1h54m / X|22m / X
TIF012|0m / 9m|11m / 12m|0m / 6m|0m / 1m
TIF014|0m / 13m|11m / X|0m / 1m|0m / 1m
XML001|0m / 22h31m|12m / X|0m / X|0m / X
XML003|0m / X|12m / X|0m / X|0m / X
XML006|0m / X|12m / X|0m / X|0m / X
XML008|1m / X|12m / X|0m / X|0m / X
XML009|0m / 15m|12m / 22m|0m / X|0m / X
XML011|7m / X|12m / X|0m / X|0m / X
XML012|0m / X|12m / X|0m / X|0m / X
XML017|0m / 1m|0m / 12m|0m / 0m|0m / 0m
LUA002|3h12m / X|X / X|2h9m / 4h57m|1h9m / 7h33m
LUA004|3h12m / 3h12m|5h9m / 12h13m|2h9m / 2h14m|1h9m / 1h10m
SSL001|0m / 9h59m|0m / X|0m / X|23m / X
SSL002|0m / 4m|0m / X|0m / 1m|25m / 26m
SSL003|0m / 4m|0m / 3m|0m / 1m|23m / 26m
SSL005|0m / X|0m / X|0m / X|0m / X
SSL008|0m / X|0m / X|0m / X|0m / X
SSL009|0m / X|0m / X|0m / X|0m / 2h26m
SSL010|0m / X|0m / X|0m / X|20m / X
SSL016|0m / X|0m / X|0m / X|23m / X
SSL019|0m / X|0m / X|0m / X|25m / X
SSL020|0m / X|0m / X|0m / 22m|0m / 3m
PHP002|0m / X|12m / X|0m / X|48m / X
PHP003|0m / X|12m / X|0m / X|48m / X
PHP004|0m / X|12m / X|0m / X|48m / 5h46m
PHP009|0m / 2h5m|12m / X|0m / 1h5m|48m / 1h36m
PHP011|0m / 1h2m|12m / 4h48m|0m / 33m|48m / 48m
PDF001|0m / X|12m / X|0m / X|21m / X
PDF006|X / X|12m / X|X / X|21m / X
PDF007|0m / X|12m / X|0m / X|21m / X
PDF009|0m / X|12m / X|0m / X|21m / X
PDF010|0m / 1h31m|12m / 7h0m|0m / 48m|21m / 1h10m
PDF011|0m / X|12m / X|0m / X|21m / X
PDF012|0m / X|12m / X|0m / X|21m / X
PDF014|0m / X|12m / X|0m / X|21m / X
PDF016|0m / 30m|12m / 2h18m|0m / 16m|21m / 23m
PDF018|2h50m / 3h20m|8h20m / X|1h30m / 1h45m|2h34m / 2h57m
PDF019|0m / X|12m / X|0m / X|21m / X
PDF021|0m / X|12m / X|0m / X|21m / X
PDF022|0m / X|12m / X|0m / X|21m / X
SQL002|4m / 1h3m|12m / 13m|0m / 6m|0m / 0m
SQL003|X / X|X / X|1h6m / 1h42m|19m / 9h44m
SQL006|X / X|X / X|1m / X|36m / X
SQL007|3m / X|12m / X|0m / X|0m / X
SQL009|19m / X|29m / X|0m / X|0m / X
SQL010|6m / X|12m / X|0m / X|0m / X
SQL011|X / X|X / X|X / X|22h9m / X
SQL012|X / X|X / X|28m / 1h26m|2m / 45m
SQL013|X / X|X / X|22m / 3h1m|1h38m / 4h17m
SQL014|1h11m / 1h29m|11h47m / 21h46m|0m / 9m|0m / 41m
SQL015|4m / X|12m / X|0m / X|0m / X
SQL016|6m / X|12m / X|0m / X|0m / X
SQL017|6m / X|12m / X|0m / X|0m / X
SQL018|40m / 1h22m|12m / 16m|0m / 0m|0m / 0m
SQL019|9m / X|12m / X|0m / X|0m / X
SQL020|X / X|X / X|19m / 11h30m|5m / 5m
"""


def color_cell(value: str) -> str:
    reach, trigger = [part.strip() for part in value.split("/", 1)]
    reach_missing, trigger_missing = reach == "X", trigger == "X"
    text = value.replace("X", r"\redx")
    if reach_missing:
        color = "red!18"
    elif trigger_missing:
        color = "yellow!22"
    else:
        color = "green!20"
    return rf"\cellcolor{{{color}}}{{{text}}}"


def render() -> str:
    rows = [line.strip().split("|") for line in ROWS.strip().splitlines() if line.strip()]
    lines = [
        r"% Required in the preamble: \usepackage[table]{xcolor}, \usepackage{supertabular}, \usepackage{booktabs}",
        r"\providecommand{\redx}{\textcolor{red}{\ensuremath{\times}}}",
        r"\begingroup",
        r"\scriptsize",
        r"\setlength{\tabcolsep}{1.0pt}",
        r"\renewcommand{\arraystretch}{0.90}",
        r"\topcaption{Time to Reach and Trigger for Magma Bugs}",
        r"\label{tab:magma-reach-trigger}",
        r"\tablehead{%",
        r"\toprule",
        r"\textbf{Bug} & \textbf{AFL++} & \textbf{K-Schd} & \textbf{LibAFL} & \textbf{BOFuzz} \\",
        r"\midrule",
        r"}",
        r"\tabletail{\bottomrule}",
        r"\tablelasttail{\bottomrule}",
        r"\begin{supertabular*}{\columnwidth}{@{\extracolsep{\fill}}lcccc@{}}",
    ]
    previous_group = None
    for bug, *cells in rows:
        group = bug[:3]
        if previous_group is not None and group != previous_group:
            lines.append(r"\addlinespace[0.45ex]")
        lines.append(bug + " & " + " & ".join(color_cell(c) for c in cells) + r" \\")
        previous_group = group
    lines.extend([
        r"\end{supertabular*}",
        r"\vspace{1mm}",
        r"\noindent\textit{Note.} Each row represents one unique Magma bug ID. Every entry is reported as reach / trigger, where the first value is the time to reach the bug and the second value is the time to trigger it. Times use hours (\texttt{h}) and minutes (\texttt{m}). A \redx\ denotes that the corresponding event was not observed within the 24-hour campaign. Green cells contain both observed events, yellow cells reached the bug but did not trigger it, and red cells did not reach the bug.",
        r"\endgroup",
    ])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    output = Path(__file__).resolve().parent.parent / "results" / "magma_reach_trigger_table.tex"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(), encoding="utf-8")
    print(f"[INFO] wrote {output}")
