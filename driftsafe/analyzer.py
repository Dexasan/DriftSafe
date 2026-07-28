from __future__ import annotations

import re
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    line: int
    title: str
    detail: str
    remediation: str


RULES = [
    (
        "DS001", "error",
        re.compile(r"\bDROP\s+(TABLE|COLUMN|SCHEMA|DATABASE)\b", re.I),
        "Destructive schema change",
        "The migration removes stored data or an entire namespace.",
        "Use an expand-and-contract rollout; stop reads first and remove data in a later release.",
    ),
    (
        "DS002", "warning",
        re.compile(r"\bALTER\s+TABLE\b.*\bADD\s+COLUMN\b.*\bNOT\s+NULL\b(?!.*\bDEFAULT\b)", re.I | re.S),
        "Required column without a default",
        "Existing rows cannot satisfy the new constraint.",
        "Add the column as nullable, backfill in batches, then validate and enforce NOT NULL.",
    ),
    (
        "DS003", "warning",
        re.compile(r"\bCREATE\s+(?!UNIQUE\s+)?INDEX\b(?!.*\bCONCURRENTLY\b)", re.I | re.S),
        "Blocking index build",
        "A regular PostgreSQL index build can block writes on a busy table.",
        "Use CREATE INDEX CONCURRENTLY outside an explicit transaction.",
    ),
    (
        "DS004", "error",
        re.compile(r"\bALTER\s+TABLE\b.*\bALTER\s+COLUMN\b.*\bTYPE\b", re.I | re.S),
        "Potential table rewrite",
        "Changing a column type may rewrite the table and hold an ACCESS EXCLUSIVE lock.",
        "Introduce a new column, dual-write, backfill in batches, then swap reads.",
    ),
    (
        "DS005", "warning",
        re.compile(r"\bUPDATE\b(?!.*\bWHERE\b)", re.I | re.S),
        "Unbounded data update",
        "The statement may rewrite every row in one transaction.",
        "Backfill by primary-key ranges with checkpoints and observable batch limits.",
    ),
    (
        "DS006", "note",
        re.compile(r"\bADD\s+CONSTRAINT\b(?!.*\bNOT\s+VALID\b)", re.I | re.S),
        "Immediate constraint validation",
        "PostgreSQL may scan the full table while holding a stronger lock.",
        "Add the constraint as NOT VALID, then VALIDATE CONSTRAINT separately.",
    ),
]


def statements(sql: str) -> list[tuple[int, str]]:
    output, buffer, start, quote = [], [], 1, None
    for index, character in enumerate(sql):
        if not "".join(buffer).strip() and not character.isspace():
            start = sql.count("\n", 0, index) + 1
        if character in "'\"" and (index == 0 or sql[index - 1] != "\\"):
            quote = None if quote == character else character if quote is None else quote
        buffer.append(character)
        if character == ";" and quote is None:
            value = "".join(buffer).strip()
            if value:
                output.append((start, value))
            buffer = []
    if "".join(buffer).strip():
        output.append((start, "".join(buffer).strip()))
    return output


def analyze(sql: str) -> list[Finding]:
    findings = []
    for line, statement in statements(_code_only(sql)):
        normalized = " ".join(statement.split())
        for rule, severity, pattern, title, detail, remediation in RULES:
            if pattern.search(normalized):
                findings.append(Finding(rule, severity, line, title, detail, remediation))
    return findings


def to_sarif(path: str, findings: list[Finding]) -> dict:
    rules = {finding.rule: finding for finding in findings}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "DriftSafe",
                "informationUri": "https://github.com/Dexasan/DriftSafe",
                "rules": [{"id": item.rule, "shortDescription": {"text": item.title}} for item in rules.values()],
            }},
            "results": [{
                "ruleId": item.rule,
                "level": {"error": "error", "warning": "warning", "note": "note"}[item.severity],
                "message": {"text": f"{item.detail} {item.remediation}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": path},
                    "region": {"startLine": item.line},
                }}],
            } for item in findings],
        }],
    }


def _code_only(sql: str) -> str:
    """Mask comments and quoted values while preserving statement locations."""
    output = []
    index = 0
    state = "code"
    block_depth = 0

    while index < len(sql):
        character = sql[index]
        following = sql[index + 1] if index + 1 < len(sql) else ""

        if state == "code":
            if character in "'\"":
                state = "single_quote" if character == "'" else "double_quote"
                output.append(" ")
            elif character == "-" and following == "-":
                state = "line_comment"
                output.extend((" ", " "))
                index += 1
            elif character == "/" and following == "*":
                state = "block_comment"
                block_depth = 1
                output.extend((" ", " "))
                index += 1
            else:
                output.append(character)
        elif state == "line_comment":
            if character == "\n":
                state = "code"
                output.append("\n")
            else:
                output.append(" ")
        elif state == "block_comment":
            if character == "/" and following == "*":
                block_depth += 1
                output.extend((" ", " "))
                index += 1
            elif character == "*" and following == "/":
                block_depth -= 1
                output.extend((" ", " "))
                index += 1
                if block_depth == 0:
                    state = "code"
            else:
                output.append("\n" if character == "\n" else " ")
        else:
            quote = "'" if state == "single_quote" else '"'
            if character == quote and following == quote:
                output.extend((" ", " "))
                index += 1
            elif character == quote:
                state = "code"
                output.append(" ")
            else:
                output.append("\n" if character == "\n" else " ")

        index += 1

    return "".join(output)
