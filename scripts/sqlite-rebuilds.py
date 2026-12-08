#!/usr/bin/env python3
"""Refuse SQLite migrations that rebuild a table while foreign keys are enforced.

sqlx runs every migration in a transaction with `PRAGMA foreign_keys = ON`, where the pragma
cannot be changed. Dropping a table then deletes its rows first: every ON DELETE CASCADE in a
referencing table fires (0205 of the builder nodes would have emptied runner_runtimes,
storage_placements and the replication states) and every RESTRICT refuses the drop. A
migration that drops a table must therefore run as 0210 does:

    -- no-transaction                (first line: outside sqlx's transaction)
    PRAGMA foreign_keys = OFF;
    BEGIN IMMEDIATE;
    ... rebuild ...
    PRAGMA foreign_key_check;        (any row it returns names a broken reference)
    COMMIT;
    PRAGMA foreign_keys = ON;

Migrations up to BASELINE predate this check and are left as they are (they ran on installations
long ago; changing them would break "previously applied but has been modified").

Usage: scripts/sqlite-rebuilds.py [DIR]   (default crates/opngw-control/migrations/sqlite)
"""

import re
import sys
from pathlib import Path

BASELINE = 212

REQUIRED = [
    ("the first line `-- no-transaction`", lambda text: text.startswith("-- no-transaction\n")),
    ("`PRAGMA foreign_keys = OFF`", lambda code: re.search(r"PRAGMA\s+foreign_keys\s*=\s*OFF", code, re.I)),
    ("`PRAGMA foreign_key_check`", lambda code: re.search(r"PRAGMA\s+foreign_key_check", code, re.I)),
    ("`PRAGMA foreign_keys = ON` at the end", lambda code: re.search(r"PRAGMA\s+foreign_keys\s*=\s*ON\s*;?\s*$", code, re.I)),
]


def code_only(text):
    """The SQL without `--` comments."""
    return "\n".join(line.split("--", 1)[0] for line in text.splitlines())


def problems(path):
    text = path.read_text()
    code = code_only(text)
    if not re.search(r"\bDROP\s+TABLE\b", code, re.I):
        return []
    missing = []
    for name, ok in REQUIRED:
        subject = text if name.startswith("the first line") else code
        if not ok(subject):
            missing.append(name)
    return missing


def main():
    directory = Path(sys.argv[1] if len(sys.argv) > 1 else "crates/opngw-control/migrations/sqlite")
    failed = False
    for path in sorted(directory.glob("*.sql")):
        number = int(path.name.split("_", 1)[0])
        if number <= BASELINE:
            continue
        missing = problems(path)
        if missing:
            failed = True
            print(
                f"{path}: drops a table while foreign keys are enforced; it needs "
                + ", ".join(missing)
                + " (see scripts/sqlite-rebuilds.py)",
                file=sys.stderr,
            )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
