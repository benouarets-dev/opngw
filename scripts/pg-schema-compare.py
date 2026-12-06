#!/usr/bin/env python3
"""Compare the control plane schema of SQLite and PostgreSQL (ADR-0150 §4).

Usage:
    # 1. SQLite: apply the SQLite migrations in order to a file database.
    rm -f /tmp/sqlite.db
    for f in crates/opngw-control/migrations/sqlite/*.sql; do
        (echo 'PRAGMA foreign_keys = ON;'; cat "$f") | sqlite3 /tmp/sqlite.db || break
    done
    # 2. PostgreSQL: apply the PostgreSQL migrations in order, then dump the catalog as JSON.
    scripts/pg-schema-compare.py --print-pg-query | psql -X -At -d <db> > /tmp/pg.json
    # 3. Compare.
    scripts/pg-schema-compare.py /tmp/sqlite.db /tmp/pg.json

Compared per table: column names, column types (TEXT -> text with collation "C", INTEGER ->
bigint, REAL -> double precision, BLOB -> bytea), NOT NULL, primary key columns, unique
constraints and unique indexes (column sets, partial or not), the names of explicitly created
indexes (with their columns, uniqueness and whether they are partial), foreign keys (columns ->
table.columns, ON DELETE action) and the trigger names. It also fails on any boolean, integer
(int4) or smallint column and on text columns without collation "C". Exit status 1 on differences.
"""

import collections
import json
import sqlite3
import sys

PG_QUERY = r"""
SELECT json_build_object(
  'tables', (SELECT coalesce(json_agg(table_name::text), '[]') FROM information_schema.tables
             WHERE table_schema = 'public' AND table_type = 'BASE TABLE'),
  'columns', (SELECT coalesce(json_agg(json_build_object(
                 'table', c.table_name, 'name', c.column_name, 'type', c.data_type,
                 'notnull', c.is_nullable = 'NO', 'collation', c.collation_name)), '[]')
              FROM information_schema.columns c
              JOIN information_schema.tables t
                ON t.table_schema = c.table_schema AND t.table_name = c.table_name
              WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE'),
  'indexes', (SELECT coalesce(json_agg(json_build_object(
                 'table', t.relname, 'name', i.relname, 'unique', x.indisunique,
                 'primary', x.indisprimary, 'partial', x.indpred IS NOT NULL,
                 'constraint', EXISTS (SELECT 1 FROM pg_constraint con
                                       WHERE con.conindid = x.indexrelid AND con.contype IN ('p', 'u')),
                 'columns', (SELECT json_agg(a.attname ORDER BY k.ord)
                             FROM unnest(x.indkey::int2[]) WITH ORDINALITY k (attnum, ord)
                             LEFT JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.attnum))), '[]')
              FROM pg_index x
              JOIN pg_class i ON i.oid = x.indexrelid
              JOIN pg_class t ON t.oid = x.indrelid
              JOIN pg_namespace n ON n.oid = t.relnamespace
              WHERE n.nspname = 'public'),
  'fks', (SELECT coalesce(json_agg(json_build_object(
             'table', t.relname, 'name', con.conname,
             'columns', (SELECT json_agg(a.attname ORDER BY k.ord)
                         FROM unnest(con.conkey) WITH ORDINALITY k (attnum, ord)
                         JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum),
             'ref_table', r.relname,
             'ref_columns', (SELECT json_agg(a.attname ORDER BY k.ord)
                             FROM unnest(con.confkey) WITH ORDINALITY k (attnum, ord)
                             JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.attnum),
             'on_delete', con.confdeltype)), '[]')
          FROM pg_constraint con
          JOIN pg_class t ON t.oid = con.conrelid
          JOIN pg_class r ON r.oid = con.confrelid
          JOIN pg_namespace n ON n.oid = t.relnamespace
          WHERE con.contype = 'f' AND n.nspname = 'public'),
  'triggers', (SELECT coalesce(json_agg(DISTINCT tg.tgname::text), '[]')
               FROM pg_trigger tg JOIN pg_class t ON t.oid = tg.tgrelid
               JOIN pg_namespace n ON n.oid = t.relnamespace
               WHERE NOT tg.tgisinternal AND n.nspname = 'public')
);
"""

ON_DELETE = {"a": "NO ACTION", "r": "RESTRICT", "c": "CASCADE", "n": "SET NULL", "d": "SET DEFAULT"}
TYPES = {"TEXT": "text", "INTEGER": "bigint", "REAL": "double precision", "BLOB": "bytea",
         "BOOLEAN": "bigint"}


def empty_table():
    return {"columns": {}, "pk": (), "uniques": [], "indexes": {}, "fks": []}


def sqlite_schema(path):
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    q = lambda sql, *a: db.execute(sql, a).fetchall()
    schema = {}
    names = [r[0] for r in q("SELECT name FROM sqlite_master WHERE type = 'table' "
                             "AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_sqlx%'")]
    for t in names:
        s = schema[t] = empty_table()
        pk = []
        for _cid, name, typ, notnull, _dflt, pkpos in q("SELECT * FROM pragma_table_info(?)", t):
            s["columns"][name] = {"type": TYPES.get(typ.upper(), f"?{typ}"),
                                  "notnull": bool(notnull) or pkpos > 0}
            if pkpos:
                pk.append((pkpos, name))
        s["pk"] = tuple(sorted(n for _, n in pk))
        for _seq, iname, unique, origin, partial in q("SELECT * FROM pragma_index_list(?)", t):
            cols = tuple(r[2] or "<expr>" for r in q("SELECT * FROM pragma_index_info(?)", iname))
            if unique and origin != "pk":
                s["uniques"].append((tuple(sorted(cols)), bool(partial)))
            if origin == "c":
                s["indexes"][iname] = (cols, bool(unique), bool(partial))
        fks = collections.defaultdict(list)
        for fid, seq, table, frm, to, _upd, on_delete, _match in q(
                "SELECT * FROM pragma_foreign_key_list(?)", t):
            fks[fid].append((seq, frm, to, table, on_delete))
        for rows in fks.values():
            rows.sort()
            table, on_delete = rows[0][3], rows[0][4]
            to = [r[2] for r in rows]
            if any(x is None for x in to):  # REFERENCES t without columns: t's primary key
                to = [r[1] for r in sorted(q("SELECT pk, name FROM pragma_table_info(?) WHERE pk > 0", table))]
            s["fks"].append((tuple(r[1] for r in rows), table, tuple(to), on_delete))
        s["uniques"].sort()
        s["fks"].sort()
    triggers = {r[0] for r in q("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    return schema, triggers


def pg_schema(path):
    data = json.load(open(path))
    schema = {t: empty_table() for t in data["tables"]}
    problems = []
    for c in data["columns"]:
        s = schema[c["table"]]
        s["columns"][c["name"]] = {"type": c["type"], "notnull": c["notnull"]}
        where = f"{c['table']}.{c['name']}"
        if c["type"] in ("boolean", "integer", "smallint"):
            problems.append(f"{where}: type {c['type']} (only bigint integers, no booleans)")
        if c["type"] == "text" and c["collation"] != "C":
            problems.append(f"{where}: text without collation \"C\" ({c['collation']})")
    for i in data["indexes"]:
        s = schema[i["table"]]
        cols = tuple(x or "<expr>" for x in i["columns"])
        if i["primary"]:
            s["pk"] = tuple(sorted(cols))
            continue
        if i["unique"]:
            s["uniques"].append((tuple(sorted(cols)), i["partial"]))
        if not i["constraint"]:
            s["indexes"][i["name"]] = (cols, i["unique"], i["partial"])
    for f in data["fks"]:
        schema[f["table"]]["fks"].append((tuple(f["columns"]), f["ref_table"],
                                          tuple(f["ref_columns"]), ON_DELETE[f["on_delete"]]))
    for s in schema.values():
        s["uniques"].sort()
        s["fks"].sort()
    return schema, set(data["triggers"]), problems


def diff_lists(a, b):
    ca, cb = collections.Counter(a), collections.Counter(b)
    return list((ca - cb).elements()), list((cb - ca).elements())


def compare(lite, pg):
    out = []
    for t in sorted(set(lite) - set(pg)):
        out.append(f"table {t}: only in SQLite")
    for t in sorted(set(pg) - set(lite)):
        out.append(f"table {t}: only in PostgreSQL")
    for t in sorted(set(lite) & set(pg)):
        a, b = lite[t], pg[t]
        for c in sorted(set(a["columns"]) | set(b["columns"])):
            ca, cb = a["columns"].get(c), b["columns"].get(c)
            if ca is None or cb is None:
                out.append(f"{t}.{c}: only in {'PostgreSQL' if ca is None else 'SQLite'}")
            elif ca != cb:
                out.append(f"{t}.{c}: SQLite {ca} vs PostgreSQL {cb}")
        if a["pk"] != b["pk"]:
            out.append(f"{t}: primary key SQLite {a['pk']} vs PostgreSQL {b['pk']}")
        only_a, only_b = diff_lists(a["uniques"], b["uniques"])
        out += [f"{t}: unique {u} only in SQLite" for u in only_a]
        out += [f"{t}: unique {u} only in PostgreSQL" for u in only_b]
        for i in sorted(set(a["indexes"]) | set(b["indexes"])):
            ia, ib = a["indexes"].get(i), b["indexes"].get(i)
            if ia is None or ib is None:
                out.append(f"{t}: index {i} only in {'PostgreSQL' if ia is None else 'SQLite'}")
            elif ia != ib:
                out.append(f"{t}: index {i} (columns, unique, partial) SQLite {ia} vs PostgreSQL {ib}")
        only_a, only_b = diff_lists(a["fks"], b["fks"])
        out += [f"{t}: foreign key {f} only in SQLite" for f in only_a]
        out += [f"{t}: foreign key {f} only in PostgreSQL" for f in only_b]
    return out


def main():
    if sys.argv[1:] == ["--print-pg-query"]:
        print(PG_QUERY.strip())
        return
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    lite, lite_triggers = sqlite_schema(sys.argv[1])
    pg, pg_triggers, problems = pg_schema(sys.argv[2])
    out = problems + compare(lite, pg)
    out += [f"trigger {n}: only in SQLite" for n in sorted(lite_triggers - pg_triggers)]
    out += [f"trigger {n}: only in PostgreSQL" for n in sorted(pg_triggers - lite_triggers)]
    for line in out:
        print(line)
    print(f"{len(lite)} tables, {len(lite_triggers)} triggers compared: "
          f"{len(out)} difference(s)" if out else
          f"{len(lite)} tables, {len(lite_triggers)} triggers compared: schemas match")
    sys.exit(1 if out else 0)


if __name__ == "__main__":
    main()
