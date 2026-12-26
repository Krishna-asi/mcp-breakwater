---
name: "Good first issue: allow a harmless PostgreSQL function"
about: Stop blocking a pg_ function that only reads, such as pg_relation_filepath
title: "Allow <function> in SQL"
labels: ["good first issue", "enhancement"]
---

**Function:** <!-- such as pg_relation_filepath -->
**What its documentation says:** <!-- link to postgresql.org -->
**A query that needs it:** <!-- without real data -->

## Why

Many functions that start with `pg_` write, read files or stop sessions. So all of them are blocked, except those on a list of harmless ones. That list is not complete.

## Steps

1. Read the documentation. The function must not write, lock, wait, notify, read or list files, change settings, or reach another server or session.
2. `src/guards/sql.ts`: add its full name to `READING_PG`. Use a `*` only if every function that it matches is harmless, also in newer versions of PostgreSQL.
3. `tests/unit/sql.test.ts`: add a query that uses it to those that pass in `postgresql`. If a function with a similar name is harmful, add that one to those that are denied.

## Done when

- The query passes, and `SELECT pg_read_file('/etc/passwd')` is still denied.
- `npm run typecheck` and `npm test` pass.
