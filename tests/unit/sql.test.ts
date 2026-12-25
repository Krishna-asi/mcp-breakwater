import { describe, expect, it } from "vitest";
import { checkSql } from "../../src/guards/sql.js";

const DIALECTS = ["postgresql", "mysql", "sqlite"] as const;
type Dialect = (typeof DIALECTS)[number];
const check = (sql: string, ...dialect: Dialect[]) => checkSql(sql, { arg_field: ["sql"], dialect });
const reasons = (sql: string) => DIALECTS.map((dialect) => check(sql, dialect)?.reason);

describe("SQL that only reads", () => {
  it.each([
    "SELECT 1",
    "  select 1 ;\n",
    "(SELECT 1)",
    "SELECT * FROM users WHERE name = 'O''Brien'",
    "SELECT 'delete from users', 'INTO' FROM t",
    "SELECT replace(name, 'a', 'b'), updated_at, deleted FROM users",
    "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT * FROM r",
    "SELECT u.id FROM users u LEFT JOIN orders o ON o.user_id = u.id WHERE NOT EXISTS (SELECT 1 FROM t)",
    "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'",
    "SELECT 'C:\\temp\\new', 'é', '#1'",
  ])("passes in every dialect: %s", (sql) => expect(check(sql, ...DIALECTS)).toBeUndefined());

  it.each<[Dialect, string]>([
    ["postgresql", "SELECT * FROM t WHERE a ILIKE 'x%' AND b > now() - interval '7 days' ORDER BY c DESC NULLS LAST"],
    ["postgresql", "SELECT data->>'x', data#>>'{a,b}', arr[1], count(*) FILTER (WHERE a > 1) FROM t WHERE id = $1"],
    ["postgresql", `SELECT "update", pg_size_pretty(pg_total_relation_size('t')) FROM t`],
    ["mysql", "SELECT `delete`, @@version FROM `my table` WHERE a = \"x\""],
    ["sqlite", "SELECT * FROM pragma_table_info('users')"],
  ])("passes in %s: %s", (dialect, sql) => expect(check(sql, dialect)).toBeUndefined());

  it("has to pass for every listed dialect", () => {
    const sql = "SELECT 1 FROM t WHERE a ILIKE 'x'";
    expect(check(sql, "postgresql")).toBeUndefined();
    expect(check(sql, "postgresql", "sqlite")).toMatchObject({ reason: "sql_not_parsed", message: "the SQL could not be parsed as sqlite." });
  });
});

describe("SQL that is denied in every dialect", () => {
  it.each([
    "DELETE FROM users",
    "InSeRt INTO users VALUES (1)",
    "UPDATE users SET a = 1",
    "REPLACE INTO users VALUES (1)",
    "MERGE INTO a USING b ON a.id = b.id WHEN MATCHED THEN DELETE",
    "DROP TABLE users",
    "TRUNCATE users",
    "EXPLAIN ANALYZE SELECT 1",
    "PRAGMA journal_mode = DELETE",
    "ATTACH 'x.db' AS x",
    "COPY users TO '/tmp/x'",
    "CALL f()",
    "SET x = 1",
    "",
    "users",
    "SELECT 1; DELETE FROM users",
    "SELECT 1;;",
    "SELECT ';'",
    "SELECT 1 -- x",
    "SELECT '--'",
    "SELECT 1 /* x */",
    "SELECT 1 /*!50000 INTO OUTFILE 'x' */",
    "SELECT '\\'; DELETE FROM users; --'",
    "SELECT '\\' OR 1",
    "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
    "WITH x AS (SELECT 1) DELETE FROM users",
    "WITH x AS (SELECT 1) UPDATE\nusers SET a = 1",
    "SELECT * INTO new FROM users",
    "SELECT 1 INTO OUTFILE '/tmp/x'",
    "SELECT 1e1INTO x",
    "SELECT 1.INTO x",
    "SELECT * FROM t FOR UPDATE",
    "SELECT * FROM t FOR NO KEY UPDATE",
    "SELECT * FROM t FOR SHARE",
    "SELECT * FROM t LOCK IN SHARE MODE",
    "SELECT 1\0",
    "SELECT 'a\0b'",
    "SELECT 'a''; DELETE FROM users; --'",
    "SELECT 1\u00a0",
    "SELECT 'x",
    "SELECT (1",
    "SELECT 1)",
    // Functions with side effects, however they are written.
    "SELECT setval('s', 1)",
    "SELECT PG_Read_File ('/etc/passwd')",
    `SELECT "pg_read_file"('/etc/passwd')`,
    "SELECT pg_catalog.pg_terminate_backend(1)",
    "SELECT ('/etc/passwd'::text).pg_read_file",
    `SELECT U&"\\0070g_read_file"('/etc/passwd')`,
    "SELECT * FROM dblink('x', 'y')",
    "SELECT query_to_xml('x', true, true, '')",
    "SELECT lo_export(1, 'x')",
    "SELECT load_extension('x')",
    "SELECT `load_extension`('x')",
    "SELECT [load_extension]('x')",
    "SELECT load_file('/etc/passwd')",
    "SELECT lòad_file('/etc/passwd')",
    "SELECT sleep(5)",
    "SELECT delete_user(5)",
    "SELECT * FROM pragma_wal_checkpoint",
  ])("%j", (sql) => {
    // A space that is not ASCII is removed from the end, as it cannot change anything there.
    if (sql.endsWith("\u00a0")) return expect(check(`${sql}x`, ...DIALECTS)).toBeDefined();
    expect(reasons(sql)).not.toContain(undefined);
  });

  it("including what one parser takes for a SELECT", () => {
    const sql = `WITH x AS (SELECT a['] FROM t) DELETE FROM users WHERE EXISTS (SELECT 1 "'] FROM t) SELECT (a[") OR EXISTS (SELECT 1 ["])`;
    expect(check(sql, "sqlite")).toMatchObject({ message: "DELETE is not allowed, only SELECT." });
    expect(check(sql, "postgresql", "mysql", "sqlite")).toBeDefined();
  });

  it("including quotes that only one database has", () => {
    expect(check("SELECT $$x$$", "postgresql")).toBeDefined();
    expect(check("SELECT `a`", "postgresql")).toBeDefined();
    expect(check("SELECT 1 # x", "mysql")).toBeDefined();
    expect(check("SELECT a[1]", "mysql")).toBeDefined();
  });
});

it("explains a denial without repeating the SQL", () => {
  expect(check("DROP TABLE hunter2", "sqlite")!.message).toBe("DROP is not allowed, only SELECT.");
  expect(check("SELECT * FROM hunter2 FOR SHARE", "postgresql")!.message).toBe("locking rows is not allowed.");
  expect(check("SELECT ('hunter2'::text).pg_read_file", "postgresql")!.message).toBe("the SQL calls a function that may have side effects.");
  expect(check("SELECT (hunter2", "sqlite")!.message).toBe("the SQL has a bracket without its partner.");
  expect(check("hunter2", "sqlite")!.message).toBe("only SELECT is allowed.");
  expect(check("SELECT hunter2 hunter2 hunter2", "sqlite")!.message).toBe("the SQL could not be parsed as sqlite.");
});

it("reads long texts quickly", () => {
  const start = performance.now();
  for (const part of ["'", "a", "''", '"" ', "1", "$1 ", "( ", ". ", "é", "%"]) check(`SELECT ${part.repeat(200_000)};x`, ...DIALECTS);
  for (const part of ["''", "a", "1", "`", "("]) check(`DELETE ${part.repeat(200_000)}`, ...DIALECTS);
  expect(performance.now() - start).toBeLessThan(3_000);
});
