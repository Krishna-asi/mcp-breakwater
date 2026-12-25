// The read-only SQL check from SPEC.md section 5.1.
//
// Two checks must both pass, for every listed dialect. A small lexer follows the quoting rules of the
// database itself and refuses any word that could write. The parser then has to read the text as one
// SELECT. The parser alone is not enough: it does not know every quoting rule, so it takes some
// statements that delete rows for a SELECT.
import mysql from "node-sql-parser/build/mysql.js";
import postgresql from "node-sql-parser/build/postgresql.js";
import sqlite from "node-sql-parser/build/sqlite.js";
import type { Rule } from "../policy/schema.js";
import type { Failure } from "./args.js";
import { matchesWildcard } from "./match.js";

export type SqlReadonly = NonNullable<NonNullable<Rule["constraints"]>["sql_readonly_ast"]>;
type Dialect = SqlReadonly["dialect"][number];

const PARSERS = { postgresql, mysql, sqlite };

const ONLY_SELECT = "send one SELECT statement, or ask the user to make the change";
const denied = (message: string, fix = ONLY_SELECT): Failure => ({ reason: "sql_not_read_only", message, fix });
const unparsed = (message: string, fix: string): Failure => ({ reason: "sql_not_parsed", message, fix });

export function checkSql(text: string, { dialect: dialects }: SqlReadonly): Failure | undefined {
  const sql = text.replace(/^[ \t\r\n]+/, "").trimEnd().replace(/;$/, "");
  const problem = checkText(sql);
  if (problem) return problem;
  for (const dialect of dialects) {
    const tokens = tokenize(sql, dialect);
    if (!tokens) {
      const message = `the SQL uses quotes, numbers or characters in a way that is not supported for ${dialect}.`;
      return unparsed(message, otherSql(dialects));
    }
    const failure = checkTokens(tokens) ?? checkTree(sql, dialect, dialects);
    if (failure) return failure;
  }
  return undefined;
}

/** A query that is fine in the user's database can fail here because a rule lists other databases too. */
function otherSql(dialects: readonly Dialect[]): string {
  if (dialects.length === 1) return "correct it, or write it in simpler SQL";
  return `use SQL that works in all of ${dialects.join(", ")}, or ask the user to set the rule's dialect to the one database they use`;
}

/** What is refused even inside a string, because parsers and databases disagree on where a string ends. */
function checkText(sql: string): Failure | undefined {
  if (sql.includes(";")) return denied("a semicolon is allowed only at the end.", "send one statement, with no other semicolon");
  if (/--|\/\*/.test(sql)) return denied("SQL comments are not allowed, not even inside a string.", "remove every -- and /*");
  if (/\\['"`]/.test(sql)) return denied("a backslash before a quote is not allowed.", "write a quote inside a string twice, as in 'it''s'");
  if (/(?![\t\r\n])\p{Cc}/u.test(sql)) return denied("the SQL contains an invisible character.", "remove control characters");
  return undefined;
}

// --- Lexer ---

interface Token {
  /** A quoted name is a "name". Texts are not tokens, because nothing in them is SQL. */
  kind: "word" | "name" | "symbol";
  /** In lower case. */
  text: string;
}

const WORD = /[\p{L}_][\p{L}\p{M}\p{N}_$]*/uy;
const NUMBER = /(?:0x[\da-f]+|\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?(?![\p{L}\p{M}\p{N}_$])/iuy;
const PARAMETER = /\$\d+(?![\p{L}\p{M}\p{N}_$])/uy;
const SYMBOLS: Record<Dialect, RegExp> = {
  postgresql: /[-+*/<>=~!@#%^&|?()[\],.:]/,
  mysql: /[-+*/<>=~!@%^&|?(){},.:]/, // Not #, which starts a comment.
  sqlite: /[-+*/<>=~!@%&|?(),.:]/,
};

/** Splits SQL the way the database does. Returns undefined for anything it might read differently. */
function tokenize(sql: string, dialect: Dialect): Token[] | undefined {
  const tokens: Token[] = [];
  const match = (regex: RegExp, at: number) => {
    regex.lastIndex = at;
    return regex.exec(sql)?.[0];
  };
  for (let i = 0; i < sql.length; ) {
    const char = sql[i]!;
    if (" \t\r\n".includes(char)) {
      i++;
    } else if (char === "'" || char === '"' || (char === "`" && dialect !== "postgresql")) {
      // Two quotes in a row stand for one. Here, they end one part and start the next, which hides nothing.
      const end = sql.indexOf(char, i + 1) + 1;
      if (end === 0) return undefined;
      // In MySQL, double quotes hold a text or a name, depending on a setting.
      if (char !== "'") tokens.push({ kind: "name", text: sql.slice(i + 1, end - 1).toLowerCase() });
      i = end;
    } else if (char === "[" && dialect === "sqlite") {
      const end = sql.indexOf("]", i);
      if (end === -1) return undefined;
      tokens.push({ kind: "name", text: sql.slice(i + 1, end).toLowerCase() });
      i = end + 1;
    } else if (/\d/.test(char) || (char === "." && /\d/.test(sql[i + 1] ?? ""))) {
      const number = match(NUMBER, i);
      // MySQL reads 1e1into as 1e1 INTO.
      if (!number) return undefined;
      i += number.length;
    } else if (char === "$") {
      // PostgreSQL's $$text$$ is not supported.
      const parameter = match(PARAMETER, i);
      if (!parameter) return undefined;
      i += parameter.length;
    } else if (SYMBOLS[dialect].test(char)) {
      tokens.push({ kind: "symbol", text: char });
      i++;
    } else {
      const word = match(WORD, i);
      if (!word) return undefined;
      i += word.length;
      // In PostgreSQL, U&"\0070g_read_file" is a name in disguise.
      if (/^u$/i.test(word) && /^&['"]/.test(sql.slice(i, i + 2))) return undefined;
      tokens.push({ kind: "word", text: word.toLowerCase() });
    }
  }
  return tokens;
}

/** A single statement that starts with SELECT or WITH cannot write without one of these. */
const WRITE_WORDS = new Set(["insert", "update", "delete", "merge", "into"]);
const LOCKING = new Set(["for share", "for key", "for no", "lock in"]);
/** Only used to explain a denial. */
const OTHER_STATEMENTS = new Set(
  (
    "alter analyze attach begin call commit copy create detach do drop exec execute explain grant handler load lock " +
    "pragma reindex rename replace reset revoke rollback savepoint set show truncate use vacuum"
  ).split(" "),
);

function checkTokens(tokens: Token[]): Failure | undefined {
  let depth = 0;
  for (const [i, { kind, text }] of tokens.entries()) {
    const [before, after] = [tokens[i - 1], tokens[i + 1]];
    if (kind === "symbol") {
      if (text === "(") depth++;
      if (text === ")" && --depth < 0) break;
      continue;
    }
    if (kind === "word") {
      if (WRITE_WORDS.has(text)) return denied(`${text.toUpperCase()} is not allowed, only SELECT.`);
      if (after?.kind === "word" && LOCKING.has(`${text} ${after.text}`)) return denied("locking rows is not allowed.", "remove FOR UPDATE, FOR SHARE or LOCK IN SHARE MODE");
    }
    // PostgreSQL also calls a function for ('x'::text).name.
    const isCall = isSymbol(after, "(") || (isSymbol(before, ".") && isSymbol(tokens[i - 2], ")"));
    if (isCall && hasSideEffects(text)) {
      return denied("the SQL calls a function that may have side effects.", "leave that function out");
    }
    // SQLite also calls these without brackets.
    if (text.startsWith("pragma_") && !READING_PRAGMAS.has(text)) {
      return denied("the SQL uses a PRAGMA that may have side effects.", "leave it out");
    }
  }
  // The parser needs very long for texts with an open bracket.
  if (depth !== 0) return unparsed("the SQL has a bracket without its partner.", "close every bracket");

  const first = tokens.find(({ text }) => text !== "(");
  if (first?.kind === "word" && (first.text === "select" || first.text === "with")) return undefined;
  const name = first?.kind === "word" && OTHER_STATEMENTS.has(first.text) ? `${first.text.toUpperCase()} is not allowed, ` : "";
  return denied(`${name}only SELECT${name ? "" : " is allowed"}.`);
}

const isSymbol = (token: Token | undefined, text: string) => token?.kind === "symbol" && token.text === text;

const words = (text: string) => text.trim().split(/\s+/);

/** Functions that write, run SQL from a text, reach files or other servers, or block. * matches any characters. */
const FUNCTIONS = words(`
  setval nextval set_config lo_* lowrite loread dblink* query_to_xml* cursor_to_xml* ts_stat ts_rewrite crosstab*
  connectby xpath_table http http_* net_http_* urlencode_and_send aws_* query_export_to_s3 table_import_from_s3 invoke
  schedule schedule_in_database unschedule alter_job brin_summarize_* brin_desummarize_* gin_clean_pending_list
  currtid* binary_upgrade_* postgres_fdw_disconnect* plpgsql_check_function*
  load_file sleep benchmark get_lock release_lock release_all_locks sys_* master_pos_wait source_pos_wait
  wait_for_executed_gtid_set wait_until_sql_thread_after_gtids group_replication_* asynchronous_connection_failover_*
  addgeometrycolumn dropgeometry* updategeometrysrid populate_geometry_columns
  insert_* update_* upsert_* delete_* remove_* drop_* create_* alter_* truncate_*
  service_* audit_log_* keyring_* version_tokens_* set_firewall_mode mysql_firewall_* lib_mysqludf_*
  load_extension readfile writefile edit eval fsdir lsdir fts3_tokenizer sqlar_* icu_load_collation
`);
/** Every other function whose name starts with pg_ is refused, because many write, read files or stop sessions. */
const READING_PG = words(`
  pg_get_* pg_typeof pg_basetype pg_*_size pg_size_pretty pg_size_bytes pg_*_is_visible pg_has_role pg_backend_pid
  pg_postmaster_start_time pg_conf_load_time pg_encoding_to_char pg_char_to_encoding pg_client_encoding pg_column_size
  pg_column_compression pg_stat_get_* pg_stat_statements pg_is_in_recovery pg_is_other_temp_schema pg_my_temp_schema
  pg_current_wal_* pg_last_wal_* pg_last_xact_replay_timestamp pg_wal_lsn_diff pg_blocking_pids pg_options_to_table
  pg_describe_object pg_identify_object pg_identify_object_as_address pg_lock_status pg_show_all_settings pg_timezone_names
  pg_timezone_abbrevs pg_collation_for pg_input_is_valid pg_input_error_info pg_partition_tree pg_partition_ancestors
  pg_partition_root pg_index_column_has_property pg_index_has_property pg_indexam_has_property pg_available_extensions
`);
const READING_PRAGMAS = new Set(
  words(`
    pragma_table_info pragma_table_xinfo pragma_table_list pragma_index_list pragma_index_info pragma_index_xinfo
    pragma_foreign_key_list pragma_foreign_key_check pragma_database_list pragma_function_list pragma_collation_list
    pragma_module_list pragma_pragma_list pragma_compile_options pragma_integrity_check pragma_quick_check
  `),
);

function hasSideEffects(name: string): boolean {
  // Some versions of MySQL ignore accents in function names.
  const plain = name.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase();
  const isIn = (list: string[]) => list.some((pattern) => matchesWildcard(pattern, plain));
  return isIn(FUNCTIONS) || (plain.startsWith("pg_") && !isIn(READING_PG));
}

// --- Parser ---

const WRITING_NODES = new Set(["insert", "update", "delete", "replace", "merge", "into"]);

function checkTree(sql: string, dialect: Dialect, dialects: readonly Dialect[]): Failure | undefined {
  let tree: unknown;
  try {
    tree = new PARSERS[dialect].Parser().astify(sql, { database: dialect });
  } catch {
    // The parser's own message quotes the SQL.
    return unparsed(`the SQL could not be parsed as ${dialect}.`, otherSql(dialects));
  }
  const statements = Array.isArray(tree) ? tree : [tree];
  if (statements.length !== 1) return denied("only one statement is allowed.", "send one SELECT statement");

  // A list of its own instead of recursion, because a statement can be nested deeper than the call stack allows.
  const waiting: [key: string, node: unknown][] = [["ast", statements[0]]];
  for (let next; (next = waiting.pop()); ) {
    const [key, node] = next;
    if (typeof node !== "object" || node === null) continue;
    const { type, ast, locking_read } = node as { type?: unknown; ast?: unknown; locking_read?: unknown };
    const isStatement = key === "ast" || key === "_next" || (key === "stmt" && !ast);
    if ((isStatement && type !== "select") || WRITING_NODES.has(type as string)) return denied("only SELECT is allowed.");
    if (locking_read) return denied("locking rows is not allowed.", "remove FOR UPDATE, FOR SHARE or LOCK IN SHARE MODE");
    for (const [name, child] of Object.entries(node)) waiting.push([name, child]);
  }
  return undefined;
}
