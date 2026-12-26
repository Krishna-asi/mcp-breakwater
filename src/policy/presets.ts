// The built-in presets. They use the policy file format and go through the same checks.
// When one is loaded, its name goes in front of its rule IDs, as in "dev-safe/sql".
//
// The names come from widely used servers: the MCP reference servers, postgres-mcp, Supabase,
// Neon, DBHub, the MySQL servers, Desktop Commander and GitHub.
import type { PolicyFileInput, PresetName } from "./schema.js";

type RuleInput = NonNullable<PolicyFileInput["rules"]>[number];

const sql: RuleInput = {
  id: "sql",
  match: {
    tools: [
      "query",
      "execute_sql",
      "run_sql",
      "run_sql_transaction",
      "execute_query",
      "run_query",
      "read_query",
      "write_query",
      "export_query",
      "postgres_query",
      "mysql_query",
      "sqlite_query",
      "create_table",
      "alter_table",
      "apply_migration",
      // With analyze: true, these run the statement they explain.
      "explain_query",
      "explain_sql",
      "explain_sql_statement",
    ],
  },
  constraints: {
    sql_readonly_ast: {
      arg_field: ["sql", "query", "statement"],
      // A preset cannot know the database, and one dialect's parser can miss a write in another.
      dialect: ["postgresql", "mysql", "sqlite"],
    },
  },
  action: "allow",
};

const FILE_READ_TOOLS = [
  "read_file",
  "read_text_file",
  "read_media_file",
  "read_multiple_files",
  "list_directory",
  "list_directory_with_sizes",
  "directory_tree",
  "search_files",
  "get_file_info",
];
const FILE_WRITE_TOOLS = [
  "write_file",
  "append_file",
  "edit_file",
  "edit_block",
  "write_pdf",
  "create_directory",
  "move_file",
  "copy_file",
  "delete_file",
  "delete_directory",
];
/** Can return lines from every file in its folder, also from secret ones, so strict-readonly does not allow it. */
const FILE_SEARCH_TOOL = "start_search";

const jail = {
  allowed_roots: ["./"],
  deny_globs: [
    "**/.env*",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/.ssh/**",
    "**/.aws/**",
    "**/.npmrc",
    "**/.netrc",
    "**/.git-credentials",
  ],
};

const files = (tools: string[]): RuleInput => ({
  id: "files",
  match: { tools },
  constraints: {
    path_jail: { arg_field: ["path", "paths", "file_path", "relative_path", "source", "destination", "outputPath"], ...jail },
  },
  action: "allow",
});

export const PRESETS: Record<PresetName, PolicyFileInput & { rules: RuleInput[] }> = {
  "strict-readonly": {
    version: "1",
    defaults: { action: "deny" },
    rules: [
      {
        // No read*: that verb mostly means files, and only the tools in "files" have their paths checked.
        id: "read-names",
        match: {
          tools: [
            "get*",
            "list*",
            "search*",
            "find*",
            "describe*",
            "*_get_*",
            "*_list_*",
            "*_search_*",
            "issue_read",
            "pull_request_read",
          ],
        },
        action: "allow",
      },
      {
        // Read-style names that also say they write, such as find_and_delete or getOrCreate.
        id: "write-names",
        match: {
          tools: [
            "*_and_*",
            "*_or_*",
            "*create*",
            "*insert*",
            "*update*",
            "*upsert*",
            "*modify*",
            "*replace*",
            "*write*",
            "*delete*",
            "*remove*",
          ],
        },
        action: "deny",
      },
      sql,
      files(FILE_READ_TOOLS),
    ],
  },

  "dev-safe": {
    version: "1",
    defaults: { action: "allow" },
    rules: [
      sql,
      files([...FILE_READ_TOOLS, ...FILE_WRITE_TOOLS, FILE_SEARCH_TOOL]),
      {
        // Its "content" and "options" can name files to put into the PDF, which path_jail does not see.
        id: "hidden-paths",
        match: { tools: ["write_pdf"] },
        action: "require_approval",
      },
      {
        id: "file-resources",
        match: { resources: ["file://**"] },
        constraints: { path_jail: jail },
        action: "allow",
      },
      {
        id: "destructive",
        match: {
          tools: ["*delete*", "*remove*", "*destroy*", "*purge*", "*truncate*", "drop_*", "drop-*", "*_drop_*"],
        },
        action: "require_approval",
      },
    ],
  },

  "pii-only": {
    version: "1",
    defaults: { action: "allow" },
    rules: [],
  },
};
