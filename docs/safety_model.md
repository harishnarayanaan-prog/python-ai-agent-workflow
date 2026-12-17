# Safety Model (`aiworkflow`)

1. **Deny-by-Default Permissions**: Only tools listed in `workflow.allowed_tools` may execute, bounded by `tool_call_budgets`.
2. **Workspace Jail**: `sandbox_read_file` and `sandbox_write_file` reject `..` traversal, absolute paths, Windows drive paths, symlinks, and Windows junctions (`os.path.isjunction`) escaping the workspace.
3. **Read-Only SQLite**: `sql_query` opens SQLite with `?mode=ro`, attaches `set_authorizer` permitting only `SQLITE_SELECT`, `SQLITE_READ`, and `SQLITE_FUNCTION` (blocking `load_extension`), and rejects multiple statements, comments with DDL/DML, `PRAGMA`, and `ATTACH`.
4. **AST-Only Calculator**: Uses `ast.parse(..., mode="eval")` over arithmetic operators only; never `eval`/`exec`.
5. **Untrusted Tool Outputs & Redaction**: Tool outputs are wrapped with `__untrusted_data__: true` and scanned for injection directives; trace logs redact API-key, Bearer-token, email, and SSN patterns.
6. **Human Approval Gates**: Write/external effects above threshold pause in `waiting_approval`; timeout resolves to `denied`.
