# Safety Model (`aiworkflow`)

1. **Deny-by-Default Permissions**: Only tools listed in `workflow.allowed_tools` may execute, bounded by `tool_call_budgets`.
2. **Workspace Jail**: `sandbox_read_file` and `sandbox_write_file` reject `..` traversal, absolute paths, Windows drive paths, URL-encoded (`%`) paths, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), trailing dots/spaces, NTFS alternate data streams (`:`), control/invalid chars, symlinks, and Windows junctions (`os.path.isjunction`) escaping the workspace. Outside the sandbox on Windows, `test_sandbox_blocks_symlink_or_junction_escape` executes using `cmd /c mklink /J` and passes.
3. **Read-Only SQLite**: `sql_query` opens SQLite with `?mode=ro`, enforces a 10,000-character query limit, attaches `set_authorizer` permitting only `SQLITE_SELECT`, `SQLITE_READ`, and `SQLITE_FUNCTION` (blocking `load_extension`), and rejects multiple statements, comments with DDL/DML, `PRAGMA`, and `ATTACH`.
4. **AST-Only Calculator**: Uses `ast.parse(..., mode="eval")` over arithmetic operators only; never `eval`/`exec`.
5. **Untrusted Tool Outputs & Redaction**: Tool outputs are wrapped with `__untrusted_data__: true` and scanned for injection directives; trace logs redact API-key, Bearer-token, email, and SSN patterns.
6. **Human Approval Gates**: Write/external effects above threshold pause in `waiting_approval`; timeout resolves to `denied`.
7. **YAML Parsing Limits**: `parse_workflow_yaml` enforces `MAX_YAML_BYTES` (262,144), `MAX_YAML_DEPTH` (32), `MAX_YAML_NODES` (10,000), and rejects YAML anchors/aliases (`AliasEvent`) and duplicate mapping keys via a custom `yaml.SafeLoader` subclass.
