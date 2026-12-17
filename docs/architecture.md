# Architecture (`aiworkflow`)

## 1. State Graph Execution & Guardrail Flow

```mermaid
flowchart TD
    START([Entry Node]) --> BUDGET{Budget & Loop Check}
    BUDGET -- Exceeded --> ABORT([aborted_budget / failed])
    BUDGET -- OK --> DISPATCH{Node Type}
    DISPATCH -- tool_step --> PERM{Permission & Idempotency}
    PERM -- Denied --> FAIL([failed])
    PERM -- Allowed --> EXEC[Execute Tool + Untrusted Wrap]
    EXEC --> SNAP[Save SQLite Snapshot + JSONL Trace]
    DISPATCH -- llm_step --> LLM[Provider + JSON Repair]
    LLM --> SNAP
    DISPATCH -- approval_gate --> GATE{Approved / Below Threshold?}
    GATE -- Pending --> WAIT([waiting_approval])
    GATE -- Denied/Timeout --> DENIED([denied])
    GATE -- Approved --> SNAP
    DISPATCH -- branch --> SNAP
    SNAP --> DISPATCH
    DISPATCH -- end --> DONE([completed])
```

## 2. Crash-and-Resume Sequence

```mermaid
sequenceDiagram
    participant Caller
    participant Engine
    participant SQLite as CheckpointStore
    participant Tool as Side-Effect Tool
    Caller->>Engine: start_run(stop_after_steps=2)
    Engine->>Tool: write_decision (step 1)
    Engine->>SQLite: record_idempotent_result(key)
    Engine->>SQLite: save_snapshot(step 2)
    Note over Engine: Simulated crash before 'end'
    Caller->>Engine: resume_run(run_id)
    Engine->>SQLite: load_latest_snapshot(run_id)
    Engine->>SQLite: get_idempotent_result(key)
    Note over Tool: Completed side effect NOT re-executed
    Engine->>Caller: RunResult(status="completed", duplicate_side_effects=0)
```
