-- ADR-001: initialize each environment database independently.
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;

CREATE TABLE departments (
    scope TEXT NOT NULL,
    id TEXT NOT NULL,
    parent_id TEXT,
    PRIMARY KEY (scope, id),
    FOREIGN KEY (scope, parent_id) REFERENCES departments(scope, id)
) STRICT;

CREATE TABLE employees (
    scope TEXT NOT NULL,
    id TEXT NOT NULL,
    PRIMARY KEY (scope, id)
) STRICT;

CREATE TABLE department_memberships (
    scope TEXT NOT NULL,
    employee_id TEXT NOT NULL,
    department_id TEXT NOT NULL,
    PRIMARY KEY (scope, employee_id, department_id),
    FOREIGN KEY (scope, employee_id) REFERENCES employees(scope, id),
    FOREIGN KEY (scope, department_id) REFERENCES departments(scope, id)
) STRICT;

CREATE TABLE kedo_routes (
    scope TEXT NOT NULL,
    id TEXT NOT NULL,
    employee_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    profile_version INTEGER NOT NULL CHECK (profile_version > 0),
    channel TEXT CHECK (channel IN ('kedo', 'smart_process', 'approval_task')),
    state TEXT NOT NULL CHECK (state IN ('planned', 'active', 'review', 'closed')),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    PRIMARY KEY (scope, id),
    FOREIGN KEY (scope, employee_id) REFERENCES employees(scope, id)
) STRICT;

CREATE TABLE task_snapshots (
    scope TEXT NOT NULL,
    task_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 0),
    route_id TEXT,
    department_id TEXT,
    captured_at TEXT NOT NULL,
    context_sha256 TEXT NOT NULL CHECK (length(context_sha256) = 64),
    task_status INTEGER CHECK (task_status BETWEEN 1 AND 7),
    comments_state TEXT NOT NULL DEFAULT 'unknown'
        CHECK (comments_state IN ('unknown', 'complete', 'unavailable')),
    snapshot_json TEXT NOT NULL,
    PRIMARY KEY (scope, task_id, revision),
    FOREIGN KEY (scope, route_id) REFERENCES kedo_routes(scope, id),
    FOREIGN KEY (scope, department_id) REFERENCES departments(scope, id)
) STRICT;

CREATE TABLE checklist_snapshots (
    scope TEXT NOT NULL,
    task_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    item_id TEXT NOT NULL,
    completed INTEGER NOT NULL CHECK (completed IN (0, 1)),
    sort_index INTEGER CHECK (sort_index >= 0),
    PRIMARY KEY (scope, task_id, revision, item_id),
    FOREIGN KEY (scope, task_id, revision) REFERENCES task_snapshots(scope, task_id, revision)
) STRICT;

CREATE TABLE h2_audits (
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    task_id TEXT NOT NULL,
    snapshot_revision INTEGER NOT NULL,
    context_sha256 TEXT NOT NULL CHECK (length(context_sha256) = 64),
    decision TEXT CHECK (decision IN ('accept', 'rework', 'review')),
    evidence_json TEXT,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'pending_write', 'reconcile', 'done')),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    PRIMARY KEY (scope, idempotency_key),
    FOREIGN KEY (scope, task_id, snapshot_revision)
        REFERENCES task_snapshots(scope, task_id, revision),
    CHECK (decision IS NULL OR decision <> 'rework' OR evidence_json IS NOT NULL)
) STRICT;

CREATE TABLE suppressed_task_updates (
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    task_id TEXT NOT NULL,
    context_sha256 TEXT NOT NULL CHECK (length(context_sha256) = 64),
    expected_transition TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (scope, idempotency_key),
    FOREIGN KEY (scope, idempotency_key) REFERENCES h2_audits(scope, idempotency_key)
) STRICT;

CREATE INDEX suppression_lookup ON suppressed_task_updates(scope, task_id, expires_at);

CREATE TABLE h3_load_indices (
    scope TEXT NOT NULL,
    department_id TEXT NOT NULL,
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    methodology_version INTEGER NOT NULL CHECK (methodology_version > 0),
    demand_minutes INTEGER NOT NULL CHECK (demand_minutes >= 0),
    capacity_minutes INTEGER NOT NULL CHECK (capacity_minutes >= 0),
    reviewed_count INTEGER NOT NULL CHECK (reviewed_count >= 0),
    reworked_count INTEGER NOT NULL CHECK (reworked_count BETWEEN 0 AND reviewed_count),
    department_load_index TEXT,
    rework_rate TEXT,
    PRIMARY KEY (scope, department_id, window_start, window_end, methodology_version),
    FOREIGN KEY (scope, department_id) REFERENCES departments(scope, id),
    CHECK (window_end > window_start)
) STRICT;

CREATE TABLE transaction_telemetry (
    scope TEXT NOT NULL,
    cycle_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt >= 0),
    recorded_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    mode TEXT NOT NULL CHECK (mode IN ('llm', 'deterministic', 'fallback')),
    reason_code TEXT,
    tokens_in INTEGER CHECK (tokens_in >= 0),
    tokens_out INTEGER CHECK (tokens_out >= 0),
    cost_rub_e8 INTEGER CHECK (cost_rub_e8 >= 0),
    PRIMARY KEY (scope, cycle_id, stage, attempt),
    CHECK (
        mode = 'llm' OR (
            tokens_in IS NOT NULL AND tokens_in = 0 AND
            tokens_out IS NOT NULL AND tokens_out = 0 AND
            cost_rub_e8 IS NOT NULL AND cost_rub_e8 = 0
        )
    )
) STRICT;
