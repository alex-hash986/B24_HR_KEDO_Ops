CREATE TABLE emulator_task_tags (
    scope TEXT NOT NULL,
    task_id INTEGER NOT NULL REFERENCES emulator_tasks(id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    PRIMARY KEY(scope,task_id,tag)
) STRICT;
CREATE TABLE h1_runs (
    scope TEXT NOT NULL,
    route_id TEXT NOT NULL,
    department_id TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    PRIMARY KEY(scope,route_id),
    FOREIGN KEY(scope,route_id) REFERENCES kedo_routes(scope,id)
) STRICT;
CREATE TABLE h1_steps (
    scope TEXT NOT NULL,
    route_id TEXT NOT NULL,
    step_id TEXT NOT NULL,
    deadline TEXT NOT NULL,
    task_id TEXT,
    state TEXT NOT NULL CHECK(state IN ('planned','writing','active','closed')),
    escalated_at TEXT,
    PRIMARY KEY(scope,route_id,step_id),
    FOREIGN KEY(scope,route_id) REFERENCES kedo_routes(scope,id)
) STRICT;
CREATE TABLE h2_results (
    scope TEXT NOT NULL,
    audit_key TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    comments_state TEXT NOT NULL,
    reason TEXT,
    own_comment TEXT,
    PRIMARY KEY(scope,audit_key),
    FOREIGN KEY(scope,audit_key) REFERENCES h2_audits(scope,idempotency_key)
) STRICT;
CREATE TABLE h3_recommendations (
    scope TEXT NOT NULL,
    id TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY(scope,id)
) STRICT;
