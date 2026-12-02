CREATE TABLE core_environment (
    id INTEGER PRIMARY KEY CHECK(id=1),
    mode TEXT NOT NULL CHECK(mode IN ('emulator','cloud'))
) STRICT;
CREATE TABLE webhook_events (
    scope TEXT NOT NULL,
    event_key TEXT NOT NULL,
    task_id TEXT NOT NULL,
    context_sha256 TEXT,
    transition TEXT NOT NULL,
    disposition TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    delivery_sha256 TEXT,
    PRIMARY KEY(scope,event_key)
) STRICT;
ALTER TABLE transaction_telemetry ADD COLUMN reserved_rub_e8 INTEGER NOT NULL DEFAULT 0
    CHECK(reserved_rub_e8 >= 0);
CREATE TABLE prompt_manifests (
    scope TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    prompt_sha256 TEXT NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY(scope,manifest_sha256)
) STRICT;
CREATE TABLE llm_attempt_manifests (
    scope TEXT NOT NULL,
    cycle_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    model TEXT NOT NULL,
    input_rub TEXT NOT NULL,
    output_rub TEXT NOT NULL,
    PRIMARY KEY(scope,cycle_id,stage,attempt),
    FOREIGN KEY(scope,cycle_id,stage,attempt)
        REFERENCES transaction_telemetry(scope,cycle_id,stage,attempt),
    FOREIGN KEY(scope,manifest_sha256) REFERENCES prompt_manifests(scope,manifest_sha256)
) STRICT;
CREATE TABLE emulator_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    responsible_id INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('2','5'))
) STRICT;
CREATE TABLE emulator_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES emulator_tasks(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN (0,1)),
    sort_index INTEGER NOT NULL CHECK(sort_index >= 0)
) STRICT;
CREATE TABLE emulator_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES emulator_tasks(id) ON DELETE CASCADE,
    message TEXT NOT NULL
) STRICT;
CREATE TABLE emulator_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    payload TEXT NOT NULL
) STRICT;
