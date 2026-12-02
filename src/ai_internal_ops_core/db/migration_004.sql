CREATE TABLE h3_load_details (
    scope TEXT NOT NULL,
    department_id TEXT NOT NULL,
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    methodology_version INTEGER NOT NULL,
    overdue INTEGER NOT NULL CHECK (overdue >= 0),
    onboarding_overdue INTEGER NOT NULL CHECK (onboarding_overdue >= 0),
    incomplete INTEGER NOT NULL CHECK (incomplete >= 0),
    PRIMARY KEY(scope, department_id, window_start, window_end, methodology_version),
    FOREIGN KEY(scope, department_id, window_start, window_end, methodology_version)
        REFERENCES h3_load_indices
) STRICT;
