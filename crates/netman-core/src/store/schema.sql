CREATE TABLE changes (
    id INTEGER PRIMARY KEY,
    controller TEXT NOT NULL,
    kind TEXT NOT NULL,
    outcome TEXT NOT NULL,
    record TEXT NOT NULL
);
CREATE TABLE resources (
    controller TEXT NOT NULL,
    site TEXT NOT NULL,
    address TEXT NOT NULL,
    kind TEXT NOT NULL,
    vendor_id TEXT NOT NULL,
    netman_id TEXT NOT NULL,
    settings TEXT,
    PRIMARY KEY (controller, site, address, kind, vendor_id)
);
PRAGMA user_version = 2;
