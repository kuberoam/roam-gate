-- Roles an admin defines: what they allow (can), and where, as patterns the
-- reconciler matches against the cluster's namespaces and apps. A binding
-- grants one with role "custom:<id>" and scope "role".
CREATE TABLE roles (
  id                TEXT PRIMARY KEY,
  name              TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description       TEXT NOT NULL DEFAULT '',
  can               TEXT NOT NULL DEFAULT '[]',
  namespaces        TEXT NOT NULL DEFAULT '[]',
  except_namespaces TEXT NOT NULL DEFAULT '[]',
  apps              TEXT NOT NULL DEFAULT '[]',
  except_apps       TEXT NOT NULL DEFAULT '[]',
  created_by        TEXT NOT NULL DEFAULT '',
  created           INTEGER NOT NULL
);
