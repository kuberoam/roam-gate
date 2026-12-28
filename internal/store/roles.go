package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/kuberoam/roam-gate/internal/msg"
)

// What a custom role allows beyond reading, which every role does.
const (
	CanExec         = "exec"         // a shell in, or attach to, a container
	CanPortForward  = "portforward"  // port-forward to pods
	CanRestart      = "restart"      // delete and evict pods, scale workloads
	CanDeploy       = "deploy"       // change workloads
	CanConfig       = "config"       // change config maps, services and ingresses
	CanSecrets      = "secrets"      // read Secrets
	CanSecretsWrite = "secretsWrite" // change Secrets
)

// CustomRolePrefix starts a binding's role when it names a CustomRole.
const CustomRolePrefix = "custom:"

// CustomRole is a role an admin defined. Its patterns are regular expressions
// that must match a whole name, so a plain name matches just itself.
type CustomRole struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Description      string    `json:"description,omitempty"`
	Can              []string  `json:"can"`
	Namespaces       []string  `json:"namespaces"`
	ExceptNamespaces []string  `json:"exceptNamespaces"`
	Apps             []string  `json:"apps"` // none: everything in the namespaces
	ExceptApps       []string  `json:"exceptApps"`
	CreatedBy        string    `json:"createdBy"`
	Created          time.Time `json:"created"`
}

// CustomRoleID is the custom role a binding grants, or "" for a ClusterRole.
func (b *Binding) CustomRoleID() string {
	// Scope tells it from a ClusterRole that happens to be named custom:….
	if id, ok := strings.CutPrefix(b.Role, CustomRolePrefix); ok && b.Scope == ScopeRole {
		return id
	}
	return ""
}

const roleCols = `id, name, description, can, namespaces, except_namespaces, apps, except_apps, created_by, created`

// list encodes as [] when empty, never null.
func list(v string) []string { return append([]string{}, strs(v)...) }

func scanRole(row interface{ Scan(...any) error }) (*CustomRole, error) {
	var r CustomRole
	var can, ns, xns, apps, xapps string
	var created int64
	if err := row.Scan(&r.ID, &r.Name, &r.Description, &can, &ns, &xns, &apps, &xapps, &r.CreatedBy, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.Can, r.Namespaces, r.ExceptNamespaces, r.Apps, r.ExceptApps = list(can), list(ns), list(xns), list(apps), list(xapps)
	r.Created = fromMs(created)
	return &r, nil
}

func (s *Store) Role(ctx context.Context, id string) (*CustomRole, error) {
	return scanRole(s.db.QueryRowContext(ctx, `SELECT `+roleCols+` FROM roles WHERE id = ?`, id))
}

func (s *Store) Roles(ctx context.Context) ([]*CustomRole, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+roleCols+` FROM roles ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*CustomRole
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SaveRole creates or updates a role; two roles can't share a name.
func (s *Store) SaveRole(ctx context.Context, r *CustomRole) error {
	if r.Created.IsZero() {
		r.Created = time.Now()
	}
	all, err := s.Roles(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(all, func(o *CustomRole) bool { return o.ID != r.ID && strings.EqualFold(o.Name, r.Name) }) {
		return msg.New(msg.RoleNameTaken, "name", r.Name)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO roles (`+roleCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, description = excluded.description, can = excluded.can, namespaces = excluded.namespaces,
			except_namespaces = excluded.except_namespaces, apps = excluded.apps, except_apps = excluded.except_apps`,
		r.ID, r.Name, r.Description, toJSON(r.Can), toJSON(r.Namespaces), toJSON(r.ExceptNamespaces), toJSON(r.Apps), toJSON(r.ExceptApps), r.CreatedBy, ms(r.Created))
	s.bindingsVersion.Add(1)
	return err
}

// DeleteRole deletes a role no binding grants.
func (s *Store) DeleteRole(ctx context.Context, id string) error {
	defer s.bindingsVersion.Add(1)
	// One statement, so a grant made at the same moment can't be left without its role.
	res, err := s.db.ExecContext(ctx, `DELETE FROM roles WHERE id = ? AND NOT EXISTS (SELECT 1 FROM bindings WHERE role = ? AND scope = ?)`, id, CustomRolePrefix+id, ScopeRole)
	if err := one(res, err); !errors.Is(err, ErrNotFound) {
		return err
	}
	if _, err := s.Role(ctx, id); err != nil {
		return err
	}
	return msg.New(msg.RoleInUse)
}
