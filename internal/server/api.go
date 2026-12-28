package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kuberoam/roam-gate/internal/auth"
	"github.com/kuberoam/roam-gate/internal/identity"
	"github.com/kuberoam/roam-gate/internal/kube"
	"github.com/kuberoam/roam-gate/internal/msg"
	"github.com/kuberoam/roam-gate/internal/policy"
	"github.com/kuberoam/roam-gate/internal/proxy"
	"github.com/kuberoam/roam-gate/internal/secure"
	"github.com/kuberoam/roam-gate/internal/store"
)

// ------------------------------------------------------------------- public

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	ps, err := s.enabledProviders(r.Context())
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name": "roam-gate", "version": Version, "cluster": s.cfg.ClusterName, "externalURL": s.cfg.ExternalURL,
		"providers": ps, "providerTypes": auth.Types,
	})
}

// ---------------------------------------------------------------- signed in

func (s *Server) me(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	out := map[string]any{"user": p.Name(), "admin": p.Admin}
	if p.Session != nil {
		out["groups"], out["expires"], out["session"] = p.Session.Groups, p.Session.Expires, p.Session.ID
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if p.Session == nil {
		fail(w, r, http.StatusBadRequest, msg.New(msg.BootstrapNoSession))
		return
	}
	if err := s.st.RevokeSession(r.Context(), p.Session.ID); err != nil {
		fail(w, r, 0, err)
		return
	}
	s.rec.Record(&store.Event{Kind: store.KindSession, User: p.Session.User, Groups: p.Session.Groups, Session: p.Session.ID,
		Verb: store.VerbLogout, Allowed: true, IP: proxy.ClientIP(r), UA: r.UserAgent()})
	w.WriteHeader(http.StatusNoContent)
}

// kubeconfig returns a kubeconfig for the calling session (Roam writes it for the user).
func (s *Server) kubeconfig(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if p.Session == nil {
		fail(w, r, http.StatusBadRequest, msg.New(msg.KubeconfigNeedsSSO))
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Write([]byte(s.kubeconfigYAML(p.Session, auth.BearerToken(r))))
}

// ---------------------------------------------------------------- providers

type providerOut struct {
	*store.Provider
	CallbackURL string `json:"callbackURL"`
}

func (s *Server) listProviders(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	ps, err := s.st.Providers(r.Context())
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	out := make([]providerOut, 0, len(ps))
	for _, p := range ps {
		p.Config = auth.Redacted(p)
		out = append(out, providerOut{p, s.callbackURL(p.ID)})
	}
	writeJSON(w, http.StatusOK, out)
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

func (s *Server) saveProvider(w http.ResponseWriter, r *http.Request, pr *auth.Principal) {
	var in store.Provider
	if err := readJSON(r, &in); err != nil {
		badRequest(w, r, err)
		return
	}
	ctx := r.Context()
	action := store.ActionProviderCreate
	var before *store.Provider
	if id := r.PathValue("id"); id != "" {
		old, err := s.st.Provider(ctx, id)
		if err != nil {
			fail(w, r, 0, err)
			return
		}
		in.ID, in.Created, action, before = id, old.Created, store.ActionProviderUpdate, old
		in.Config = auth.MergeSecrets(old.Config, in.Config)
	} else {
		if in.ID == "" {
			in.ID = in.Type
		}
		if _, err := s.st.Provider(ctx, in.ID); err == nil {
			fail(w, r, http.StatusConflict, msg.New(msg.ProviderExists, "id", in.ID))
			return
		}
	}
	if !idRe.MatchString(in.ID) {
		fail(w, r, http.StatusBadRequest, msg.New(msg.ProviderIDInvalid))
		return
	}
	if !slices.Contains(auth.Types, in.Type) {
		fail(w, r, http.StatusBadRequest, msg.New(msg.ProviderTypeBad, "types", strings.Join(auth.Types, ", ")))
		return
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = in.ID
	}
	if len(in.Config) == 0 {
		in.Config = json.RawMessage("{}")
	}
	// Check the settings now (discovery, required fields) rather than at the first sign-in.
	if _, err := auth.Build(ctx, &in, s.callbackURL(in.ID)); err != nil {
		fail(w, r, http.StatusBadRequest, err)
		return
	}
	if err := s.st.SaveProvider(ctx, &in); err != nil {
		fail(w, r, 0, err)
		return
	}
	d := map[string]any{"after": map[string]any{"type": in.Type, "name": in.Name, "enabled": in.Enabled, "config": auth.Redacted(&in)}}
	if before != nil {
		d["before"] = map[string]any{"type": before.Type, "name": before.Name, "enabled": before.Enabled, "config": auth.Redacted(before)}
	}
	if before != nil && before.Enabled && !in.Enabled {
		// Turning a provider off ends the sessions it started, like deleting it.
		d["sessionsEnded"] = s.endProviderSessions(ctx, in.ID)
	}
	s.adminEvent(r, pr, action, in.ID, d)
	in.Config = auth.Redacted(&in)
	writeJSON(w, http.StatusOK, providerOut{&in, s.callbackURL(in.ID)})
}

func (s *Server) deleteProvider(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id := r.PathValue("id")
	if err := s.st.DeleteProvider(r.Context(), id); err != nil {
		fail(w, r, 0, err)
		return
	}
	// Removing a sign-in method must end access through it now, not when its
	// sessions expire.
	s.adminEvent(r, p, store.ActionProviderDelete, id, map[string]any{"sessionsEnded": s.endProviderSessions(r.Context(), id)})
	w.WriteHeader(http.StatusNoContent)
}

// endProviderSessions revokes the live sessions a provider started.
func (s *Server) endProviderSessions(ctx context.Context, providerID string) int64 {
	n, err := s.st.RevokeProviderSessions(ctx, providerID)
	if err != nil {
		slog.Error("revoking sessions", "provider", providerID, "err", err)
	}
	return n
}

// testProvider checks a provider's settings: discovery for OIDC, and for LDAP
// a sign-in when a username and password are given.
func (s *Server) testProvider(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	sp, err := s.st.Provider(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	lang := msg.Lang(r)
	p, err := auth.Build(r.Context(), sp, s.callbackURL(sp.ID))
	if err != nil {
		writeJSON(w, http.StatusOK, testResult{Error: msg.Localize(lang, err)})
		return
	}
	res := testResult{OK: true}
	if sc, ok := p.(auth.Scoped); ok {
		res.Scopes = sc.Scopes()
	}
	if wr, ok := p.(auth.Warner); ok {
		for _, w := range wr.Warnings() {
			res.Warnings = append(res.Warnings, msg.Localize(lang, w))
		}
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&body)
	if pl, ok := p.(auth.PasswordLogin); ok && body.Username != "" {
		id, err := pl.Login(r.Context(), body.Username, body.Password)
		if err != nil {
			writeJSON(w, http.StatusOK, testResult{Error: msg.Localize(lang, err)})
			return
		}
		writeJSON(w, http.StatusOK, testResult{OK: true, User: id.UserID(), Groups: id.GroupIDs()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type testResult struct {
	OK     bool     `json:"ok"`
	Error  string   `json:"error,omitempty"`
	User   string   `json:"user,omitempty"`
	Groups []string `json:"groups,omitempty"`
	// Scopes Gate asks for: the app or client at the provider must allow them.
	Scopes   []string `json:"scopes,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// -------------------------------------------------------------------- users

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	us, err := s.st.Users(r.Context())
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	writeJSON(w, http.StatusOK, us)
}

func (s *Server) patchUser(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var body struct {
		Disabled *bool `json:"disabled"`
	}
	if err := readJSON(r, &body); err != nil || body.Disabled == nil {
		fail(w, r, http.StatusBadRequest, msg.New(msg.UserPatchInvalid))
		return
	}
	id := r.PathValue("id")
	if err := s.st.SetUserDisabled(r.Context(), id, *body.Disabled); err != nil {
		fail(w, r, 0, err)
		return
	}
	action := store.ActionUserEnable
	if *body.Disabled {
		action = store.ActionUserDisable
	}
	s.adminEvent(r, p, action, id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	gs, err := s.st.Groups(r.Context())
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	type group struct {
		ID    string `json:"id"`
		Users int    `json:"users"`
	}
	out := make([]group, 0, len(gs))
	for id, n := range gs {
		out = append(out, group{id, n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	writeJSON(w, http.StatusOK, out)
}

// ------------------------------------------------------------ local groups

type localGroupOut struct {
	Group   string   `json:"group"`
	Role    string   `json:"role"`
	Members []string `json:"members"`
}

func (s *Server) listLocalGroups(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	members, err := s.st.LocalGroupMembers(r.Context())
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	names := make([]string, 0, len(identity.LocalGroupRoles))
	for name := range identity.LocalGroupRoles {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]localGroupOut, 0, len(names))
	for _, name := range names {
		ms := append([]string{}, members[name]...) // never nil: an empty group must encode as [], not null
		sort.Strings(ms)
		out = append(out, localGroupOut{Group: name, Role: identity.LocalGroupRoles[name], Members: ms})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) setLocalGroupMember(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	group, user := r.PathValue("group"), strings.ToLower(strings.TrimSpace(r.PathValue("user")))
	if _, ok := identity.LocalGroupRoles[group]; !ok {
		fail(w, r, http.StatusBadRequest, msg.New(msg.GroupUnknown, "group", group))
		return
	}
	if user == "" {
		fail(w, r, http.StatusBadRequest, msg.New(msg.UserRequired))
		return
	}
	member := r.Method == http.MethodPut
	if err := s.st.SetLocalGroupMember(r.Context(), group, user, p.Name(), member); err != nil {
		fail(w, r, 0, err)
		return
	}
	action := store.ActionGroupLeave
	if member {
		action = store.ActionGroupJoin
	}
	s.adminEvent(r, p, action, user, map[string]any{"group": group})
	w.WriteHeader(http.StatusNoContent)
}

// ----------------------------------------------------------------- bindings

type bindingOut struct {
	*store.Binding
	Status *policy.Status `json:"status,omitempty"`
}

func (s *Server) listBindings(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	bs, err := s.st.Bindings(r.Context())
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	statuses, _, _ := s.policy.Statuses()
	lang := msg.Lang(r)
	out := make([]bindingOut, 0, len(bs))
	for _, b := range bs {
		o := bindingOut{Binding: b}
		if st, ok := statuses[b.ID]; ok {
			st = st.Localized(lang)
			o.Status = &st
		}
		out = append(out, o)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) saveBinding(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in store.Binding
	if err := readJSON(r, &in); err != nil {
		badRequest(w, r, err)
		return
	}
	ctx := r.Context()
	action := store.ActionBindingCreate
	var before *store.Binding
	if id := r.PathValue("id"); id != "" {
		old, err := s.st.Binding(ctx, id)
		if err != nil {
			fail(w, r, 0, err)
			return
		}
		in.ID, in.Created, in.CreatedBy, action, before = id, old.Created, old.CreatedBy, store.ActionBindingUpdate, old
	} else {
		in.ID, in.CreatedBy, in.Created = secure.Name(), p.Name(), time.Time{}
	}
	in.Subject = strings.TrimSpace(in.Subject)
	if err := policy.Validate(&in); err != nil {
		fail(w, r, http.StatusBadRequest, err)
		return
	}
	if id := in.CustomRoleID(); id != "" {
		if _, err := s.st.Role(ctx, id); errors.Is(err, store.ErrNotFound) {
			fail(w, r, http.StatusBadRequest, msg.New(msg.RoleUnknown))
			return
		} else if err != nil {
			fail(w, r, 0, err)
			return
		}
	}
	if err := s.st.SaveBinding(ctx, &in); err != nil {
		fail(w, r, 0, err)
		return
	}
	s.adminEvent(r, p, action, in.ID, map[string]any{"before": before, "after": in})
	s.policy.Trigger()
	writeJSON(w, http.StatusOK, in)
}

func (s *Server) deleteBinding(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	id := r.PathValue("id")
	old, err := s.st.Binding(ctx, id)
	if err == nil {
		err = s.st.DeleteBinding(ctx, id)
	}
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	s.adminEvent(r, p, store.ActionBindingDelete, id, map[string]any{"before": old})
	s.policy.Trigger()
	w.WriteHeader(http.StatusNoContent)
}

// ------------------------------------------------------------- custom roles

func (s *Server) listRoles(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	rs, err := s.st.Roles(r.Context())
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	writeJSON(w, http.StatusOK, append([]*store.CustomRole{}, rs...))
}

func (s *Server) saveRole(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in store.CustomRole
	if err := readJSON(r, &in); err != nil {
		badRequest(w, r, err)
		return
	}
	ctx := r.Context()
	action := store.ActionRoleCreate
	var before *store.CustomRole
	if id := r.PathValue("id"); id != "" {
		old, err := s.st.Role(ctx, id)
		if err != nil {
			fail(w, r, 0, err)
			return
		}
		in.ID, in.Created, in.CreatedBy, action, before = id, old.Created, old.CreatedBy, store.ActionRoleUpdate, old
	} else {
		in.ID, in.CreatedBy, in.Created = secure.Name(), p.Name(), time.Time{}
	}
	if err := policy.ValidateRole(&in); err != nil {
		fail(w, r, http.StatusBadRequest, err)
		return
	}
	if err := s.st.SaveRole(ctx, &in); err != nil {
		fail(w, r, conflict(err), err)
		return
	}
	s.adminEvent(r, p, action, in.Name, map[string]any{"before": before, "after": in})
	s.policy.Trigger()
	writeJSON(w, http.StatusOK, in)
}

// conflict is the status for a role that clashes with what is there; 0 lets
// fail pick one.
func conflict(err error) int {
	if c := msg.CodeOf(err); c == msg.RoleNameTaken || c == msg.RoleInUse {
		return http.StatusConflict
	}
	return 0
}

func (s *Server) deleteRole(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	old, err := s.st.Role(ctx, r.PathValue("id"))
	if err == nil {
		err = s.st.DeleteRole(ctx, old.ID)
	}
	if err != nil {
		fail(w, r, conflict(err), err)
		return
	}
	s.adminEvent(r, p, store.ActionRoleDelete, old.Name, map[string]any{"before": old})
	w.WriteHeader(http.StatusNoContent)
}

// previewRole says what a role being written would cover, without saving it.
func (s *Server) previewRole(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	var in store.CustomRole
	if err := readJSON(r, &in); err != nil {
		badRequest(w, r, err)
		return
	}
	out, err := s.policy.Preview(r.Context(), &in, msg.Lang(r))
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ----------------------------------------------------------------- sessions

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	ss, err := s.st.Sessions(r.Context(), r.URL.Query().Get("user"), r.URL.Query().Get("all") == "true")
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	writeJSON(w, http.StatusOK, ss)
}

func (s *Server) revokeSession(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id := r.PathValue("id")
	if err := s.st.RevokeSession(r.Context(), id); err != nil {
		fail(w, r, 0, err)
		return
	}
	s.adminEvent(r, p, store.ActionSessionRevoke, id, nil)
	w.WriteHeader(http.StatusNoContent)
}

// -------------------------------------------------------------------- audit

func (s *Server) queryAudit(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	q := r.URL.Query()
	parseTime := func(k string) (time.Time, error) {
		v := q.Get(k)
		if v == "" {
			return time.Time{}, nil
		}
		return time.Parse(time.RFC3339, v)
	}
	var aq store.AuditQuery
	var err error
	if aq.Since, err = parseTime("since"); err != nil {
		fail(w, r, http.StatusBadRequest, msg.New(msg.TimeInvalid, "field", "since"))
		return
	}
	if aq.Until, err = parseTime("until"); err != nil {
		fail(w, r, http.StatusBadRequest, msg.New(msg.TimeInvalid, "field", "until"))
		return
	}
	aq.User, aq.Kind, aq.Verb, aq.Namespace, aq.Resource, aq.Text = q.Get("user"), q.Get("kind"), q.Get("verb"), q.Get("namespace"), q.Get("resource"), q.Get("q")
	aq.Denied = q.Get("denied") == "true"
	aq.Before, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	aq.Limit, _ = strconv.Atoi(q.Get("limit"))
	events, err := s.st.Audit(r.Context(), aq)
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	if events == nil {
		events = []*store.Event{}
	}
	writeJSON(w, http.StatusOK, events)
}

// ------------------------------------------------------------------ cluster

// clusterRoles lists ClusterRoles a binding can grant (system ones and those
// made for custom roles hidden).
func (s *Server) clusterRoles(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	list, err := s.kc.RBAC.ClusterRoles().List(ctx, metav1.ListOptions{})
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	out := []string{}
	for _, x := range list.Items {
		if !strings.HasPrefix(x.Name, "system:") && x.Labels[kube.LabelCustomRole] == "" {
			out = append(out, x.Name)
		}
	}
	sort.Strings(out)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) namespaces(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	list, err := s.kc.Core.Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		fail(w, r, 0, err)
		return
	}
	out := make([]string, 0, len(list.Items))
	for _, x := range list.Items {
		out = append(out, x.Name)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	_, last, lastErr := s.policy.Statuses()
	objs, err := s.policy.ManagedObjects(r.Context())
	out := map[string]any{"version": Version, "reconciled": last, "reconcileError": lastErr, "managedObjects": objs}
	if err != nil {
		out["managedObjectsError"] = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}
