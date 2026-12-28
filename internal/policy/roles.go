package policy

import (
	"cmp"
	"context"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kuberoam/roam-gate/internal/kube"
	"github.com/kuberoam/roam-gate/internal/msg"
	"github.com/kuberoam/roam-gate/internal/store"
)

// Custom roles. Kubernetes RBAC knows no patterns, so the reconciler expands
// a role's patterns into what matches now, and again whenever a namespace or
// an app appears (inventory.go):
//
//   - A role for whole namespaces becomes a ClusterRole, bound in each
//     matching namespace.
//   - A role for some apps becomes a Role in each namespace that has one,
//     naming those apps' workloads and pods, and bound there. RBAC can't
//     limit list and watch to some names, so such a role still sees that the
//     namespace's other workloads exist, but not their logs or config.

// Limits on what one role holds, so matching stays cheap.
const (
	maxPatterns   = 50
	maxPatternLen = 200
)

// allCan is every permission, in the order they are shown.
var allCan = []string{store.CanExec, store.CanPortForward, store.CanRestart, store.CanDeploy, store.CanConfig, store.CanSecrets, store.CanSecretsWrite}

// notPerApp are the permissions RBAC can't tie to an app: nothing says which
// app a config map, Service or Secret belongs to.
var notPerApp = []string{store.CanConfig, store.CanSecrets, store.CanSecretsWrite}

// ValidateRole checks a role before it is saved, and normalizes it.
func ValidateRole(r *store.CustomRole) error {
	r.Name, r.Description = strings.TrimSpace(r.Name), strings.TrimSpace(r.Description)
	if r.Name == "" {
		return msg.New(msg.RoleNameRequired)
	}
	return validateRules(r)
}

// validateRules is ValidateRole without the name, for a role being drafted.
func validateRules(r *store.CustomRole) error {
	for _, c := range r.Can {
		if !slices.Contains(allCan, c) {
			return msg.New(msg.RoleCanUnknown, "can", c)
		}
	}
	can := map[string]bool{}
	for _, c := range r.Can {
		can[c] = true
	}
	// Changing a workload can restart it; whoever writes Secrets sees them.
	can[store.CanRestart] = can[store.CanRestart] || can[store.CanDeploy]
	can[store.CanSecrets] = can[store.CanSecrets] || can[store.CanSecretsWrite]
	r.Can = slices.DeleteFunc(slices.Clone(allCan), func(c string) bool { return !can[c] })
	for _, l := range []*[]string{&r.Namespaces, &r.ExceptNamespaces, &r.Apps, &r.ExceptApps} {
		out := []string{}
		for _, p := range *l {
			if p = strings.TrimSpace(p); p != "" && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
		if len(out) > maxPatterns || slices.ContainsFunc(out, func(p string) bool { return len(p) > maxPatternLen }) {
			return msg.New(msg.RoleTooManyPattern, "max", strconv.Itoa(maxPatterns), "length", strconv.Itoa(maxPatternLen))
		}
		*l = out
		if _, err := compile(out); err != nil {
			return err
		}
	}
	if len(r.Namespaces) == 0 {
		return msg.New(msg.RoleNeedsNamespace)
	}
	if perApp(r) {
		for _, c := range notPerApp {
			if can[c] {
				return msg.New(msg.RoleNotPerApp, "can", c)
			}
		}
	}
	return nil
}

// perApp says whether a role covers some apps rather than whole namespaces.
func perApp(r *store.CustomRole) bool { return len(r.Apps) > 0 || len(r.ExceptApps) > 0 }

// patterns match whole names.
type patterns []*regexp.Regexp

func compile(ps []string) (patterns, error) {
	out := make(patterns, len(ps))
	for i, p := range ps {
		// Compiled alone first: "a)|(b" is only valid, and unanchored, wrapped.
		if _, err := regexp.Compile(p); err != nil {
			return nil, msg.Wrap(msg.RolePatternInvalid, err, "pattern", p)
		}
		re, err := regexp.Compile(`^(?:` + p + `)$`)
		if err != nil {
			return nil, msg.Wrap(msg.RolePatternInvalid, err, "pattern", p)
		}
		out[i] = re
	}
	return out, nil
}

func (ps patterns) match(name string) bool {
	return slices.ContainsFunc(ps, func(re *regexp.Regexp) bool { return re.MatchString(name) })
}

// matcher is a role's patterns, compiled.
type matcher struct {
	role                       *store.CustomRole
	self                       string // Gate's own namespace
	ns, exceptNs, app, exceptA patterns
}

func newMatcher(r *store.CustomRole, self string) (*matcher, error) {
	m := &matcher{role: r, self: self}
	var err error
	for _, x := range []struct {
		to   *patterns
		from []string
	}{{&m.ns, r.Namespaces}, {&m.exceptNs, r.ExceptNamespaces}, {&m.app, r.Apps}, {&m.exceptA, r.ExceptApps}} {
		if *x.to, err = compile(x.from); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// namespace says whether the role covers a namespace. Kubernetes' own
// namespaces and Gate's must be written out: a shell in one of their pods
// leads to the whole cluster, which nobody means by ".*".
func (m *matcher) namespace(ns string) bool {
	if m.exceptNs.match(ns) {
		return false
	}
	if strings.HasPrefix(ns, "kube-") || ns == m.self {
		return slices.Contains(m.role.Namespaces, ns)
	}
	return m.ns.match(ns)
}

// appName says whether the role covers an app of a namespace it covers.
func (m *matcher) appName(app string) bool {
	return (len(m.app) == 0 || m.app.match(app)) && !m.exceptA.match(app)
}

// customRoleName names the ClusterRole or Roles made for a custom role.
func customRoleName(id string) string { return ObjectPrefix + "role-" + id }

const (
	labelRules = "kuberoam.dev/custom-role-rules" // what a custom role aggregates
	apiRBAC    = rbacv1.GroupName
)

var (
	read       = []string{"get", "list", "watch"}
	write      = []string{"create", "update", "patch", "delete"}
	connect    = []string{"get", "create"}
	changeOnly = []string{"update", "patch", "delete"} // create can't be limited to names
)

// clusterRules are what a role for whole namespaces allows beyond reading,
// the same way roam-gate-techlead does (chart templates/roles.yaml).
func clusterRules(can []string) []rbacv1.PolicyRule {
	var out []rbacv1.PolicyRule
	rule := func(group string, verbs []string, resources ...string) {
		out = append(out, rbacv1.PolicyRule{APIGroups: []string{group}, Resources: resources, Verbs: verbs})
	}
	for _, c := range can {
		switch c {
		case store.CanExec:
			rule("", connect, "pods/exec", "pods/attach")
		case store.CanPortForward:
			rule("", connect, "pods/portforward")
		case store.CanRestart:
			rule("", []string{"delete"}, "pods")
			rule("", []string{"create"}, "pods/eviction")
			rule("apps", []string{"update", "patch"}, "deployments/scale", "statefulsets/scale", "replicasets/scale")
		case store.CanDeploy:
			rule("apps", write, "deployments", "statefulsets", "daemonsets", "replicasets")
			rule("batch", write, "jobs", "cronjobs")
			rule("autoscaling", write, "horizontalpodautoscalers")
			rule("policy", write, "poddisruptionbudgets")
		case store.CanConfig:
			rule("", write, "configmaps", "services")
			rule("networking.k8s.io", write, "ingresses")
		case store.CanSecrets:
			rule("", read, "secrets")
		case store.CanSecretsWrite:
			rule("", write, "secrets")
		}
	}
	return out
}

// appRules are what a role for some apps allows in one namespace: reading
// what the namespace runs, and the rest on the apps' own workloads and pods.
func appRules(can []string, objs []object) []rbacv1.PolicyRule {
	out := []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"namespaces", "pods", "services", "endpoints", "events", "replicationcontrollers", "persistentvolumeclaims"}, Verbs: read},
		{APIGroups: []string{"apps"}, Resources: []string{"deployments", "statefulsets", "daemonsets", "replicasets"}, Verbs: read},
		{APIGroups: []string{"batch"}, Resources: []string{"jobs", "cronjobs"}, Verbs: read},
		{APIGroups: []string{"autoscaling"}, Resources: []string{"horizontalpodautoscalers"}, Verbs: read},
		{APIGroups: []string{"policy"}, Resources: []string{"poddisruptionbudgets"}, Verbs: read},
		{APIGroups: []string{"networking.k8s.io"}, Resources: []string{"ingresses"}, Verbs: read},
		{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: read},
		{APIGroups: []string{"events.k8s.io"}, Resources: []string{"events"}, Verbs: read},
		{APIGroups: []string{"metrics.k8s.io"}, Resources: []string{"pods"}, Verbs: read},
	}
	names := map[string][]string{} // by resource
	for _, o := range objs {
		names[o.resource] = append(names[o.resource], o.name)
	}
	// rule allows verbs on the apps' objects of one resource. Without a name
	// there is no rule at all: RBAC reads an empty list as every object.
	rule := func(group, resource string, verbs []string, subresources ...string) {
		ns := slices.Compact(slices.Sorted(slices.Values(names[resource])))
		if len(ns) == 0 {
			return
		}
		what := []string{resource}
		if len(subresources) > 0 {
			what = nil
			for _, s := range subresources {
				what = append(what, resource+"/"+s)
			}
		}
		out = append(out, rbacv1.PolicyRule{APIGroups: []string{group}, Resources: what, ResourceNames: ns, Verbs: verbs})
	}
	rule("", "pods", []string{"get"}, "log")
	for _, c := range can {
		switch c {
		case store.CanExec:
			rule("", "pods", connect, "exec", "attach")
		case store.CanPortForward:
			rule("", "pods", connect, "portforward")
		case store.CanRestart:
			rule("", "pods", []string{"delete"})
			rule("", "pods", []string{"create"}, "eviction")
			rule("apps", "deployments", []string{"get", "update", "patch"}, "scale")
			rule("apps", "statefulsets", []string{"get", "update", "patch"}, "scale")
		case store.CanDeploy:
			for _, r := range []string{"deployments", "statefulsets", "daemonsets"} {
				rule("apps", r, changeOnly)
			}
			for _, r := range []string{"jobs", "cronjobs"} {
				rule("batch", r, changeOnly)
			}
		}
	}
	return out
}

// expanded is what the bound custom roles come to in the cluster now.
type expanded struct {
	clusterRoles map[string]*rbacv1.ClusterRole
	roles        map[string]*rbacv1.Role // "ns/name"
	namespaces   map[string][]string     // role ID → where it is bound
	refs         map[string]rbacv1.RoleRef
	errs         map[string]error // role ID → why it couldn't be expanded: what exists for it stays
}

func roleMeta(r *store.CustomRole, instance, name, ns string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: name, Namespace: ns, Annotations: map[string]string{kube.AnnoNote: r.Name},
		Labels: map[string]string{kube.LabelManagedBy: kube.ManagedBy, kube.LabelCustomRole: r.ID, kube.LabelInstance: instance, "app.kubernetes.io/part-of": "roam"}}
}

// expandRoles works out the RBAC for the custom roles that bindings grant.
func (r *Reconciler) expandRoles(ctx context.Context, instance string, bindings []*store.Binding) (*expanded, error) {
	x := &expanded{clusterRoles: map[string]*rbacv1.ClusterRole{}, roles: map[string]*rbacv1.Role{}, namespaces: map[string][]string{},
		refs: map[string]rbacv1.RoleRef{}, errs: map[string]error{}}
	used := map[string]bool{}
	for _, b := range bindings {
		if id := b.CustomRoleID(); id != "" {
			used[id] = true
		}
	}
	if len(used) == 0 {
		r.inv.release()
		r.inv.follow(nil)
		return x, nil
	}
	roles, err := r.st.Roles(ctx)
	if err != nil {
		return nil, err
	}
	var ms []*matcher
	apps := false
	for _, role := range roles {
		if !used[role.ID] {
			continue
		}
		m, err := newMatcher(role, r.namespace)
		if err != nil {
			x.errs[role.ID] = err
			continue
		}
		ms = append(ms, m)
		apps = apps || perApp(role)
	}
	follow := map[string]bool{} // namespaces whose new apps matter
	defer func() { r.inv.follow(follow) }()
	if !apps {
		r.inv.release()
	}
	all, err := r.inv.namespaces(ctx)
	if err != nil {
		for _, m := range ms {
			x.errs[m.role.ID] = msg.Wrap(msg.RBACListFailed, err, "what", "namespaces")
		}
		return x, nil
	}
	for _, m := range ms {
		id, name := m.role.ID, customRoleName(m.role.ID)
		var nss []string
		for _, ns := range all {
			if m.namespace(ns) {
				nss = append(nss, ns)
			}
		}
		if !perApp(m.role) {
			meta := roleMeta(m.role, instance, name, "")
			x.clusterRoles[name] = &rbacv1.ClusterRole{ObjectMeta: meta, AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{
				{MatchLabels: map[string]string{"rbac.authorization.k8s.io/aggregate-to-view": "true"}},
				{MatchLabels: map[string]string{"kuberoam.dev/aggregate-to-developer": "true"}},
				{MatchLabels: map[string]string{labelRules: id}},
			}}}
			if rules := clusterRules(m.role.Can); len(rules) > 0 {
				meta := roleMeta(m.role, instance, name+"-rules", "")
				meta.Labels[labelRules] = id
				x.clusterRoles[meta.Name] = &rbacv1.ClusterRole{ObjectMeta: meta, Rules: rules}
			}
			x.refs[id], x.namespaces[id] = rbacv1.RoleRef{APIGroup: apiRBAC, Kind: "ClusterRole", Name: name}, nss
			continue
		}
		for _, ns := range nss {
			follow[ns] = true
		}
		objs, err := r.inv.apps(ctx)
		if err != nil {
			x.errs[id] = msg.Wrap(msg.RoleAppsFailed, err)
			continue
		}
		x.refs[id] = rbacv1.RoleRef{APIGroup: apiRBAC, Kind: "Role", Name: name}
		x.namespaces[id] = []string{}
		for _, ns := range nss {
			var in []object
			for _, o := range objs[ns] {
				if m.appName(o.app) {
					in = append(in, o)
				}
			}
			if len(in) == 0 {
				continue // nothing of theirs here: nothing to see either
			}
			x.namespaces[id] = append(x.namespaces[id], ns)
			x.roles[ns+"/"+name] = &rbacv1.Role{ObjectMeta: roleMeta(m.role, instance, name, ns), Rules: appRules(m.role.Can, in)}
		}
	}
	return x, nil
}

// App is an app in a namespace: a workload, by name.
type App struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// Preview is what a role would cover now.
type Preview struct {
	Namespaces []string `json:"namespaces"`
	// Apps are those the role covers, Others the rest in its namespaces;
	// at most previewMax each, out of AppCount and OtherCount.
	Apps       []App  `json:"apps"`
	AppCount   int    `json:"appCount"`
	Others     []App  `json:"others"`
	OtherCount int    `json:"otherCount"`
	AppsError  string `json:"appsError,omitempty"`
}

const previewMax = 200

// Preview says what a role, saved or not, matches in the cluster now.
func (r *Reconciler) Preview(ctx context.Context, role *store.CustomRole, lang string) (*Preview, error) {
	if err := validateRules(role); err != nil {
		return nil, err
	}
	m, err := newMatcher(role, r.namespace)
	if err != nil {
		return nil, err
	}
	all, err := r.inv.namespaces(ctx)
	if err != nil {
		return nil, msg.Wrap(msg.RBACListFailed, err, "what", "namespaces")
	}
	p := &Preview{Namespaces: []string{}, Apps: []App{}, Others: []App{}}
	for _, ns := range all {
		if m.namespace(ns) {
			p.Namespaces = append(p.Namespaces, ns)
		}
	}
	objs, err := r.inv.apps(ctx)
	if err != nil {
		p.AppsError = msg.Localize(lang, msg.Wrap(msg.RoleAppsFailed, err))
		return p, nil
	}
	for _, ns := range p.Namespaces {
		names := map[string]bool{}
		for _, o := range objs[ns] {
			names[o.app] = true
		}
		for _, n := range slices.Sorted(maps.Keys(names)) {
			to, count := &p.Others, &p.OtherCount
			if m.appName(n) {
				to, count = &p.Apps, &p.AppCount
			}
			if *count++; len(*to) < previewMax {
				*to = append(*to, App{ns, n})
			}
		}
	}
	return p, nil
}

// Resolved holds where each binding of a custom role applies, as of the last
// reconcile, for the proxy's lists across namespaces (Grants).
type Resolved struct {
	version atomic.Uint64
	mu      sync.Mutex
	m       map[string][]string // binding ID → namespaces
}

func (r *Resolved) set(m map[string][]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if maps.EqualFunc(r.m, m, slices.Equal) {
		return
	}
	r.m = m
	r.version.Add(1)
}

func (r *Resolved) get(id string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[id]
}

func byKindAndName(a, b object) int {
	return cmp.Or(cmp.Compare(a.resource, b.resource), cmp.Compare(a.name, b.name))
}
