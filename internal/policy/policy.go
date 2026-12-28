// Package policy turns Gate's bindings into Kubernetes RBAC, and keeps it so.
//
// Each binding becomes a ClusterRoleBinding (cluster scope) or one
// RoleBinding per namespace, labelled kuberoam.dev/managed-by=roam-gate and
// with this Gate's instance ID. A reconcile creates what is missing, repairs
// what was edited by hand, and deletes this Gate's objects no binding asks
// for. Objects without the label, or made by another Gate, are never
// deleted; one made before instance IDs existed is adopted when it belongs
// to one of this Gate's bindings. A binding of a custom role gets a
// RoleBinding wherever the role applies (roles.go). Only one Gate acts at a time (lock.go).
package policy

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/validate/content"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"

	"github.com/kuberoam/roam-gate/internal/identity"
	"github.com/kuberoam/roam-gate/internal/kube"
	"github.com/kuberoam/roam-gate/internal/msg"
	"github.com/kuberoam/roam-gate/internal/store"
)

// ObjectPrefix starts the name of every RBAC object Gate creates.
const ObjectPrefix = "roam-gate-"

// Status is the last reconcile's outcome for one binding.
type Status struct {
	OK      bool      `json:"ok"`
	Message string    `json:"message,omitempty"` // the problems, in English; see Localized
	Objects []string  `json:"objects,omitempty"` // what exists for it in the cluster
	Checked time.Time `json:"checked"`
	errs    []error
	notes   []error // worth saying, but nothing is wrong
}

// Localized is the status with its message in lang.
func (s Status) Localized(lang string) Status {
	parts := []string{}
	for _, e := range slices.Concat(s.errs, s.notes) {
		parts = append(parts, msg.Localize(lang, e))
	}
	s.Message = strings.Join(parts, "; ")
	return s
}

type Reconciler struct {
	kc       *kube.Client
	st       *store.Store
	interval time.Duration
	self     string // Gate's external URL, shown to a second Gate (lock.go)
	kick     chan struct{}

	namespace string // Gate's own, for custom roles (roles.go)
	inv       *inventory
	resolved  *Resolved

	mu      sync.Mutex
	status  map[string]Status
	last    time.Time
	lastErr string
}

func New(kc *kube.Client, st *store.Store, interval time.Duration, self, namespace string) *Reconciler {
	r := &Reconciler{kc: kc, st: st, interval: interval, self: self, namespace: namespace, kick: make(chan struct{}, 1), status: map[string]Status{}, resolved: &Resolved{}}
	r.inv = &inventory{meta: kc.Meta, trigger: r.Trigger}
	return r
}

// Resolved is where bindings of custom roles apply, for Grants.
func (r *Reconciler) Resolved() *Resolved { return r.resolved }

// Trigger asks for a reconcile soon (after a binding changed).
func (r *Reconciler) Trigger() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// debounce coalesces bursts of changes (an informer's first list, Gate's
// own writes coming back as events) into one reconcile.
const debounce = 300 * time.Millisecond

// Run reconciles on a timer, on Trigger, and whenever one of Gate's own RBAC
// objects is edited or deleted by someone else, until ctx ends.
func (r *Reconciler) Run(ctx context.Context) {
	r.watch(ctx)
	t := time.NewTicker(r.interval)
	defer t.Stop()
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		r.release(ctx)
	}()
	for {
		if err := r.Reconcile(ctx); err != nil && ctx.Err() == nil {
			slog.Error("reconcile failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.kick:
			select {
			case <-ctx.Done():
				return
			case <-time.After(debounce):
			}
			select { // drop kicks that arrived meanwhile: this reconcile covers them
			case <-r.kick:
			default:
			}
		}
	}
}

// watch runs label-filtered informers on Gate's ClusterRoleBindings and
// RoleBindings, and the roles made for custom roles. Their events only trigger a reconcile — which reads the API
// itself, so it never acts on a cache that hasn't caught up with Gate's own
// writes — and an edit by hand is undone within a second instead of at the
// next tick. Without watch permission Gate falls back to the timer alone.
func (r *Reconciler) watch(ctx context.Context) {
	filter := func(o *metav1.ListOptions) { o.LabelSelector = kube.ManagedSelector() }
	roles := func(o *metav1.ListOptions) { o.LabelSelector = kube.CustomRoleSelector() }
	trigger := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { r.Trigger() },
		UpdateFunc: func(any, any) { r.Trigger() },
		DeleteFunc: func(any) { r.Trigger() },
	}
	start := func(kind string, obj runtime.Object, lw *cache.ListWatch) {
		inf := cache.NewSharedIndexInformer(cache.ToListWatcherWithWatchListSemantics(lw, r.kc.WatchListSemantics), obj, 0, cache.Indexers{})
		ictx, stop := context.WithCancel(ctx)
		_ = inf.SetWatchErrorHandlerWithContext(func(_ context.Context, _ *cache.Reflector, err error) {
			if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
				slog.Warn("can't watch "+kind+"; reconciling on the timer only", "err", err)
				stop()
			}
		})
		_, _ = inf.AddEventHandler(trigger)
		go inf.RunWithContext(ictx)
	}
	crbs, rbs := r.kc.RBAC.ClusterRoleBindings(), r.kc.RBAC.RoleBindings("")
	start("ClusterRoleBindings", &rbacv1.ClusterRoleBinding{}, &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			filter(&o)
			return crbs.List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			filter(&o)
			return crbs.Watch(ctx, o)
		},
	})
	start("RoleBindings", &rbacv1.RoleBinding{}, &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			filter(&o)
			return rbs.List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			filter(&o)
			return rbs.Watch(ctx, o)
		},
	})
	crs, rs := r.kc.RBAC.ClusterRoles(), r.kc.RBAC.Roles("")
	start("ClusterRoles", &rbacv1.ClusterRole{}, &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			roles(&o)
			return crs.List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			roles(&o)
			return crs.Watch(ctx, o)
		},
	})
	start("Roles", &rbacv1.Role{}, &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			roles(&o)
			return rs.List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			roles(&o)
			return rs.Watch(ctx, o)
		},
	})
}

// Statuses returns each binding's last reconcile outcome.
func (r *Reconciler) Statuses() (map[string]Status, time.Time, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.status), r.last, r.lastErr
}

// Subject is the RBAC subject a binding grants to.
func Subject(b *store.Binding) (rbacv1.Subject, error) {
	s := rbacv1.Subject{APIGroup: rbacv1.GroupName}
	if strings.TrimSpace(b.Subject) == "" {
		return s, msg.New(msg.SubjectRequired)
	}
	// Bindings saved before Validate normalized subjects still match.
	n := *b
	normalizeSubject(&n)
	switch b.SubjectKind {
	case store.SubjectUser:
		s.Kind, s.Name = rbacv1.UserKind, identity.KubeUser(n.Subject)
	case store.SubjectGroup:
		s.Kind, s.Name = rbacv1.GroupKind, identity.KubeGroup(n.Subject)
	case store.SubjectAWS:
		s.Kind, s.Name = rbacv1.GroupKind, AWSGroup(b.ID)
	case store.SubjectK8sUser:
		s.Kind, s.Name = rbacv1.UserKind, b.Subject
	case store.SubjectK8sGroup:
		s.Kind, s.Name = rbacv1.GroupKind, b.Subject
	default:
		return s, msg.New(msg.SubjectKindUnknown, "kind", b.SubjectKind)
	}
	return s, nil
}

// Validate checks a binding before it is saved, and normalizes its subject.
func Validate(b *store.Binding) error {
	normalizeSubject(b)
	if _, err := Subject(b); err != nil {
		return err
	}
	if err := checkSubject(b); err != nil {
		return err
	}
	b.Role = strings.TrimSpace(b.Role)
	if b.Role == "" {
		return msg.New(msg.RoleRequired)
	}
	if len(content.IsPathSegmentName(b.Role)) > 0 {
		return msg.New(msg.RoleInvalid, "role", b.Role)
	}
	switch b.Scope {
	case store.ScopeCluster:
		b.Namespaces = nil
	case store.ScopeRole:
		b.Namespaces = nil
		if b.CustomRoleID() == "" {
			return msg.New(msg.ScopeInvalid)
		}
	case store.ScopeNamespaces:
		b.Namespaces = slices.Compact(slices.Sorted(slices.Values(b.Namespaces)))
		if len(b.Namespaces) == 0 {
			return msg.New(msg.NamespacesRequired)
		}
		for _, ns := range b.Namespaces {
			if len(validation.IsDNS1123Label(ns)) > 0 {
				return msg.New(msg.NamespaceInvalid, "namespace", ns)
			}
		}
	default:
		return msg.New(msg.ScopeInvalid)
	}
	if b.SubjectKind == store.SubjectAWS {
		if _, _, err := parseARN(b.Subject); err != nil {
			return err
		}
	}
	return nil
}

// reservedSubjects are Kubernetes users and groups that stand for far more
// than a person or team: granting them a role through Gate would open the
// cluster to everyone they cover.
var reservedSubjects = map[string]string{
	"system:unauthenticated": "anyone, without signing in",
	"system:anonymous":       "anyone, without signing in",
	"system:authenticated":   "every user and service account of the cluster",
	"system:serviceaccounts": "every service account of the cluster",
	"system:masters":         "the cluster's built-in administrators",
}

// normalizeSubject writes a Gate user or group the way sessions carry it, so
// the binding matches the person Gate impersonates: user IDs are lowercase
// (identity.UserID), and neither takes the "roam:" prefix Gate adds itself.
// Typed as "Alice@Acme.com" or "roam:alice@acme.com", a binding would
// otherwise grant nothing and every request would be refused.
func normalizeSubject(b *store.Binding) {
	b.Subject = strings.TrimSpace(b.Subject)
	switch b.SubjectKind {
	case store.SubjectUser:
		b.Subject = strings.ToLower(strings.TrimPrefix(b.Subject, identity.KubePrefix))
	case store.SubjectGroup:
		b.Subject = strings.TrimPrefix(b.Subject, identity.KubePrefix)
	}
}

func checkSubject(b *store.Binding) error {
	if b.SubjectKind != store.SubjectK8sUser && b.SubjectKind != store.SubjectK8sGroup {
		return nil
	}
	if who, ok := reservedSubjects[b.Subject]; ok {
		return msg.New(msg.SubjectReserved, "subject", b.Subject, "who", who)
	}
	if strings.HasPrefix(b.Subject, identity.KubePrefix) {
		return msg.New(msg.SubjectUseGateKind, "subject", b.Subject)
	}
	return nil
}

func meta(b *store.Binding, instance, name, ns string) metav1.ObjectMeta {
	annos := map[string]string{kube.AnnoSubject: b.SubjectKind + ":" + b.Subject}
	if b.Note != "" {
		annos[kube.AnnoNote] = b.Note
	}
	return metav1.ObjectMeta{
		Name: name, Namespace: ns, Annotations: annos,
		Labels: map[string]string{kube.LabelManagedBy: kube.ManagedBy, kube.LabelBinding: b.ID, kube.LabelInstance: instance, "app.kubernetes.io/part-of": "roam"},
	}
}

func sameMeta(a, b metav1.ObjectMeta) bool {
	for k, v := range b.Labels {
		if a.Labels[k] != v {
			return false
		}
	}
	for k, v := range b.Annotations {
		if a.Annotations[k] != v {
			return false
		}
	}
	return true
}

// Reconcile makes the cluster's Gate RBAC match the stored bindings.
func (r *Reconciler) Reconcile(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	// Only the Gate holding the cluster lock touches RBAC (lock.go).
	if err := r.claim(ctx, time.Now()); err != nil {
		return r.fail(err)
	}
	instance, err := r.st.InstanceID(ctx)
	if err != nil {
		return r.fail(err)
	}
	bindings, err := r.st.Bindings(ctx)
	if err != nil {
		return err
	}
	status := map[string]Status{}
	now := time.Now()
	note := func(id, obj string, err error) {
		s := status[id]
		s.Checked = now
		if err != nil {
			s.errs = append(s.errs, err)
		} else if obj != "" {
			s.Objects = append(s.Objects, obj)
		}
		status[id] = s
	}

	x, err := r.expandRoles(ctx, instance, bindings)
	if err != nil {
		return r.fail(err)
	}
	resolved := map[string][]string{}
	granting := map[string][]string{} // custom role ID → the bindings of it
	keep := map[string]bool{}         // bindings and custom roles whose objects stay as they are

	wantCRB := map[string]*rbacv1.ClusterRoleBinding{}
	wantRB := map[string]*rbacv1.RoleBinding{} // "ns/name"
	owner := map[string]string{}               // object key → binding ID
	for _, b := range bindings {
		subj, err := Subject(b)
		if err != nil {
			note(b.ID, "", err)
			continue
		}
		ref := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: b.Role}
		name := ObjectPrefix + b.ID
		namespaces := b.Namespaces
		if id := b.CustomRoleID(); id != "" {
			granting[id] = append(granting[id], b.ID)
			err := x.errs[id]
			known := false
			if ref, known = x.refs[id]; !known && err == nil {
				err = msg.New(msg.RoleUnknown)
			}
			if err != nil {
				// A passing failure to list apps mustn't take access away.
				if x.errs[id] != nil {
					keep[b.ID], keep[id] = true, true
					resolved[b.ID] = r.resolved.get(b.ID)
				}
				note(b.ID, "", err)
				continue
			}
			namespaces = x.namespaces[id]
			resolved[b.ID] = namespaces
			if len(namespaces) == 0 {
				s := status[b.ID]
				s.notes = append(s.notes, msg.New(msg.RoleNoMatch))
				status[b.ID] = s
			}
		}
		if b.Scope == store.ScopeCluster {
			wantCRB[name] = &rbacv1.ClusterRoleBinding{ObjectMeta: meta(b, instance, name, ""), RoleRef: ref, Subjects: []rbacv1.Subject{subj}}
			owner["crb/"+name] = b.ID
			continue
		}
		for _, ns := range namespaces {
			key := ns + "/" + name
			wantRB[key] = &rbacv1.RoleBinding{ObjectMeta: meta(b, instance, name, ns), RoleRef: ref, Subjects: []rbacv1.Subject{subj}}
			owner["rb/"+key] = b.ID
		}
	}

	r.resolved.set(resolved) // before the bindings change: Grants reads both
	noteRole := func(id, obj string, err error) {
		if err != nil {
			for _, b := range granting[id] {
				note(b, "", msg.Wrap(msg.RoleSyncFailed, err, "object", obj))
			}
		}
	}
	if err := r.syncRoles(ctx, instance, x, keep, noteRole); err != nil {
		return r.fail(err)
	}

	sel := metav1.ListOptions{LabelSelector: kube.ManagedSelector()}
	crbs, err := r.kc.RBAC.ClusterRoleBindings().List(ctx, sel)
	if err != nil {
		return r.fail(msg.Wrap(msg.RBACListFailed, err, "what", "ClusterRoleBindings"))
	}
	crbAPI := r.kc.RBAC.ClusterRoleBindings()
	syncObjects(ctx, instance, "ClusterRoleBinding", crbs.Items, wantCRB, keep, func(key, obj string, err error) { note(owner["crb/"+key], obj, err) }, rbacOps[rbacv1.ClusterRoleBinding]{
		key:      func(o *rbacv1.ClusterRoleBinding) string { return o.Name },
		meta:     func(o *rbacv1.ClusterRoleBinding) *metav1.ObjectMeta { return &o.ObjectMeta },
		recreate: func(have, want *rbacv1.ClusterRoleBinding) bool { return have.RoleRef != want.RoleRef },
		same:     func(have, want *rbacv1.ClusterRoleBinding) bool { return slices.Equal(have.Subjects, want.Subjects) },
		set:      func(have, want *rbacv1.ClusterRoleBinding) { have.Subjects = want.Subjects },
		create: func(ctx context.Context, o *rbacv1.ClusterRoleBinding) error {
			_, err := crbAPI.Create(ctx, o, metav1.CreateOptions{})
			return err
		},
		update: func(ctx context.Context, o *rbacv1.ClusterRoleBinding) error {
			_, err := crbAPI.Update(ctx, o, metav1.UpdateOptions{})
			return err
		},
		delete: func(ctx context.Context, o *rbacv1.ClusterRoleBinding) error {
			return crbAPI.Delete(ctx, o.Name, metav1.DeleteOptions{})
		},
	})

	rbs, err := r.kc.RBAC.RoleBindings("").List(ctx, sel)
	if err != nil {
		return r.fail(msg.Wrap(msg.RBACListFailed, err, "what", "RoleBindings"))
	}
	syncObjects(ctx, instance, "RoleBinding", rbs.Items, wantRB, keep, func(key, obj string, err error) { note(owner["rb/"+key], obj, err) }, rbacOps[rbacv1.RoleBinding]{
		key:      func(o *rbacv1.RoleBinding) string { return o.Namespace + "/" + o.Name },
		meta:     func(o *rbacv1.RoleBinding) *metav1.ObjectMeta { return &o.ObjectMeta },
		recreate: func(have, want *rbacv1.RoleBinding) bool { return have.RoleRef != want.RoleRef },
		same:     func(have, want *rbacv1.RoleBinding) bool { return slices.Equal(have.Subjects, want.Subjects) },
		set:      func(have, want *rbacv1.RoleBinding) { have.Subjects = want.Subjects },
		create: func(ctx context.Context, o *rbacv1.RoleBinding) error {
			_, err := r.kc.RBAC.RoleBindings(o.Namespace).Create(ctx, o, metav1.CreateOptions{})
			if apierrors.IsNotFound(err) {
				return msg.New(msg.NamespaceMissing, "namespace", o.Namespace)
			}
			return err
		},
		update: func(ctx context.Context, o *rbacv1.RoleBinding) error {
			_, err := r.kc.RBAC.RoleBindings(o.Namespace).Update(ctx, o, metav1.UpdateOptions{})
			return err
		},
		delete: func(ctx context.Context, o *rbacv1.RoleBinding) error {
			return r.kc.RBAC.RoleBindings(o.Namespace).Delete(ctx, o.Name, metav1.DeleteOptions{})
		},
	})

	if err := r.reconcileAWSAuth(ctx, instance, bindings, note); err != nil {
		slog.Warn("aws-auth", "err", err)
	}

	for _, b := range bindings {
		s := status[b.ID]
		s.Checked = now
		s.OK = len(s.errs) == 0
		sort.Strings(s.Objects)
		status[b.ID] = s.Localized(msg.DefaultLang)
	}
	r.mu.Lock()
	r.status, r.last, r.lastErr = status, now, ""
	r.mu.Unlock()
	return nil
}

// syncRoles makes the Roles and ClusterRoles of custom roles match x.
func (r *Reconciler) syncRoles(ctx context.Context, instance string, x *expanded, keep map[string]bool, note func(roleID, obj string, err error)) error {
	sel := metav1.ListOptions{LabelSelector: kube.CustomRoleSelector()}
	crAPI := r.kc.RBAC.ClusterRoles()
	crs, err := crAPI.List(ctx, sel)
	if err != nil {
		return msg.Wrap(msg.RBACListFailed, err, "what", "ClusterRoles")
	}
	roleOf := map[string]string{} // object key → custom role ID
	for k, o := range x.clusterRoles {
		roleOf[k] = o.Labels[kube.LabelCustomRole]
	}
	for k, o := range x.roles {
		roleOf[k] = o.Labels[kube.LabelCustomRole]
	}
	noteKey := func(key, obj string, err error) { note(roleOf[key], obj, err) }
	syncObjects(ctx, instance, "ClusterRole", crs.Items, x.clusterRoles, keep, noteKey, rbacOps[rbacv1.ClusterRole]{
		key:  func(o *rbacv1.ClusterRole) string { return o.Name },
		meta: func(o *rbacv1.ClusterRole) *metav1.ObjectMeta { return &o.ObjectMeta },
		// The rules of one put together by aggregation are the API server's.
		same: func(have, want *rbacv1.ClusterRole) bool {
			return equality.Semantic.DeepEqual(have.AggregationRule, want.AggregationRule) &&
				(want.AggregationRule != nil || equality.Semantic.DeepEqual(have.Rules, want.Rules))
		},
		set: func(have, want *rbacv1.ClusterRole) {
			have.AggregationRule = want.AggregationRule
			if want.AggregationRule == nil {
				have.Rules = want.Rules
			}
		},
		create: func(ctx context.Context, o *rbacv1.ClusterRole) error {
			_, err := crAPI.Create(ctx, o, metav1.CreateOptions{})
			return err
		},
		update: func(ctx context.Context, o *rbacv1.ClusterRole) error {
			_, err := crAPI.Update(ctx, o, metav1.UpdateOptions{})
			return err
		},
		delete: func(ctx context.Context, o *rbacv1.ClusterRole) error {
			return crAPI.Delete(ctx, o.Name, metav1.DeleteOptions{})
		},
	})
	rs, err := r.kc.RBAC.Roles("").List(ctx, sel)
	if err != nil {
		return msg.Wrap(msg.RBACListFailed, err, "what", "Roles")
	}
	syncObjects(ctx, instance, "Role", rs.Items, x.roles, keep, noteKey, rbacOps[rbacv1.Role]{
		key:  func(o *rbacv1.Role) string { return o.Namespace + "/" + o.Name },
		meta: func(o *rbacv1.Role) *metav1.ObjectMeta { return &o.ObjectMeta },
		same: func(have, want *rbacv1.Role) bool { return equality.Semantic.DeepEqual(have.Rules, want.Rules) },
		set:  func(have, want *rbacv1.Role) { have.Rules = want.Rules },
		create: func(ctx context.Context, o *rbacv1.Role) error {
			_, err := r.kc.RBAC.Roles(o.Namespace).Create(ctx, o, metav1.CreateOptions{})
			return err
		},
		update: func(ctx context.Context, o *rbacv1.Role) error {
			_, err := r.kc.RBAC.Roles(o.Namespace).Update(ctx, o, metav1.UpdateOptions{})
			return err
		},
		delete: func(ctx context.Context, o *rbacv1.Role) error {
			return r.kc.RBAC.Roles(o.Namespace).Delete(ctx, o.Name, metav1.DeleteOptions{})
		},
	})
	return nil
}

// rbacOps adapts each kind of RBAC object to one sync routine.
type rbacOps[T any] struct {
	key                    func(*T) string
	meta                   func(*T) *metav1.ObjectMeta
	recreate               func(have, want *T) bool // nil: never
	same                   func(have, want *T) bool
	set                    func(have, want *T)
	create, update, delete func(context.Context, *T) error
}

// syncObjects makes the existing Gate objects of one kind match want: this
// Gate's stale ones are deleted, except those of a binding or custom role in
// keep; edited ones are repaired (a changed roleRef is immutable, so
// recreated), missing ones created. want is consumed.
func syncObjects[T any](ctx context.Context, instance, kind string, have []T, want map[string]*T, keep map[string]bool,
	note func(key, obj string, err error), ops rbacOps[T]) {
	for i := range have {
		obj := &have[i]
		key := ops.key(obj)
		w, ok := want[key]
		if !ok {
			labels := ops.meta(obj).Labels
			if labels[kube.LabelInstance] != instance {
				continue // another Gate's, or from before instance IDs: not ours to delete
			}
			if keep[labels[kube.LabelBinding]] || keep[labels[kube.LabelCustomRole]] {
				continue
			}
			if err := ops.delete(ctx, obj); err != nil && !apierrors.IsNotFound(err) {
				slog.Warn("deleting stale "+kind, "key", key, "err", err)
			}
			continue
		}
		delete(want, key)
		var err error
		switch {
		case ops.recreate != nil && ops.recreate(obj, w):
			if err = ops.delete(ctx, obj); err == nil {
				err = ops.create(ctx, w)
			}
		case !ops.same(obj, w) || !sameMeta(*ops.meta(obj), *ops.meta(w)):
			m, wm := ops.meta(obj), ops.meta(w)
			ops.set(obj, w)
			m.Labels, m.Annotations = wm.Labels, wm.Annotations
			err = ops.update(ctx, obj)
		}
		note(key, kind+"/"+key, err)
	}
	for _, key := range slices.Sorted(maps.Keys(want)) {
		note(key, kind+"/"+key, ops.create(ctx, want[key]))
	}
}

func (r *Reconciler) fail(err error) error {
	r.mu.Lock()
	r.last, r.lastErr = time.Now(), err.Error()
	r.mu.Unlock()
	return err
}

// ManagedObjects lists every RBAC object this Gate owns (for uninstall checks and the UI).
func (r *Reconciler) ManagedObjects(ctx context.Context) ([]string, error) {
	instance, err := r.st.InstanceID(ctx)
	if err != nil {
		return nil, err
	}
	sel := metav1.ListOptions{LabelSelector: kube.ManagedSelector() + "," + kube.LabelInstance + "=" + instance}
	var out []string
	crbs, err := r.kc.RBAC.ClusterRoleBindings().List(ctx, sel)
	if err != nil {
		return nil, err
	}
	for _, x := range crbs.Items {
		out = append(out, "ClusterRoleBinding/"+x.Name)
	}
	rbs, err := r.kc.RBAC.RoleBindings("").List(ctx, sel)
	if err != nil {
		return nil, err
	}
	for _, x := range rbs.Items {
		out = append(out, "RoleBinding/"+x.Namespace+"/"+x.Name)
	}
	sel.LabelSelector = kube.CustomRoleSelector() + "," + kube.LabelInstance + "=" + instance
	crs, err := r.kc.RBAC.ClusterRoles().List(ctx, sel)
	if err != nil {
		return nil, err
	}
	for _, x := range crs.Items {
		out = append(out, "ClusterRole/"+x.Name)
	}
	rs, err := r.kc.RBAC.Roles("").List(ctx, sel)
	if err != nil {
		return nil, err
	}
	for _, x := range rs.Items {
		out = append(out, "Role/"+x.Namespace+"/"+x.Name)
	}
	return out, nil
}
