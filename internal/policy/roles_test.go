package policy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/kuberoam/roam-gate/internal/msg"
	"github.com/kuberoam/roam-gate/internal/store"
)

func obj(gv, kind, ns, name string, owner ...string) *metav1.PartialObjectMetadata {
	o := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: gv, Kind: kind}, ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}
	if len(owner) == 2 {
		yes := true
		o.OwnerReferences = []metav1.OwnerReference{{Kind: owner[0], Name: owner[1], Controller: &yes}}
	}
	return o
}

func namespace(names ...string) (out []runtime.Object) {
	for _, n := range names {
		out = append(out, obj("v1", "Namespace", "", n))
	}
	return out
}

// app is a Deployment with its ReplicaSet and one pod.
func app(ns, name string) []runtime.Object {
	return []runtime.Object{obj("apps/v1", "Deployment", ns, name), obj("apps/v1", "ReplicaSet", ns, name+"-5d9", "Deployment", name),
		obj("v1", "Pod", ns, name+"-5d9-x1", "ReplicaSet", name+"-5d9")}
}

func setupRoles(t *testing.T, objs ...runtime.Object) (*Reconciler, *store.Store, *fake.Clientset, *metadatafake.FakeMetadataClient) {
	t.Helper()
	r, st, cs := setup(t)
	scheme := metadatafake.NewTestScheme()
	metav1.AddMetaToScheme(scheme)
	md := metadatafake.NewSimpleMetadataClient(scheme, objs...)
	r.inv.meta = md
	t.Cleanup(func() {
		r.inv.mu.Lock()
		defer r.inv.mu.Unlock()
		for _, i := range r.inv.running {
			i.stop()
		}
	})
	return r, st, cs, md
}

func grant(t *testing.T, st *store.Store, role *store.CustomRole) {
	t.Helper()
	if err := ValidateRole(role); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRole(context.Background(), role); err != nil {
		t.Fatal(err)
	}
	b := &store.Binding{ID: "b-" + role.ID, SubjectKind: store.SubjectUser, Subject: "alice@corp.com", Role: "custom:" + role.ID, Scope: store.ScopeRole}
	if err := Validate(b); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveBinding(context.Background(), b); err != nil {
		t.Fatal(err)
	}
}

func boundIn(t *testing.T, cs *fake.Clientset, name string) string {
	t.Helper()
	l, err := cs.RbacV1().RoleBindings("").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, b := range l.Items {
		if b.Name == name {
			out = append(out, b.Namespace)
		}
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

func TestValidateRole(t *testing.T) {
	ns := []string{"a"}
	for _, c := range []struct {
		role store.CustomRole
		want msg.Code
	}{
		{store.CustomRole{Namespaces: ns}, msg.RoleNameRequired},
		{store.CustomRole{Name: "x"}, msg.RoleNeedsNamespace},
		{store.CustomRole{Name: "x", Namespaces: []string{" "}}, msg.RoleNeedsNamespace},
		{store.CustomRole{Name: "x", Namespaces: ns, Can: []string{"root"}}, msg.RoleCanUnknown},
		{store.CustomRole{Name: "x", Namespaces: []string{"("}}, msg.RolePatternInvalid},
		{store.CustomRole{Name: "x", Namespaces: []string{"a)|(b"}}, msg.RolePatternInvalid}, // valid only once wrapped
		{store.CustomRole{Name: "x", Namespaces: []string{strings.Repeat("a", 201)}}, msg.RoleTooManyPattern},
		{store.CustomRole{Name: "x", Namespaces: ns, Apps: []string{"web"}, Can: []string{store.CanSecrets}}, msg.RoleNotPerApp},
		{store.CustomRole{Name: "x", Namespaces: ns, ExceptApps: []string{"web"}, Can: []string{store.CanConfig}}, msg.RoleNotPerApp},
	} {
		if err := ValidateRole(&c.role); msg.CodeOf(err) != c.want {
			t.Errorf("%+v: %v, want %s", c.role, err, c.want)
		}
	}
	r := store.CustomRole{Name: " x ", Namespaces: []string{"a", " a", ""}, Can: []string{store.CanSecretsWrite, store.CanDeploy}}
	if err := ValidateRole(&r); err != nil || r.Name != "x" || len(r.Namespaces) != 1 || strings.Join(r.Can, ",") != "restart,deploy,secrets,secretsWrite" || r.Apps == nil {
		t.Fatalf("normalized: %v %+v", err, r)
	}
}

func TestPatternsMatchWholeNames(t *testing.T) {
	m, err := newMatcher(&store.CustomRole{Namespaces: []string{"team-a", "dev|test", "shop-.*", ".*x", "kube-public"}, ExceptNamespaces: []string{"shop-prod"}}, "roam-system")
	if err != nil {
		t.Fatal(err)
	}
	for ns, want := range map[string]bool{"team-a": true, "team-ab": false, "my-team-a": false, "dev": true, "devil": false, "latest": false, "shop-eu": true, "shop-prod": false, "kube-public": true} {
		if m.namespace(ns) != want {
			t.Errorf("%s: want %v", ns, want)
		}
	}
	// Everything, except what would hand over the cluster unless written out.
	all, _ := newMatcher(&store.CustomRole{Namespaces: []string{".*"}}, "roam-system")
	for ns, want := range map[string]bool{"a": true, "kube-system": false, "roam-system": false} {
		if all.namespace(ns) != want {
			t.Errorf(".* on %s: want %v", ns, want)
		}
	}
}

func TestCustomRoleForNamespaces(t *testing.T) {
	r, st, cs, md := setupRoles(t, namespace("team-a", "team-b", "other", "kube-system")...)
	ctx := context.Background()
	role := &store.CustomRole{ID: "r1", Name: "Team", Namespaces: []string{"team-.*"}, Can: []string{store.CanExec}}
	grant(t, st, role)
	if err := r.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if got := boundIn(t, cs, "roam-gate-b-r1"); got != "team-a,team-b" {
		t.Fatalf("bound in %q", got)
	}
	rules, err := cs.RbacV1().ClusterRoles().Get(ctx, "roam-gate-role-r1-rules", metav1.GetOptions{})
	if err != nil || len(rules.Rules) != 1 || rules.Rules[0].Resources[0] != "pods/exec" {
		t.Fatalf("rules: %v %+v", err, rules)
	}
	if statuses, _, _ := r.Statuses(); !statuses["b-r1"].OK || statuses["b-r1"].Message != "" {
		t.Fatalf("status: %+v", statuses["b-r1"])
	}
	// Apps aren't watched for it.
	if r.inv.running["pods"] != nil {
		t.Fatal("pods are watched though no role is limited to apps")
	}
	// Lists across namespaces are spread over them.
	nss, err := NewGrants(st, nil, r.Resolved()).Namespaces(ctx, "roam:alice@corp.com", nil)
	if err != nil || strings.Join(nss, ",") != "team-a,team-b" {
		t.Fatalf("granted: %v %v", nss, err)
	}

	// The aggregation controller fills the rules in: that isn't an edit to undo.
	agg, _ := cs.RbacV1().ClusterRoles().Get(ctx, "roam-gate-role-r1", metav1.GetOptions{})
	agg.Rules = []rbacv1.PolicyRule{{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"pods"}}}
	cs.RbacV1().ClusterRoles().Update(ctx, agg, metav1.UpdateOptions{})
	cs.ClearActions()
	r.Reconcile(ctx)
	for _, a := range cs.Actions() {
		if a.GetVerb() != "list" && a.GetVerb() != "get" && a.GetResource().Resource != "clusterrolebindings" { // the lock is renewed
			t.Errorf("a reconcile with nothing to do: %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}

	// A failure to list namespaces doesn't take access away.
	r.inv.running["namespaces"].stop()
	delete(r.inv.running, "namespaces")
	broken := true
	md.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		return broken, nil, errors.New("api server down")
	})
	r.Reconcile(ctx)
	if got := boundIn(t, cs, "roam-gate-b-r1"); got != "team-a,team-b" {
		t.Fatalf("after a failed list, bound in %q", got)
	}
	if nss := r.Resolved().get("b-r1"); len(nss) != 2 {
		t.Fatalf("after a failed list, resolved %v", nss)
	}
	if statuses, _, _ := r.Statuses(); statuses["b-r1"].OK {
		t.Fatal("the failure isn't reported")
	}
	broken = false
	r.inv.running["namespaces"].stop()
	delete(r.inv.running, "namespaces")

	// Revoked: everything made for it goes.
	st.DeleteBinding(ctx, "b-r1")
	r.Reconcile(ctx)
	objs, _ := r.ManagedObjects(ctx)
	for _, o := range objs {
		if strings.Contains(o, "r1") {
			t.Errorf("left behind: %s", o)
		}
	}
}

func TestCustomRoleForApps(t *testing.T) {
	objs := slices.Concat(namespace("shop", "empty"), app("shop", "web"), app("shop", "web-admin"), app("shop", "db"), []runtime.Object{
		obj("batch/v1", "CronJob", "shop", "web-report"), obj("batch/v1", "Job", "shop", "web-report-1", "CronJob", "web-report"), obj("v1", "Pod", "shop", "web-report-1-a", "Job", "web-report-1"),
		obj("v1", "Pod", "shop", "web-pg-1", "Cluster", "web-pg"),               // a custom resource's pod
		obj("apps/v1", "Deployment", "shop", "web-op", "Operator", "something"), // a custom resource's Deployment keeps its name
	})
	r, st, cs, _ := setupRoles(t, objs...)
	ctx := context.Background()
	grant(t, st, &store.CustomRole{ID: "r1", Name: "Web", Namespaces: []string{".*"}, Apps: []string{"web.*"}, ExceptApps: []string{"web-admin"}, Can: []string{store.CanExec, store.CanDeploy}})
	if err := r.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if got := boundIn(t, cs, "roam-gate-b-r1"); got != "shop" {
		t.Fatalf("bound in %q", got)
	}
	role, err := cs.RbacV1().Roles("shop").Get(ctx, "roam-gate-role-r1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	find := func(resource, verb string) *rbacv1.PolicyRule {
		for _, x := range role.Rules {
			if slices.Contains(x.Resources, resource) && slices.Contains(x.Verbs, verb) {
				return &x
			}
		}
		return nil
	}
	for _, res := range []string{"pods/log", "pods/exec"} {
		if x := find(res, "get"); x == nil || strings.Join(x.ResourceNames, ",") != "web-5d9-x1,web-pg-1,web-report-1-a" {
			t.Errorf("%s: %+v", res, x)
		}
	}
	if x := find("deployments", "patch"); x == nil || strings.Join(x.ResourceNames, ",") != "web,web-op" {
		t.Errorf("deployments: %+v", x)
	}
	if find("configmaps", "get") != nil || find("deployments", "create") != nil {
		t.Error("allows what can't be limited to apps")
	}
	// No StatefulSet matches: no rule, since one without names covers all.
	if x := find("statefulsets", "patch"); x != nil {
		t.Errorf("statefulsets: %+v", x)
	}
	for _, x := range role.Rules {
		if len(x.ResourceNames) == 0 && slices.ContainsFunc(x.Verbs, func(v string) bool { return !slices.Contains(read, v) }) {
			t.Errorf("a change on every object: %+v", x)
		}
	}

	// Limited to apps no longer: the binding points to the ClusterRole.
	if err := st.SaveRole(ctx, &store.CustomRole{ID: "r1", Name: "Web", Namespaces: []string{"shop"}}); err != nil {
		t.Fatal(err)
	}
	r.Reconcile(ctx)
	rb, _ := cs.RbacV1().RoleBindings("shop").Get(ctx, "roam-gate-b-r1", metav1.GetOptions{})
	if rb.RoleRef.Kind != "ClusterRole" {
		t.Fatalf("roleRef: %+v", rb.RoleRef)
	}
	if _, err := cs.RbacV1().Roles("shop").Get(ctx, "roam-gate-role-r1", metav1.GetOptions{}); err == nil {
		t.Fatal("the old Role is still there")
	}
}

// A namespace or pod that appears is covered right away, not at the next tick.
func TestCustomRoleFollowsTheCluster(t *testing.T) {
	r, st, cs, md := setupRoles(t, append(namespace("team-a"), app("team-a", "web")...)...)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	grant(t, st, &store.CustomRole{ID: "all", Name: "All", Namespaces: []string{"team-.*"}})
	grant(t, st, &store.CustomRole{ID: "web", Name: "Web", Namespaces: []string{"team-.*"}, Apps: []string{"web"}})
	go r.Run(ctx)
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	waitFor("the first bindings", func() bool { return boundIn(t, cs, "roam-gate-b-all") == "team-a" })
	time.Sleep(2 * debounce)
	add := func(gvr schema.GroupVersionResource, o *metav1.PartialObjectMetadata) {
		t.Helper()
		if err := md.Tracker().Create(gvr, o, o.Namespace); err != nil {
			t.Fatal(err)
		}
	}
	add(nsResource, obj("v1", "Namespace", "", "team-b"))
	waitFor("the new namespace", func() bool { return boundIn(t, cs, "roam-gate-b-all") == "team-a,team-b" })
	add(appResources[0], obj("v1", "Pod", "team-a", "web-5d9-x2", "ReplicaSet", "web-5d9"))
	waitFor("the new pod", func() bool {
		role, err := cs.RbacV1().Roles("team-a").Get(ctx, "roam-gate-role-web", metav1.GetOptions{})
		return err == nil && slices.ContainsFunc(role.Rules, func(x rbacv1.PolicyRule) bool { return slices.Contains(x.ResourceNames, "web-5d9-x2") })
	})
}

func TestCustomRoleMatchingNothingOrGone(t *testing.T) {
	r, st, _, _ := setupRoles(t, namespace("a")...)
	ctx := context.Background()
	grant(t, st, &store.CustomRole{ID: "r1", Name: "None", Namespaces: []string{"zzz"}})
	st.SaveBinding(ctx, &store.Binding{ID: "gone", SubjectKind: store.SubjectUser, Subject: "bob", Role: "custom:nope", Scope: store.ScopeRole})
	r.Reconcile(ctx)
	statuses, _, _ := r.Statuses()
	if s := statuses["b-r1"]; !s.OK || s.Message == "" {
		t.Errorf("matching nothing: %+v", s)
	}
	if s := statuses["gone"]; s.OK {
		t.Errorf("a role that is gone: %+v", s)
	}
	if err := st.DeleteRole(ctx, "r1"); msg.CodeOf(err) != msg.RoleInUse {
		t.Errorf("deleted a role in use: %v", err)
	}
	if err := st.SaveRole(ctx, &store.CustomRole{ID: "r2", Name: "NONE", Namespaces: []string{"a"}}); msg.CodeOf(err) != msg.RoleNameTaken {
		t.Errorf("two roles with a name: %v", err)
	}
}

func TestPreview(t *testing.T) {
	r, _, _, _ := setupRoles(t, slices.Concat(namespace("shop", "blog"), app("shop", "web"), app("shop", "db"), app("blog", "web"))...)
	p, err := r.Preview(context.Background(), &store.CustomRole{Namespaces: []string{"shop"}, Apps: []string{"w.*"}}, "en")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Namespaces, ",") != "shop" || p.AppCount != 1 || p.Apps[0] != (App{"shop", "web"}) || p.OtherCount != 1 || p.Others[0].Name != "db" {
		t.Fatalf("%+v", p)
	}
	if _, err := r.Preview(context.Background(), &store.CustomRole{Namespaces: []string{"("}}, "en"); msg.CodeOf(err) != msg.RolePatternInvalid {
		t.Fatalf("a bad pattern: %v", err)
	}
}
