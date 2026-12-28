package policy

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/metadata/metadatainformer"
	"k8s.io/client-go/tools/cache"
)

// inventory knows the cluster's namespaces and apps, for custom roles. It
// watches names only (metadata, most of it dropped), and only while a role or
// someone drafting one needs them: a Gate without custom roles watches none,
// and apps are watched only for roles limited to some.
type inventory struct {
	meta    metadata.Interface
	trigger func()

	mu        sync.Mutex
	running   map[string]*informer // by resource
	followed  map[string]bool      // namespaces whose new apps trigger a reconcile
	appsAsked time.Time
}

type informer struct {
	cache.SharedIndexInformer
	stop context.CancelFunc
	mu   sync.Mutex
	err  error // the last failure to list or watch
}

const (
	// syncWait is how long a caller waits for the first list.
	syncWait = 15 * time.Second
	// appsIdle is how long apps stay watched after the last use.
	appsIdle = 10 * time.Minute
)

var nsResource = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}

// appResources are what an app is made of. Pods come first: by the time the
// others are listed, the owners of every pod seen exist.
var appResources = []schema.GroupVersionResource{
	{Version: "v1", Resource: "pods"},
	{Group: "batch", Version: "v1", Resource: "jobs"},
	{Group: "batch", Version: "v1", Resource: "cronjobs"},
	{Group: "apps", Version: "v1", Resource: "replicasets"},
	{Group: "apps", Version: "v1", Resource: "deployments"},
	{Group: "apps", Version: "v1", Resource: "statefulsets"},
	{Group: "apps", Version: "v1", Resource: "daemonsets"},
}

// ownerResource is the resource of the kinds that own pods.
var ownerResource = map[string]string{"ReplicaSet": "replicasets", "Deployment": "deployments", "StatefulSet": "statefulsets",
	"DaemonSet": "daemonsets", "Job": "jobs", "CronJob": "cronjobs"}

// object is one object of an app.
type object struct{ resource, name, app string }

// namespaces lists the cluster's namespaces, sorted.
func (v *inventory) namespaces(ctx context.Context) ([]string, error) {
	infs, err := v.need(ctx, nsResource)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, x := range infs[0].GetStore().List() {
		out = append(out, x.(*metav1.PartialObjectMetadata).Name)
	}
	slices.Sort(out)
	return out, nil
}

// apps lists the objects of every app, by namespace.
func (v *inventory) apps(ctx context.Context) (map[string][]object, error) {
	v.mu.Lock()
	v.appsAsked = time.Now()
	v.mu.Unlock()
	infs, err := v.need(ctx, appResources...)
	if err != nil {
		return nil, err
	}
	type key struct{ resource, ns, name string }
	owners := map[key]*metav1.OwnerReference{}
	for i, inf := range infs {
		for _, x := range inf.GetStore().List() {
			o := x.(*metav1.PartialObjectMetadata)
			owners[key{appResources[i].Resource, o.Namespace, o.Name}] = owner(o)
		}
	}
	out := map[string][]object{}
	for k, own := range owners {
		// Up from a pod to the workload someone deployed. A workload that a
		// custom resource owns keeps its own name, the one people see; for a
		// pod or ReplicaSet of one (Argo Rollouts, CloudNativePG), it is the
		// custom resource's.
		resource, name := k.resource, k.name
		for range 3 { // pod → ReplicaSet → Deployment
			if own == nil {
				break
			}
			up, known := ownerResource[own.Kind]
			if !known && resource != "pods" && resource != "replicasets" {
				break
			}
			resource, name = up, own.Name
			own = owners[key{up, k.ns, name}]
		}
		out[k.ns] = append(out[k.ns], object{k.resource, k.name, name})
	}
	for _, objs := range out {
		slices.SortFunc(objs, byKindAndName)
	}
	return out, nil
}

func owner(o *metav1.PartialObjectMetadata) *metav1.OwnerReference {
	if c := metav1.GetControllerOfNoCopy(o); c != nil {
		return c
	}
	if len(o.OwnerReferences) > 0 {
		return &o.OwnerReferences[0]
	}
	return nil
}

// follow sets the namespaces whose new apps trigger a reconcile.
func (v *inventory) follow(ns map[string]bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.followed = ns
}

// release stops watching apps when nothing used them for a while.
func (v *inventory) release() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if time.Since(v.appsAsked) < appsIdle {
		return
	}
	for _, r := range appResources {
		if inf := v.running[r.Resource]; inf != nil {
			inf.stop()
			delete(v.running, r.Resource)
		}
	}
}

// need returns informers for the resources, started and with their first list.
func (v *inventory) need(ctx context.Context, rs ...schema.GroupVersionResource) ([]*informer, error) {
	ctx, cancel := context.WithTimeout(ctx, syncWait)
	defer cancel()
	out := make([]*informer, len(rs))
	for i, r := range rs {
		inf, err := v.start(r)
		if err != nil {
			return nil, err
		}
		for !inf.HasSynced() {
			// Refused: no use waiting for it. The informer keeps trying.
			if err := inf.lastErr(); err != nil {
				return nil, err
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(20 * time.Millisecond):
			}
		}
		out[i] = inf
	}
	return out, nil
}

func (i *informer) lastErr() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.err
}

func (v *inventory) start(r schema.GroupVersionResource) (*informer, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.meta == nil {
		return nil, errors.New("no metadata client")
	}
	if inf := v.running[r.Resource]; inf != nil {
		return inf, nil
	}
	ctx, stop := context.WithCancel(context.Background())
	inf := &informer{SharedIndexInformer: metadatainformer.NewFilteredMetadataInformer(v.meta, r, "", 0, cache.Indexers{}, nil).Informer(), stop: stop}
	_ = inf.SetTransform(slim)
	_ = inf.SetWatchErrorHandlerWithContext(func(_ context.Context, _ *cache.Reflector, err error) {
		slog.Warn("can't watch "+r.Resource+" for custom roles", "err", err)
		inf.mu.Lock()
		inf.err = err
		inf.mu.Unlock()
	})
	changed := func(x any) {
		if d, ok := x.(cache.DeletedFinalStateUnknown); ok {
			x = d.Obj
		}
		if o, ok := x.(*metav1.PartialObjectMetadata); ok && (r == nsResource || v.follows(o.Namespace)) {
			v.trigger()
		}
	}
	h := cache.ResourceEventHandlerFuncs{AddFunc: changed}
	if r == nsResource {
		h.DeleteFunc = changed
	} // a gone pod's name does no harm in a Role until the next reconcile
	_, _ = inf.AddEventHandler(h)
	if v.running == nil {
		v.running = map[string]*informer{}
	}
	v.running[r.Resource] = inf
	go inf.RunWithContext(ctx)
	return inf, nil
}

func (v *inventory) follows(ns string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.followed[ns]
}

// slim keeps only what apps() reads, so watching every pod's name costs
// little memory.
func slim(x any) (any, error) {
	o, ok := x.(*metav1.PartialObjectMetadata)
	if !ok {
		return x, nil
	}
	return &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: o.Name, Namespace: o.Namespace, UID: o.UID,
		ResourceVersion: o.ResourceVersion, OwnerReferences: o.OwnerReferences}}, nil
}
