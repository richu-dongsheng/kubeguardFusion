package kubernetes

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

const (
	networkPageSize = 500
	networkItemCap  = 5000
	ciliumGroup     = "cilium.io"
)

// GetNetworkSnapshot reads a bounded, minimized set of objects used by Q3.
// Secondary resource failures are retained as per-resource diagnostics; they
// never turn a missing list into a successful empty list.
func (r *Reader) GetNetworkSnapshot(ctx context.Context, ref domain.WorkloadRef) (cluster.NetworkSnapshot, error) {
	out := cluster.NetworkSnapshot{
		Namespaces: []cluster.NamespaceSnapshot{}, ReplicaSets: []cluster.ReplicaSetSnapshot{},
		Pods: []cluster.NetworkPodSnapshot{}, Services: []cluster.NetworkServiceSnapshot{},
		EndpointSlices: []cluster.NetworkEndpointSliceSnapshot{}, Policies: []cluster.NetworkPolicySnapshot{},
		CiliumPolicies: []cluster.CiliumPolicySnapshot{}, ReadStatus: []cluster.NetworkResourceReadStatus{},
	}
	if ctx == nil || r == nil || r.clientset == nil {
		return out, errors.New("kubernetes: network read plane is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if ref.Kind != "Deployment" || ref.APIVersion != "apps/v1" || ref.Cluster != r.cluster || strings.TrimSpace(ref.Namespace) == "" || strings.TrimSpace(ref.Name) == "" {
		return out, errors.New("kubernetes: network snapshot requires an identified apps/v1 Deployment")
	}
	addStatus := func(resource string, complete bool, err error, capReached bool) {
		status := cluster.NetworkResourceReadStatus{Resource: resource, Complete: complete}
		if capReached {
			status.Code = strings.ToUpper(strings.ReplaceAll(resource, "/", "_")) + "_LIMIT_REACHED"
		} else if err != nil {
			status.Code = networkReadErrorCode(resource, err)
		}
		out.ReadStatus = append(out.ReadStatus, status)
	}
	call := func(parent context.Context) (context.Context, context.CancelFunc) {
		return context.WithTimeout(parent, r.timeout)
	}

	getCtx, cancel := call(ctx)
	deployment, err := r.clientset.AppsV1().Deployments(ref.Namespace).Get(getCtx, ref.Name, metav1.GetOptions{})
	cancel()
	if err == nil {
		if string(deployment.UID) != ref.UID {
			return out, errors.New("kubernetes: Deployment identity changed during network analysis")
		}
		if deployment.Spec.Selector == nil || deployment.Spec.Template.Labels == nil {
			return out, errors.New("kubernetes: Deployment has no usable Pod selector")
		}
		out.Workload = networkWorkloadSnapshot(r.cluster, deployment)
		addStatus("deployment", true, nil, false)
	} else {
		addStatus("deployment", false, err, false)
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
	}

	nsCtx, nsCancel := call(ctx)
	namespace, nsErr := r.clientset.CoreV1().Namespaces().Get(nsCtx, ref.Namespace, metav1.GetOptions{})
	nsCancel()
	if nsErr == nil {
		out.Namespace = &cluster.NamespaceSnapshot{Cluster: r.cluster, Name: namespace.Name, UID: string(namespace.UID), Labels: copyLabels(namespace.Labels), ResourceVersion: namespace.ResourceVersion, CreatedAt: safeTime(namespace.CreationTimestamp)}
		addStatus("namespace", true, nil, false)
	} else {
		addStatus("namespace", false, nsErr, false)
	}

	listNamespaces := func(c context.Context, opts metav1.ListOptions) ([]cluster.NamespaceSnapshot, string, error) {
		list, e := r.clientset.CoreV1().Namespaces().List(c, opts)
		if e != nil {
			return nil, "", e
		}
		items := make([]cluster.NamespaceSnapshot, 0, len(list.Items))
		for i := range list.Items {
			items = append(items, r.toNamespaceSnapshot(&list.Items[i]))
		}
		return items, list.Continue, nil
	}
	var complete, capReached bool
	var readErr error
	out.Namespaces, complete, readErr, capReached = boundedNetworkList(ctx, r.timeout, listNamespaces)
	addStatus("namespaces", complete && readErr == nil, readErr, capReached)

	listPods := func(c context.Context, opts metav1.ListOptions) ([]cluster.NetworkPodSnapshot, string, error) {
		list, e := r.clientset.CoreV1().Pods(metav1.NamespaceAll).List(c, opts)
		if e != nil {
			return nil, "", e
		}
		items := make([]cluster.NetworkPodSnapshot, 0, len(list.Items))
		for i := range list.Items {
			items = append(items, networkPodSnapshot(r.cluster, &list.Items[i]))
		}
		return items, list.Continue, nil
	}
	out.Pods, complete, readErr, capReached = boundedNetworkList(ctx, r.timeout, listPods)
	addStatus("pods", complete && readErr == nil, readErr, capReached)

	listReplicaSets := func(c context.Context, opts metav1.ListOptions) ([]cluster.ReplicaSetSnapshot, string, error) {
		list, e := r.clientset.AppsV1().ReplicaSets(ref.Namespace).List(c, opts)
		if e != nil {
			return nil, "", e
		}
		items := make([]cluster.ReplicaSetSnapshot, 0, len(list.Items))
		for i := range list.Items {
			items = append(items, r.toReplicaSetSnapshot(&list.Items[i]))
		}
		return items, list.Continue, nil
	}
	out.ReplicaSets, complete, readErr, capReached = boundedNetworkList(ctx, r.timeout, listReplicaSets)
	addStatus("replicasets", complete && readErr == nil, readErr, capReached)

	listServices := func(c context.Context, opts metav1.ListOptions) ([]cluster.NetworkServiceSnapshot, string, error) {
		list, e := r.clientset.CoreV1().Services(ref.Namespace).List(c, opts)
		if e != nil {
			return nil, "", e
		}
		items := make([]cluster.NetworkServiceSnapshot, 0, len(list.Items))
		for i := range list.Items {
			items = append(items, networkServiceSnapshot(r.cluster, &list.Items[i]))
		}
		return items, list.Continue, nil
	}
	out.Services, complete, readErr, capReached = boundedNetworkList(ctx, r.timeout, listServices)
	addStatus("services", complete && readErr == nil, readErr, capReached)

	listEndpointSlices := func(c context.Context, opts metav1.ListOptions) ([]cluster.NetworkEndpointSliceSnapshot, string, error) {
		list, e := r.clientset.DiscoveryV1().EndpointSlices(ref.Namespace).List(c, opts)
		if e != nil {
			return nil, "", e
		}
		items := make([]cluster.NetworkEndpointSliceSnapshot, 0, len(list.Items))
		for i := range list.Items {
			items = append(items, networkEndpointSliceSnapshot(r.cluster, &list.Items[i]))
		}
		return items, list.Continue, nil
	}
	out.EndpointSlices, complete, readErr, capReached = boundedNetworkList(ctx, r.timeout, listEndpointSlices)
	addStatus("endpointslices", complete && readErr == nil, readErr, capReached)

	listPolicies := func(c context.Context, opts metav1.ListOptions) ([]cluster.NetworkPolicySnapshot, string, error) {
		list, e := r.clientset.NetworkingV1().NetworkPolicies(ref.Namespace).List(c, opts)
		if e != nil {
			return nil, "", e
		}
		items := make([]cluster.NetworkPolicySnapshot, 0, len(list.Items))
		for i := range list.Items {
			items = append(items, networkPolicySnapshot(r.cluster, &list.Items[i]))
		}
		return items, list.Continue, nil
	}
	out.Policies, complete, readErr, capReached = boundedNetworkList(ctx, r.timeout, listPolicies)
	addStatus("networkpolicies", complete && readErr == nil, readErr, capReached)

	if err := ctx.Err(); err != nil {
		return out, err
	}
	ciliumStatus, ciliumItems := r.readCiliumPolicies(ctx, ref.Namespace)
	out.CiliumPolicies = ciliumItems
	out.ReadStatus = append(out.ReadStatus, ciliumStatus)
	if err := ctx.Err(); err != nil {
		return out, err
	}
	sort.Slice(out.ReadStatus, func(i, j int) bool { return out.ReadStatus[i].Resource < out.ReadStatus[j].Resource })
	return out, nil
}

type networkPage[T any] func(context.Context, metav1.ListOptions) ([]T, string, error)

func boundedNetworkList[T any](parent context.Context, timeout time.Duration, list networkPage[T]) ([]T, bool, error, bool) {
	items := make([]T, 0)
	continuation := ""
	for len(items) < networkItemCap {
		limit := networkPageSize
		if left := networkItemCap - len(items); limit > left {
			limit = left
		}
		ctx, cancel := context.WithTimeout(parent, timeout)
		page, next, err := list(ctx, metav1.ListOptions{Limit: int64(limit), Continue: continuation})
		cancel()
		if err != nil {
			return items, false, err, false
		}
		items = append(items, page...)
		if next == "" {
			return items, true, nil, false
		}
		continuation = next
	}
	return items, false, nil, continuation != ""
}

func networkReadErrorCode(resource string, err error) string {
	name := strings.ToUpper(strings.ReplaceAll(resource, "/", "_"))
	switch {
	case errors.Is(err, context.Canceled):
		return name + "_READ_CANCELLED"
	case errors.Is(err, context.DeadlineExceeded):
		return name + "_READ_TIMEOUT"
	case errors.Is(err, cluster.ErrTimeout):
		return name + "_READ_TIMEOUT"
	case errors.Is(err, cluster.ErrUnauthorized):
		return name + "_READ_UNAUTHORIZED"
	case errors.Is(err, cluster.ErrForbidden), apierrors.IsForbidden(err):
		return name + "_READ_FORBIDDEN"
	case errors.Is(err, cluster.ErrNotFound), apierrors.IsNotFound(err):
		return name + "_NOT_FOUND"
	default:
		return name + "_READ_FAILED"
	}
}

func (r *Reader) readCiliumPolicies(ctx context.Context, namespace string) (cluster.NetworkResourceReadStatus, []cluster.CiliumPolicySnapshot) {
	status := cluster.NetworkResourceReadStatus{Resource: "cilium_policies", Complete: true}
	groups, err := r.clientset.Discovery().ServerGroups()
	if err != nil {
		status.Complete = false
		status.Code = networkReadErrorCode("cilium_policy_discovery", classifyError(err))
		return status, []cluster.CiliumPolicySnapshot{}
	}
	var versions []string
	for _, group := range groups.Groups {
		if group.Name == ciliumGroup {
			for _, version := range group.Versions {
				versions = append(versions, version.GroupVersion)
			}
		}
	}
	if len(versions) == 0 {
		return status, []cluster.CiliumPolicySnapshot{}
	}
	if r.dynamicClient == nil {
		return cluster.NetworkResourceReadStatus{Resource: "cilium_policies", Complete: false, Code: "CILIUM_POLICY_READ_UNAVAILABLE"}, []cluster.CiliumPolicySnapshot{}
	}
	sort.Strings(versions)
	seen := map[string]bool{}
	var out []cluster.CiliumPolicySnapshot
	for _, groupVersion := range versions {
		resourceList, listErr := r.clientset.Discovery().ServerResourcesForGroupVersion(groupVersion)
		if listErr != nil {
			status.Complete = false
			status.Code = "CILIUM_POLICY_DISCOVERY_FAILED"
			continue
		}
		for _, api := range resourceList.APIResources {
			if api.Kind != "CiliumNetworkPolicy" && api.Kind != "CiliumClusterwideNetworkPolicy" {
				continue
			}
			if seen[api.Kind] {
				continue
			}
			seen[api.Kind] = true
			gvr := schema.GroupVersionResource{Group: ciliumGroup, Version: strings.TrimPrefix(groupVersion, ciliumGroup+"/"), Resource: api.Name}
			var list *unstructured.UnstructuredList
			readCtx, cancel := context.WithTimeout(ctx, r.timeout)
			if api.Kind == "CiliumNetworkPolicy" {
				list, err = r.dynamicClient.Resource(gvr).Namespace(namespace).List(readCtx, metav1.ListOptions{Limit: networkItemCap})
			} else {
				list, err = r.dynamicClient.Resource(gvr).List(readCtx, metav1.ListOptions{Limit: networkItemCap})
			}
			cancel()
			if err != nil {
				status.Complete = false
				status.Code = networkReadErrorCode("cilium_policy", classifyError(err))
				continue
			}
			for i := range list.Items {
				x := &list.Items[i]
				out = append(out, cluster.CiliumPolicySnapshot{Kind: api.Kind, Namespace: x.GetNamespace(), Name: x.GetName(), UID: string(x.GetUID()), ResourceVersion: x.GetResourceVersion()})
			}
			if list.GetContinue() != "" {
				status.Complete = false
				status.Code = "CILIUM_POLICY_LIMIT_REACHED"
			}
			if len(list.Items) > 0 {
				status.Complete = false
				status.Code = "CILIUM_POLICY_UNSUPPORTED"
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return status, out
}

func networkWorkloadSnapshot(clusterName string, d *appsv1.Deployment) *cluster.NetworkWorkloadSnapshot {
	out := &cluster.NetworkWorkloadSnapshot{
		Ref:        domain.WorkloadRef{Cluster: clusterName, Namespace: d.Namespace, Kind: "Deployment", Name: d.Name, UID: string(d.UID), APIVersion: "apps/v1"},
		Generation: d.Generation, ResourceVersion: d.ResourceVersion,
		TemplateLabels: copyLabels(d.Spec.Template.Labels),
		PodSelector:    labelSelectorSnapshot(d.Spec.Selector),
		TemplatePorts:  []cluster.NetworkContainerPort{},
	}
	for _, c := range append(append([]corev1.Container(nil), d.Spec.Template.Spec.InitContainers...), d.Spec.Template.Spec.Containers...) {
		for _, p := range c.Ports {
			out.TemplatePorts = append(out.TemplatePorts, cluster.NetworkContainerPort{Name: p.Name, Port: p.ContainerPort, Protocol: string(defaultProtocol(p.Protocol))})
		}
	}
	return out
}

func networkPodSnapshot(clusterName string, pod *corev1.Pod) cluster.NetworkPodSnapshot {
	out := cluster.NetworkPodSnapshot{Cluster: clusterName, Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID), ResourceVersion: pod.ResourceVersion, Labels: copyLabels(pod.Labels), PodIP: pod.Status.PodIP, NodeName: pod.Spec.NodeName, CreatedAt: safeTime(pod.CreationTimestamp), OwnerRefs: ownerRefs(pod.OwnerReferences), ContainerPorts: []cluster.NetworkContainerPort{}}
	for _, c := range append(append([]corev1.Container(nil), pod.Spec.InitContainers...), pod.Spec.Containers...) {
		for _, p := range c.Ports {
			out.ContainerPorts = append(out.ContainerPorts, cluster.NetworkContainerPort{Name: p.Name, Port: p.ContainerPort, Protocol: string(defaultProtocol(p.Protocol))})
		}
	}
	return out
}

func networkServiceSnapshot(clusterName string, svc *corev1.Service) cluster.NetworkServiceSnapshot {
	out := cluster.NetworkServiceSnapshot{Cluster: clusterName, Namespace: svc.Namespace, Name: svc.Name, UID: string(svc.UID), ResourceVersion: svc.ResourceVersion, Type: string(svc.Spec.Type), Selector: copyLabels(svc.Spec.Selector), ClusterIPs: append([]string(nil), svc.Spec.ClusterIPs...), ExternalIPs: append([]string(nil), svc.Spec.ExternalIPs...), Ports: []cluster.NetworkServicePort{}, LoadBalancerIPs: []string{}}
	if len(out.ClusterIPs) == 0 && svc.Spec.ClusterIP != "" {
		out.ClusterIPs = []string{svc.Spec.ClusterIP}
	}
	for _, ingress := range svc.Status.LoadBalancer.Ingress {
		if ingress.IP != "" {
			out.LoadBalancerIPs = append(out.LoadBalancerIPs, ingress.IP)
		}
		if ingress.Hostname != "" {
			out.LoadBalancerIPs = append(out.LoadBalancerIPs, ingress.Hostname)
		}
	}
	for _, p := range svc.Spec.Ports {
		item := cluster.NetworkServicePort{Name: p.Name, Protocol: string(defaultProtocol(p.Protocol)), Port: p.Port}
		if p.TargetPort.Type == 0 {
			item.TargetPort = p.TargetPort.IntVal
		} else {
			item.TargetPortName = p.TargetPort.StrVal
		}
		item.NodePort = p.NodePort
		out.Ports = append(out.Ports, item)
	}
	return out
}

func networkEndpointSliceSnapshot(clusterName string, slice *discoveryv1.EndpointSlice) cluster.NetworkEndpointSliceSnapshot {
	out := cluster.NetworkEndpointSliceSnapshot{Cluster: clusterName, Namespace: slice.Namespace, Name: slice.Name, UID: string(slice.UID), ResourceVersion: slice.ResourceVersion, ServiceName: slice.Labels[discoveryv1.LabelServiceName], AddressType: string(slice.AddressType), Ports: []cluster.NetworkEndpointPort{}, Endpoints: []cluster.NetworkEndpoint{}}
	for _, p := range slice.Ports {
		item := cluster.NetworkEndpointPort{Protocol: string(defaultProtocol(pointerValue(p.Protocol, corev1.ProtocolTCP))), Port: p.Port}
		if p.Name != nil {
			item.Name = *p.Name
		}
		out.Ports = append(out.Ports, item)
	}
	for _, endpoint := range slice.Endpoints {
		item := cluster.NetworkEndpoint{Addresses: append([]string(nil), endpoint.Addresses...)}
		if endpoint.TargetRef != nil {
			item.TargetKind = endpoint.TargetRef.Kind
			item.TargetName = endpoint.TargetRef.Name
			item.TargetUID = string(endpoint.TargetRef.UID)
		}
		if endpoint.Conditions.Ready != nil {
			ready := *endpoint.Conditions.Ready
			item.Ready = &ready
		}
		out.Endpoints = append(out.Endpoints, item)
	}
	return out
}

func networkPolicySnapshot(clusterName string, policy *networkingv1.NetworkPolicy) cluster.NetworkPolicySnapshot {
	out := cluster.NetworkPolicySnapshot{Cluster: clusterName, Namespace: policy.Namespace, Name: policy.Name, UID: string(policy.UID), ResourceVersion: policy.ResourceVersion, PodSelector: labelSelectorSnapshot(&policy.Spec.PodSelector), PolicyTypes: make([]string, 0, len(policy.Spec.PolicyTypes)), Ingress: []cluster.NetworkPolicyIngressRule{}, Egress: []cluster.NetworkPolicyEgressRule{}}
	for _, typ := range policy.Spec.PolicyTypes {
		out.PolicyTypes = append(out.PolicyTypes, string(typ))
	}
	for _, rule := range policy.Spec.Ingress {
		item := cluster.NetworkPolicyIngressRule{From: make([]cluster.NetworkPolicyPeer, 0, len(rule.From)), Ports: make([]cluster.NetworkPolicyPort, 0, len(rule.Ports))}
		for _, peer := range rule.From {
			item.From = append(item.From, networkPolicyPeerSnapshot(peer))
		}
		for _, port := range rule.Ports {
			item.Ports = append(item.Ports, networkPolicyPortSnapshot(port))
		}
		out.Ingress = append(out.Ingress, item)
	}
	for _, rule := range policy.Spec.Egress {
		item := cluster.NetworkPolicyEgressRule{To: make([]cluster.NetworkPolicyPeer, 0, len(rule.To)), Ports: make([]cluster.NetworkPolicyPort, 0, len(rule.Ports))}
		for _, peer := range rule.To {
			item.To = append(item.To, networkPolicyPeerSnapshot(peer))
		}
		for _, port := range rule.Ports {
			item.Ports = append(item.Ports, networkPolicyPortSnapshot(port))
		}
		out.Egress = append(out.Egress, item)
	}
	return out
}

func networkPolicyPeerSnapshot(peer networkingv1.NetworkPolicyPeer) cluster.NetworkPolicyPeer {
	out := cluster.NetworkPolicyPeer{}
	if peer.PodSelector != nil {
		s := labelSelectorSnapshot(peer.PodSelector)
		out.PodSelector = &s
	}
	if peer.NamespaceSelector != nil {
		s := labelSelectorSnapshot(peer.NamespaceSelector)
		out.NamespaceSelector = &s
	}
	if peer.IPBlock != nil {
		out.IPBlock = &cluster.NetworkIPBlock{CIDR: peer.IPBlock.CIDR, Except: append([]string(nil), peer.IPBlock.Except...)}
	}
	return out
}

func networkPolicyPortSnapshot(port networkingv1.NetworkPolicyPort) cluster.NetworkPolicyPort {
	out := cluster.NetworkPolicyPort{Protocol: string(defaultProtocol(pointerValue(port.Protocol, corev1.ProtocolTCP)))}
	if port.Port != nil {
		if port.Port.Type == 0 {
			value := port.Port.IntVal
			out.Port = &value
		} else {
			out.PortName = port.Port.StrVal
		}
	}
	if port.EndPort != nil {
		value := *port.EndPort
		out.EndPort = &value
	}
	return out
}

func labelSelectorSnapshot(selector *metav1.LabelSelector) cluster.LabelSelectorSnapshot {
	out := cluster.LabelSelectorSnapshot{MatchLabels: copyLabels(selector.MatchLabels), MatchExpressions: []cluster.LabelSelectorRequirementSnapshot{}}
	for _, requirement := range selector.MatchExpressions {
		out.MatchExpressions = append(out.MatchExpressions, cluster.LabelSelectorRequirementSnapshot{Key: requirement.Key, Operator: string(requirement.Operator), Values: append([]string(nil), requirement.Values...)})
	}
	return out
}

func defaultProtocol(protocol corev1.Protocol) corev1.Protocol {
	if protocol == "" {
		return corev1.ProtocolTCP
	}
	return protocol
}
func pointerValue[T any](value *T, fallback T) T {
	if value == nil {
		return fallback
	}
	return *value
}
