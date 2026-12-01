package egress

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/awbait/debug-toolbox/internal/checks/common"
	"github.com/awbait/debug-toolbox/internal/k8s"
	"github.com/awbait/debug-toolbox/internal/report"
)

// checkVEGPodOptOutLabel checks that every VEG pod carries an explicit pod-level
// `istio.io/dataplane-mode: none` label. Without it, if any controller flips
// `istio.io/dataplane-mode` on the VEG namespace to `ambient`, istio-cni enrolls
// the live VEG pod into ztunnel without restart and breaks egress transit.
func checkVEGPodOptOutLabel(r *report.Report, layer, vegRes string, vegPods []k8s.Pod) {
	if len(vegPods) == 0 {
		return
	}
	var missing []string
	for _, p := range vegPods {
		if p.Metadata.Labels[common.LabelDataplaneMode] != "none" {
			missing = append(missing, fmt.Sprintf("%s (node=%s, %s=%q)",
				p.Metadata.Name, p.Spec.NodeName, common.LabelDataplaneMode, p.Metadata.Labels[common.LabelDataplaneMode]))
		}
	}
	if len(missing) > 0 {
		r.Warn("veg-pod-optout-label", layer, vegRes, "VEG pod-level ambient opt-out label",
			fmt.Sprintf("%d/%d VEG pod(s) lack explicit pod label %s=none — unprotected if a controller flips namespace label to ambient",
				len(missing), len(vegPods), common.LabelDataplaneMode),
			"Install Kyverno ClusterPolicy vpc-egress-gateway-exclude-ambient (pod mutate) and recreate VEG pod(s)",
			missing...)
	} else {
		r.Pass("veg-pod-optout-label", layer, vegRes, "VEG pod-level ambient opt-out label",
			fmt.Sprintf("all %d VEG pod(s) carry explicit %s=none", len(vegPods), common.LabelDataplaneMode))
	}
}

// checkVEGKyvernoGuard verifies that both platform Kyverno guard policies protecting
// VpcEgressGateway pods and namespaces from ambient capture are installed.
func checkVEGKyvernoGuard(ctx context.Context, c *k8s.Client, r *report.Report, layer, vegRes string) {
	res, err := c.Kubectl(ctx, "get", "clusterpolicy", "-o", "jsonpath={.items[*].metadata.name}")
	if err != nil {
		// Kyverno CRD not installed, RBAC forbidden, or unmocked — do not degrade healthy verdicts.
		return
	}
	names := strings.Fields(res.Stdout)
	hasPodMutate := false
	hasNSValidate := false
	for _, n := range names {
		low := strings.ToLower(n)
		if strings.Contains(low, "vpc-egress-gateway-exclude-ambient") ||
			(strings.Contains(low, "veg") && strings.Contains(low, "exclude") && strings.Contains(low, "ambient")) {
			hasPodMutate = true
		}
		if strings.Contains(low, "veg-namespace-no-mesh") ||
			(strings.Contains(low, "veg") && strings.Contains(low, "no-mesh")) {
			hasNSValidate = true
		}
	}
	switch {
	case hasPodMutate && hasNSValidate:
		r.Pass("veg-kyverno-guard", layer, "ClusterPolicy", "Kyverno VEG ambient guard policies",
			"both pod mutate (vpc-egress-gateway-exclude-ambient) and namespace validate (veg-namespace-no-mesh) policies are installed")
	case !hasPodMutate && !hasNSValidate:
		r.Warn("veg-kyverno-guard", layer, vegRes, "Kyverno VEG ambient guard policies",
			"neither vpc-egress-gateway-exclude-ambient nor veg-namespace-no-mesh ClusterPolicy is installed (VEG pods/namespace are unprotected against ambient label flapping)",
			"Install Kyverno ClusterPolicies vpc-egress-gateway-exclude-ambient (pod mutate) and veg-namespace-no-mesh (Enforce) from service-mesh/ready/kyverno/policies/")
	case !hasPodMutate:
		r.Warn("veg-kyverno-guard", layer, vegRes, "Kyverno VEG ambient guard policies",
			"veg-namespace-no-mesh is installed, but pod-mutate policy vpc-egress-gateway-exclude-ambient is missing",
			"Install Kyverno ClusterPolicy vpc-egress-gateway-exclude-ambient and recreate VEG pod(s)")
	default:
		r.Warn("veg-kyverno-guard", layer, vegRes, "Kyverno VEG ambient guard policies",
			"vpc-egress-gateway-exclude-ambient is installed, but namespace-guard policy veg-namespace-no-mesh is missing",
			"Install Kyverno ClusterPolicy veg-namespace-no-mesh (Enforce) to block controllers from setting ambient on VEG namespaces")
	}
}

// checkVEGAmbientFlapping inspects istio-cni-node logs for live ambient enrollment/unenrollment
// of the VEG namespace or VEG pod(s) during the --since window. This catches intermittent
// controller label-flapping (e.g., none <-> ambient) even when the namespace is currently `none`
// at the moment mesh-debug runs.
func checkVEGAmbientFlapping(
	ctx context.Context,
	c *k8s.Client,
	r *report.Report,
	veg k8s.VpcEgressGateway,
	vegNSObj *k8s.Namespace,
	vegPods []k8s.Pod,
	cniPods []k8s.Pod,
	since string,
) {
	const layer = "Kube-OVN & VEG Runtime"
	if len(cniPods) == 0 {
		return
	}

	vegNS := veg.Metadata.Namespace
	vegName := veg.Metadata.Name
	vegRes := vegNS + "/" + vegName

	// Select istio-cni-node pods running on VEG pod nodes (or first ready CNI pod as fallback,
	// since namespace enable/disable events are logged on every istio-cni-node).
	vegNodes := make(map[string]bool)
	var podNames []string
	for _, vp := range vegPods {
		if vp.Spec.NodeName != "" {
			vegNodes[vp.Spec.NodeName] = true
		}
		if vp.Metadata.Name != "" {
			podNames = append(podNames, vp.Metadata.Name)
		}
	}

	var targetCNI []k8s.Pod
	for _, cp := range cniPods {
		if len(vegNodes) > 0 && vegNodes[cp.Spec.NodeName] {
			targetCNI = append(targetCNI, cp)
		}
	}
	if len(targetCNI) == 0 {
		for _, cp := range cniPods {
			if cp.IsReady() {
				targetCNI = append(targetCNI, cp)
				break
			}
		}
	}
	if len(targetCNI) == 0 {
		return
	}

	var enrollCount int
	var removeCount int
	var evidence []string
	readable := 0

	for _, cp := range targetCNI {
		logs, err := c.PodLogs(ctx, cp.Metadata.Namespace, cp.Metadata.Name, "", since, 1000)
		if err != nil {
			continue
		}
		readable++
		for _, raw := range strings.Split(logs, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" {
				continue
			}
			if !lineMentionsVEG(line, vegNS, vegName, podNames) {
				continue
			}
			low := strings.ToLower(line)
			isEnroll := strings.Contains(low, "is enabled in ambient mesh") ||
				strings.Contains(low, "sending pod add to ztunnel") ||
				(strings.Contains(low, "adding pod") && (strings.Contains(low, "ambient") || strings.Contains(low, "ztunnel")))
			isRemove := strings.Contains(low, "is disabled from ambient mesh") ||
				strings.Contains(low, "removing pod from mesh")
			if isEnroll {
				enrollCount++
				evidence = append(evidence, fmt.Sprintf("[%s@%s] %s", cp.Metadata.Name, cp.Spec.NodeName, line))
			} else if isRemove {
				removeCount++
				evidence = append(evidence, fmt.Sprintf("[%s@%s] %s", cp.Metadata.Name, cp.Spec.NodeName, line))
			}
		}
	}

	if readable == 0 {
		return
	}

	if enrollCount > 0 {
		if len(evidence) > 16 {
			evidence = evidence[len(evidence)-16:]
		}
		if vegNSObj != nil {
			if managers := extractLabelManagers(*vegNSObj); len(managers) > 0 {
				evidence = append(evidence, "Namespace "+vegNS+" label managers (managedFields): "+strings.Join(managers, "; "))
			}
		}
		msg := fmt.Sprintf("istio-cni enrolled VEG namespace/pod into ambient mesh %d time(s) (and removed %d time(s)) in last %s — transient ztunnel 15006/15008 sockets intercept VEG transit and reset connections (SYN-ACK + RST / EOF under STRICT mTLS)!",
			enrollCount, removeCount, since)
		if removeCount > 0 {
			msg = fmt.Sprintf("ambient label FLAPPING detected on VEG namespace %s: istio-cni enrolled VEG %d time(s) and disabled/removed %d time(s) in last %s! Even if currently `none`, a controller is flipping istio.io/dataplane-mode and breaking egress transit (EOF / RST after ClientHello)",
				vegNS, enrollCount, removeCount, since)
		}
		r.Fail("veg-cni-ambient-flap", layer, vegRes, "VEG ambient enrollment / flapping (istio-cni logs)",
			msg,
			fmt.Sprintf("Install Kyverno ClusterPolicies vpc-egress-gateway-exclude-ambient (pod mutate) + veg-namespace-no-mesh (Enforce), recreate VEG pod(s), and identify the controller setting ambient on ns/%s via managedFields / Kyverno admission logs", vegNS),
			evidence...)
		return
	}

	r.Pass("veg-cni-ambient-flap", layer, vegRes, "VEG ambient flapping (istio-cni logs)",
		fmt.Sprintf("no ambient enrollment/flapping events for %s in last %s across %d istio-cni-node pod(s)", vegNS, since, readable))
}

func lineMentionsVEG(line, vegNS, vegName string, podNames []string) bool {
	if vegNS != "" && strings.Contains(line, vegNS) {
		return true
	}
	if vegName != "" && strings.Contains(line, vegName) {
		return true
	}
	for _, pn := range podNames {
		if pn != "" && strings.Contains(line, pn) {
			return true
		}
	}
	return false
}

// extractLabelManagers returns human-readable summaries of managedFields entries
// that touch metadata.labels on a Namespace (used to pinpoint controller label wars).
func extractLabelManagers(ns k8s.Namespace) []string {
	var out []string
	seen := make(map[string]bool)
	for _, mf := range ns.Metadata.ManagedFields {
		if mf.Manager == "" {
			continue
		}
		fields := string(mf.FieldsV1)
		if fields != "" && !strings.Contains(fields, `"f:labels"`) && !strings.Contains(fields, common.LabelDataplaneMode) {
			continue
		}
		entry := mf.Manager
		if mf.Operation != "" || mf.Time != "" {
			var parts []string
			if mf.Operation != "" {
				parts = append(parts, mf.Operation)
			}
			if mf.Time != "" {
				parts = append(parts, mf.Time)
			}
			entry += " (" + strings.Join(parts, ", ") + ")"
		}
		if !seen[entry] {
			seen[entry] = true
			out = append(out, entry)
		}
	}
	sort.Strings(out)
	return out
}

// collectVEGSelectedWaypointPods returns all waypoint pods selected across ALL items of
// veg.Spec.Selectors (supporting egress-gateway 10.0.x where one VEG serves per-namespace
// waypoints across multiple sender namespaces).
func collectVEGSelectedWaypointPods(
	ctx context.Context,
	c *k8s.Client,
	veg k8s.VpcEgressGateway,
	primaryWP *k8s.Gateway,
	primaryWPPods []k8s.Pod,
) []k8s.Pod {
	seen := make(map[string]bool, len(primaryWPPods))
	out := make([]k8s.Pod, 0, len(primaryWPPods))
	for _, p := range primaryWPPods {
		key := p.Metadata.Namespace + "/" + p.Metadata.Name
		if !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}

	primaryNS := ""
	primaryName := ""
	if primaryWP != nil {
		primaryNS = primaryWP.Metadata.Namespace
		primaryName = primaryWP.Metadata.Name
	}

	queried := make(map[string]bool)
	if primaryNS != "" && primaryName != "" {
		queried[primaryNS+"/"+primaryName] = true
	}

	for _, sel := range veg.Spec.Selectors {
		if sel.NamespaceSelector == nil || sel.PodSelector == nil {
			continue
		}
		ns := sel.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]
		gwName := sel.PodSelector.MatchLabels[common.LabelGatewayName]
		if ns == "" || gwName == "" {
			continue
		}
		qKey := ns + "/" + gwName
		if queried[qKey] {
			continue
		}
		queried[qKey] = true
		pods, err := c.ListPods(ctx, ns, common.LabelGatewayName+"="+gwName)
		if err != nil {
			continue
		}
		for _, p := range pods {
			key := p.Metadata.Namespace + "/" + p.Metadata.Name
			if !seen[key] {
				seen[key] = true
				out = append(out, p)
			}
		}
	}
	return out
}
