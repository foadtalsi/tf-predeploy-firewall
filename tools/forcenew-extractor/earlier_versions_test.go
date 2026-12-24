package main

import (
	"reflect"
	"testing"
)

// Earlier major versions register their resources differently. These fixtures
// also cover InPlace: which arguments are known to be updated in place, and
// which ones the source leaves in doubt.

func expectPaths(t *testing.T, what string, got, want map[string][]string) {
	t.Helper()
	sortedGot := map[string][]string{}
	for path, names := range got {
		sortedGot[path] = sorted(names)
	}
	if !reflect.DeepEqual(sortedGot, want) {
		t.Errorf("%s = %v, want %v", what, sortedGot, want)
	}
}

func TestGoogleResourcesRegisteredInMaps(t *testing.T) {
	index, err := extractForceNewGoogle("testdata/google-6")
	if err != nil {
		t.Fatalf("extraction: %v", err)
	}
	if index.SDKResourcesSeen != 2 || index.SDKResourcesResolved != 2 {
		t.Errorf("resources resolved = %d/%d, want 2/2", index.SDKResourcesResolved, index.SDKResourcesSeen)
	}
	if got, want := sorted(index.TopLevel["google_storage_bucket"]), []string{"name", "placement"}; !reflect.DeepEqual(got, want) {
		t.Errorf("google_storage_bucket ForceNew = %v, want %v", got, want)
	}
	if got, want := sorted(index.TopLevel["google_project_iam_member"]), []string{"member", "project", "role"}; !reflect.DeepEqual(got, want) {
		t.Errorf("google_project_iam_member ForceNew = %v, want %v", got, want)
	}
	// In doubt: is_locked (CustomizeDiff), requester and node_config (built by
	// code that is not followed), placement.region (inside a ForceNew block),
	// encryption (holds a ForceNew argument). self_link cannot be written.
	expectPaths(t, "google_storage_bucket in place", index.InPlace["google_storage_bucket"], map[string][]string{
		"":                 {"labels", "retention_policy"},
		"retention_policy": {"period"},
	})
}

func TestCloudflareVersion4(t *testing.T) {
	index, err := extractForceNewCloudflare("testdata/cloudflare-4")
	if err != nil {
		t.Fatalf("extraction: %v", err)
	}
	if got, want := index.TopLevel["cloudflare_record"], []string{"zone_id"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cloudflare_record ForceNew = %v, want %v", got, want)
	}
	expectPaths(t, "cloudflare_record in place", index.InPlace["cloudflare_record"], map[string][]string{"": {"ttl"}})
	if got, want := index.TopLevel["cloudflare_queue"], []string{"account_id"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cloudflare_queue ForceNew = %v, want %v", got, want)
	}
	// In doubt: kind (the provider's own modifier) and region (ModifyPlan).
	expectPaths(t, "cloudflare_queue in place", index.InPlace["cloudflare_queue"], map[string][]string{"": {"name"}})
}

func TestHelmVersion2(t *testing.T) {
	index, err := extractForceNewHelm("testdata/helm-2")
	if err != nil {
		t.Fatalf("extraction: %v", err)
	}
	if got, want := index.TopLevel["helm_release"], []string{"name"}; !reflect.DeepEqual(got, want) {
		t.Errorf("helm_release ForceNew = %v, want %v", got, want)
	}
	// In doubt: version, whose flag is computed.
	expectPaths(t, "helm_release in place", index.InPlace["helm_release"], map[string][]string{"": {"chart"}})
}

func TestKubernetesVersion2(t *testing.T) {
	index, err := extractForceNewKubernetes("testdata/kubernetes-2")
	if err != nil {
		t.Fatalf("extraction: %v", err)
	}
	expectPaths(t, "kubernetes_role_v1 nested ForceNew", index.Nested["kubernetes_role_v1"], map[string][]string{
		"metadata": {"generate_name", "name", "namespace"},
	})
	// In doubt: aggregation_rule, changed after the literal.
	expectPaths(t, "kubernetes_role_v1 in place", index.InPlace["kubernetes_role_v1"], map[string][]string{"": {"rule"}})
}
