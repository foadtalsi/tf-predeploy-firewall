package main

import (
	"reflect"
	"sort"
	"testing"
)

func sorted(values []string) []string {
	out := dedupe(append([]string(nil), values...))
	sort.Strings(out)
	return out
}

// The Kubernetes fixture covers the SDKv2 registration map, the metadata helpers, a
// constructor that builds its schema in a local variable, a nested block built by a
// map-returning helper, and a Framework resource whose metadata block comes from the
// common package.
func TestExtractForceNewKubernetes(t *testing.T) {
	index, err := extractForceNewKubernetes("testdata/kubernetes")
	if err != nil {
		t.Fatalf("extraction: %v", err)
	}

	cases := []struct {
		resourceType, path string
		want               []string
	}{
		{"kubernetes_namespace", "metadata", []string{"generate_name", "name"}},
		{"kubernetes_persistent_volume_claim_v1", "metadata", []string{"generate_name", "name", "namespace"}},
		{"kubernetes_persistent_volume_claim_v1", "spec", []string{"storage_class_name"}},
		{"kubernetes_namespace_v1", "metadata", []string{"generate_name", "name"}},
	}
	for _, c := range cases {
		if got := sorted(index.Nested[c.resourceType][c.path]); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s ForceNew = %v, want %v", c.resourceType, c.path, got, c.want)
		}
	}
	if index.FrameworkSeen != 1 || index.FrameworkResolved != 1 {
		t.Errorf("Framework resources resolved = %d/%d, want 1/1", index.FrameworkResolved, index.FrameworkSeen)
	}
}

func TestExtractForceNewHelm(t *testing.T) {
	index, err := extractForceNewHelm("testdata/helm")
	if err != nil {
		t.Fatalf("extraction: %v", err)
	}
	if got, want := index.TopLevel["helm_release"], []string{"name"}; !reflect.DeepEqual(got, want) {
		t.Errorf("helm_release ForceNew = %v, want %v", got, want)
	}
	// The data source names itself like a resource and must not be counted as one.
	if index.FrameworkSeen != 1 || index.FrameworkResolved != 1 {
		t.Errorf("Framework resources resolved = %d/%d, want 1/1", index.FrameworkResolved, index.FrameworkSeen)
	}
}

func TestExtractForceNewCloudflare(t *testing.T) {
	index, err := extractForceNewCloudflare("testdata/cloudflare")
	if err != nil {
		t.Fatalf("extraction: %v", err)
	}
	if got, want := sorted(index.TopLevel["cloudflare_zone"]), []string{"account", "name"}; !reflect.DeepEqual(got, want) {
		t.Errorf("schema returned by ResourceSchema(ctx): ForceNew = %v, want %v", got, want)
	}
	if got, want := sorted(index.TopLevel["cloudflare_dns_record"]), []string{"type", "zone_id"}; !reflect.DeepEqual(got, want) {
		t.Errorf("inline schema: ForceNew = %v, want %v", got, want)
	}
	if index.FrameworkSeen != 2 || index.FrameworkResolved != 2 {
		t.Errorf("Framework resources resolved = %d/%d, want 2/2", index.FrameworkResolved, index.FrameworkSeen)
	}
}
