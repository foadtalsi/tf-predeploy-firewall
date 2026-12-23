package main

import (
	"reflect"
	"testing"
)

// azurerm resources live either in their service's directory or, since 5.10, in
// a package of their own below it. Reading only the first kind left 2 of 1,115
// resource types with replacement data in 5.16, without any error.
func TestExtractForceNewAzurerm(t *testing.T) {
	index, err := extractForceNewAzurerm("testdata/azurerm")
	if err != nil {
		t.Fatalf("extraction: %v", err)
	}

	want := map[string][]string{
		"azurerm_subnet":       {"virtual_network_name"},
		"azurerm_dns_a_record": {"name"},
		"azurerm_dns_zone":     {"name"},
	}
	if !reflect.DeepEqual(index.TopLevel, want) {
		t.Errorf("top-level ForceNew = %v, want %v", index.TopLevel, want)
	}
	if index.SDKResourcesSeen != 2 || index.SDKResourcesResolved != 2 {
		t.Errorf("SDKv2 resources resolved = %d/%d, want 2/2", index.SDKResourcesResolved, index.SDKResourcesSeen)
	}
	if index.FrameworkSeen != 1 || index.FrameworkResolved != 1 {
		t.Errorf("typed resources resolved = %d/%d, want 1/1", index.FrameworkResolved, index.FrameworkSeen)
	}
}
