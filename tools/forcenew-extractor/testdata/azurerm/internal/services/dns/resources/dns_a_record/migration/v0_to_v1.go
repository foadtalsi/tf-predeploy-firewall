package migration

import "github.com/hashicorp/terraform-provider-azurerm/internal/tf/pluginsdk"

// The schema of an earlier release: ttl forced a replacement then, and no longer does.
func oldResources() map[string]*pluginsdk.Resource {
	return map[string]*pluginsdk.Resource{
		"azurerm_dns_a_record": oldRecord(),
	}
}

func oldRecord() *pluginsdk.Resource {
	return &pluginsdk.Resource{
		Schema: map[string]*pluginsdk.Schema{
			"ttl": {
				Type:     pluginsdk.TypeInt,
				ForceNew: true,
			},
		},
	}
}
