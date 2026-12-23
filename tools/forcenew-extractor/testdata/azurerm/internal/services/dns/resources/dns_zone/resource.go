package dns_zone

import "github.com/hashicorp/terraform-provider-azurerm/internal/tf/pluginsdk"

type Resource struct{}

func (Resource) ResourceType() string {
	return "azurerm_dns_zone"
}

func (Resource) Arguments() map[string]*pluginsdk.Schema {
	return map[string]*pluginsdk.Schema{
		"name": {
			Type:     pluginsdk.TypeString,
			Required: true,
			ForceNew: true,
		},
	}
}
