package dns_a_record

import "github.com/hashicorp/terraform-provider-azurerm/internal/tf/pluginsdk"

func RegisterResource() *pluginsdk.Resource {
	return &pluginsdk.Resource{
		Schema: dnsARecordSchema(),
	}
}

func dnsARecordSchema() map[string]*pluginsdk.Schema {
	return map[string]*pluginsdk.Schema{
		"name": {
			Type:     pluginsdk.TypeString,
			Required: true,
			ForceNew: true,
		},
		"ttl": {
			Type:     pluginsdk.TypeInt,
			Required: true,
		},
	}
}
