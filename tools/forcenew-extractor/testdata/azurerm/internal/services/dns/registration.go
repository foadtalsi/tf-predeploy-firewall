package dns

import (
	"github.com/hashicorp/terraform-provider-azurerm/internal/sdk"
	"github.com/hashicorp/terraform-provider-azurerm/internal/services/dns/resources/dns_a_record"
	"github.com/hashicorp/terraform-provider-azurerm/internal/services/dns/resources/dns_zone"
	"github.com/hashicorp/terraform-provider-azurerm/internal/tf/pluginsdk"
)

type Registration struct{}

func (r Registration) SupportedResources() map[string]*pluginsdk.Resource {
	return map[string]*pluginsdk.Resource{
		"azurerm_dns_a_record": dns_a_record.RegisterResource(),
	}
}

func (r Registration) Resources() []sdk.Resource {
	return []sdk.Resource{
		dns_zone.Resource{},
	}
}
