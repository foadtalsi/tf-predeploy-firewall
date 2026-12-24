package storage

func ResourceStorageBucket() *schema.Resource {
	return &schema.Resource{
		CustomizeDiff: customdiff.All(customdiff.ForceNewIfChange("retention_policy.0.is_locked", isPolicyLocked)),
		Schema: map[string]*schema.Schema{
			"name":        {Type: schema.TypeString, Required: true, ForceNew: true},
			"labels":      {Type: schema.TypeMap, Optional: true},
			"requester":   sharedpackage.RequesterSchema(),
			"node_config": clusterNodeConfig(),
			"self_link":   {Type: schema.TypeString, Computed: true},
			"encryption": {
				Type:     schema.TypeList,
				Optional: true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"key": {Type: schema.TypeString, Required: true, ForceNew: true},
					},
				},
			},
			"retention_policy": {
				Type:     schema.TypeList,
				Optional: true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"is_locked": {Type: schema.TypeBool, Optional: true},
						"period":    {Type: schema.TypeInt, Required: true},
					},
				},
			},
			"placement": {
				Type:     schema.TypeList,
				ForceNew: true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"region": {Type: schema.TypeString, Required: true},
					},
				},
			},
		},
	}
}

func clusterNodeConfig() *schema.Schema {
	nodeConfig := &schema.Schema{Type: schema.TypeList, Optional: true}
	return nodeConfig
}
