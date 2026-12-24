package sdkv2provider

func New() *schema.Provider {
	return &schema.Provider{
		DataSourcesMap: map[string]*schema.Resource{
			"cloudflare_record": dataSourceCloudflareRecord(),
		},
		ResourcesMap: map[string]*schema.Resource{
			"cloudflare_record": resourceCloudflareRecord(),
		},
	}
}

func dataSourceCloudflareRecord() *schema.Resource {
	return &schema.Resource{
		Schema: map[string]*schema.Schema{
			"hostname": {Type: schema.TypeString, Required: true, ForceNew: true},
		},
	}
}

func resourceCloudflareRecord() *schema.Resource {
	return &schema.Resource{Schema: resourceCloudflareRecordSchema()}
}

func resourceCloudflareRecordSchema() map[string]*schema.Schema {
	return map[string]*schema.Schema{
		consts.ZoneIDSchemaKey: {Type: schema.TypeString, Required: true, ForceNew: true},
		"ttl":                  {Type: schema.TypeInt, Optional: true},
	}
}
