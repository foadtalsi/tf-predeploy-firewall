package helm

func Provider() *schema.Provider {
	return &schema.Provider{
		ResourcesMap: map[string]*schema.Resource{
			"helm_release": resourceRelease(),
		},
	}
}

func resourceRelease() *schema.Resource {
	return &schema.Resource{
		Schema: map[string]*schema.Schema{
			"name":    {Type: schema.TypeString, Required: true, ForceNew: true},
			"chart":   {Type: schema.TypeString, Required: true},
			"version": {Type: schema.TypeString, Optional: true, ForceNew: features.Enabled()},
		},
	}
}
