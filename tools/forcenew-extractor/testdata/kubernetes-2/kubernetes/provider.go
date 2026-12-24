package kubernetes

func Provider() *schema.Provider {
	return &schema.Provider{
		ResourcesMap: map[string]*schema.Resource{
			"kubernetes_role_v1": resourceKubernetesRoleV1(),
		},
	}
}

func resourceKubernetesRoleV1() *schema.Resource {
	role := &schema.Resource{
		Schema: map[string]*schema.Schema{
			"metadata":         metadataSchemaRBAC("role", true, true),
			"rule":             {Type: schema.TypeList, Required: true},
			"aggregation_rule": {Type: schema.TypeList, Optional: true},
		},
	}
	role.Schema["aggregation_rule"].ForceNew = true
	return role
}
