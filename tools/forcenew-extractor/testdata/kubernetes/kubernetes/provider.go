package kubernetes

import "github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

func Provider() *schema.Provider {
	return &schema.Provider{
		DataSourcesMap: map[string]*schema.Resource{
			"kubernetes_namespace": dataSourceKubernetesNamespace(),
		},
		ResourcesMap: map[string]*schema.Resource{
			"kubernetes_namespace":                  resourceKubernetesNamespace(),
			"kubernetes_persistent_volume_claim_v1": resourceKubernetesPersistentVolumeClaimV1(""),
		},
	}
}

func dataSourceKubernetesNamespace() *schema.Resource {
	return &schema.Resource{
		Schema: map[string]*schema.Schema{
			"metadata": metadataSchema("namespace", false),
		},
	}
}

func resourceKubernetesNamespace() *schema.Resource {
	return &schema.Resource{
		Schema: map[string]*schema.Schema{
			"metadata": metadataSchema("namespace", true),
		},
	}
}

// The constructor builds its schema in a local variable, then adds to it.
func resourceKubernetesPersistentVolumeClaimV1(deprecationMessage string) *schema.Resource {
	fields := persistentVolumeClaimFields()
	fields["wait_until_bound"] = &schema.Schema{Type: schema.TypeBool, Optional: true}
	return &schema.Resource{
		Schema: fields,
	}
}

func persistentVolumeClaimFields() map[string]*schema.Schema {
	return map[string]*schema.Schema{
		"metadata": namespacedMetadataSchema("persistent volume claim", true),
		"spec": {
			Type:     schema.TypeList,
			Required: true,
			Elem: &schema.Resource{
				Schema: persistentVolumeClaimSpecFields(),
			},
		},
	}
}

func persistentVolumeClaimSpecFields() map[string]*schema.Schema {
	return map[string]*schema.Schema{
		"storage_class_name": {
			Type:     schema.TypeString,
			Optional: true,
			ForceNew: true,
		},
		"resources": {
			Type:     schema.TypeList,
			Required: true,
		},
	}
}

// The metadata block is assembled at run time; the extractor recognises the helpers.
func metadataSchema(objectName string, generatableName bool) *schema.Schema {
	fields := map[string]*schema.Schema{}
	return &schema.Schema{Type: schema.TypeList, Elem: &schema.Resource{Schema: fields}}
}

func namespacedMetadataSchema(objectName string, generatableName bool) *schema.Schema {
	fields := map[string]*schema.Schema{}
	return &schema.Schema{Type: schema.TypeList, Elem: &schema.Resource{Schema: fields}}
}
