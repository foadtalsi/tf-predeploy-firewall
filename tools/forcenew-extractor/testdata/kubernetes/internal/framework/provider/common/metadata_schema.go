package common

import "github.com/hashicorp/terraform-plugin-framework/resource/schema"

func MetadataSchema(objectName string, generatableName bool) schema.ListNestedBlock {
	return schema.ListNestedBlock{}
}
