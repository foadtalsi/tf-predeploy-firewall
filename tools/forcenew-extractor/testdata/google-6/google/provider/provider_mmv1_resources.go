package provider

var handwrittenDatasources = map[string]*schema.Resource{
	"google_storage_bucket": storage.DataSourceGoogleStorageBucket(),
}

var handwrittenResources = map[string]*schema.Resource{
	"google_storage_bucket": storage.ResourceStorageBucket(),
}

var handwrittenIAMResources = map[string]*schema.Resource{
	"google_project_iam_member": tpgiamresource.ResourceIamMember(resourcemanager.IamProjectSchema, resourcemanager.NewProjectIamUpdater, resourcemanager.ProjectIdParseFunc),
}
