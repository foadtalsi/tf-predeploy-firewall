package resourcemanager

var IamProjectSchema = map[string]*schema.Schema{
	"project": {Type: schema.TypeString, Required: true, ForceNew: true},
}
