package zone

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
)

type ZoneResource struct{}

func (r *ZoneResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_zone"
}
