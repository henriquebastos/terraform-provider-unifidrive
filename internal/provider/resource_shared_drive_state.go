package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

func (r *sharedDriveResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior sharedDriveResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	id := prior.ID.ValueString()
	expectedName := ""
	if !prior.Name.IsNull() && !prior.Name.IsUnknown() {
		expectedName = prior.Name.ValueString()
	}
	// Fail-closed: NEVER call resp.State.RemoveResource(ctx) on vanished or
	// replaced drives. Keep the resource in state and surface recovery guidance.
	// Only unmanaged legacy configs (all v4.6.4 optional blocks null) fall back
	// to /v1/drives when /v1/shared returns confirmed 404/405.
	d, err := r.lookupSharedDriveForResource(ctx, id, expectedName, hasManagedV464Blocks(prior))
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read shared drive",
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   id,
			ResourceName: expectedName,
			Secrets:      r.secrets,
		}, err)
		return
	}
	if d.Type != "shared" {
		resp.Diagnostics.AddError("Not a shared drive", "unifidrive_shared_drive only manages shared drives; "+id+" is of type "+d.Type+".")
		return
	}
	m := modelFromDrive(d)
	m.AllowRename = prior.AllowRename
	if m.AllowRename.IsNull() || m.AllowRename.IsUnknown() {
		m.AllowRename = types.BoolValue(false) // after an import
	}
	// Preserve unmanaged nil blocks on adoption/import; refresh managed blocks from live NAS.
	m.QuotaPolicy = refreshQuotaPolicyObject(ctx, prior.QuotaPolicy, d, &resp.Diagnostics)
	m.RecycleBin = refreshRecycleBinObject(ctx, prior.RecycleBin, d, &resp.Diagnostics)
	m.Encryption = refreshEncryptionObject(ctx, prior.Encryption, d, &resp.Diagnostics)
	m.InitialAccess = prior.InitialAccess
	if resp.Diagnostics.HasError() {
		return
	}

	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyDriveDigest, client.DriveDigest(d), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *sharedDriveResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
