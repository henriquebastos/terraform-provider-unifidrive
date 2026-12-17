package provider

import (
	"context"
	"math"

	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

const (
	privateKeyDriveDigest = "drive_digest"
	siBytesPerGB          = int64(1_000_000_000)
	maxQuotaGB            = math.MaxInt64 / siBytesPerGB
)

var (
	_ resource.ResourceWithConfigure      = (*sharedDriveResource)(nil)
	_ resource.ResourceWithImportState    = (*sharedDriveResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*sharedDriveResource)(nil)
	_ resource.ResourceWithValidateConfig = (*sharedDriveResource)(nil)
)

// sharedDriveResource: resource "unifidrive_shared_drive".
//
// Scope, by design:
//   - creation of a shared drive on an operational storage pool with optional
//     quota_policy, recycle_bin, creation-only encryption (WriteOnly pool
//     password), and creation-only atomic initial_access;
//   - import and fail-closed read of an existing shared drive (omitted optional
//     blocks remain unmanaged on adoption with zero drift, and preserve legacy
//     /v1/drives-only refresh fallback when /v1/shared returns 404/405);
//   - updates to quota_policy, recycle_bin, and guarded renames (rejected
//     unless allow_rename = true), all guarded by a fail-closed DriveDigest
//     TOCTOU precondition;
//   - post-creation encryption toggles are rejected because Drive's in-place
//     encryption/decryption wipes all snapshots and removes NFS connections;
//   - deletion is NEVER sent to the NAS: deleting a shared drive erases its
//     data. Removing the resource only removes it from state.
type sharedDriveResource struct {
	c       *client.Client
	secrets []string
}

func newSharedDriveResource() resource.Resource { return &sharedDriveResource{} }

func (r *sharedDriveResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_shared_drive"
}

func (r *sharedDriveResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c, r.secrets = clientFrom(req.ProviderData, &resp.Diagnostics)
}
