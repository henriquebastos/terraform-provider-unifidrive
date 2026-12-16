package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

const privateKeyDriveDigest = "drive_digest"

var (
	_ resource.ResourceWithConfigure      = (*sharedDriveResource)(nil)
	_ resource.ResourceWithImportState    = (*sharedDriveResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*sharedDriveResource)(nil)
	_ resource.ResourceWithValidateConfig = (*sharedDriveResource)(nil)
)

// sharedDriveResource: resource "unifidrive_shared_drive".
//
// Scope, by design:
//   - creation of an empty shared drive (no quota, no encryption, no
//     member), on the storage pool of the existing shared drives;
//   - import and fail-closed read of an existing shared drive;
//   - rename only, rejected unless allow_rename = true, guarded by a
//     fail-closed DriveDigest TOCTOU precondition;
//   - deletion is NEVER sent to the NAS: deleting a shared drive erases its
//     data. Removing the resource only removes it from state.
type sharedDriveResource struct {
	c       *client.Client
	secrets []string
}

type sharedDriveResourceModel struct {
	ID                     types.String `tfsdk:"id"`
	Name                   types.String `tfsdk:"name"`
	Type                   types.String `tfsdk:"type"`
	Status                 types.String `tfsdk:"status"`
	NFSIsolated            types.Bool   `tfsdk:"nfs_isolated"`
	Quota                  types.Int64  `tfsdk:"quota"`
	ObservedQuotaBytes     types.Int64  `tfsdk:"observed_quota_bytes"`
	ObservedQuotaUnlimited types.Bool   `tfsdk:"observed_quota_unlimited"`
	ObservedQuotaKnown     types.Bool   `tfsdk:"observed_quota_known"`
	EncryptionStatus       types.String `tfsdk:"encryption_status"`
	SnapshotEnabled        types.Bool   `tfsdk:"snapshot_enabled"`
	RemoteBackupEnabled    types.Bool   `tfsdk:"remote_backup_enabled"`
	AllowRename            types.Bool   `tfsdk:"allow_rename"`
	StoragePoolID          types.String `tfsdk:"storage_pool_id"`
}

func newSharedDriveResource() resource.Resource { return &sharedDriveResource{} }

func (r *sharedDriveResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_shared_drive"
}

func (r *sharedDriveResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	const (
		descResource = "A UniFi Drive shared drive, managed through the private, undocumented API of the UniFi Drive web application.\n\n" +
			"Creating the resource creates an empty shared drive (no quota, no encryption, no member, not exported to any NFS client). " +
			"Storage pool selection uses `GET /proxy/drive/api/v2/storage` (supporting empty NASes with zero existing shared drives) and rejects degraded or non-operational pools at plan time. Existing shared drives can be imported by id.\n\n" +
			"**Fail-closed refresh**: if a tracked shared drive disappears from the NAS or is replaced by another drive with the same name, " +
			"`Read` keeps the resource in state and fails with recovery instructions instead of proposing an empty recreate.\n\n" +
			"**Deletion never deletes data**: destroying the resource or removing its block only removes it from state; " +
			"the shared drive and its data stay on the NAS. Delete a shared drive from the UniFi Drive web UI if you really mean to.\n\n" +
			"**Renaming** is rejected unless `allow_rename = true`. A rename changes the NFS export path " +
			"(`/var/nfs/shared/<name>`) as well as SMB and Time Machine share paths."
		descID                     = "Drive id. Import an existing shared drive with `tofu import unifidrive_shared_drive.<name> <id>` (or `terraform import`)."
		descName                   = "Name of the shared drive. Changing it RENAMES the drive and changes its NFS export path (`/var/nfs/shared/<name>`) and SMB/Time Machine path: rejected unless `allow_rename = true`. Allowed characters: letters, digits, `_` and `.` (no leading dot, no `..`, no hyphen, at most 63 bytes, not a reserved system name)."
		descAllow                  = "Allow renaming the shared drive. Defaults to `false`. Set it only for a reviewed change: a rename breaks NFS, SMB, and Time Machine clients using the old path."
		descType                   = "Drive type, always `shared`."
		descStatus                 = "Drive status as reported by the NAS."
		descIsolated               = "Whether the drive is in NFS Isolated mode (read-only; this provider never enables it, as it is permanent on the NAS)."
		descQuota                  = "Raw quota value as reported by the NAS (read-only). Deprecated: use `observed_quota_bytes` and `observed_quota_unlimited` instead."
		descObservedQuotaBytes     = "Observed quota limit in bytes when limited; null when unlimited or unknown."
		descObservedQuotaUnlimited = "Whether the drive quota is observed as unlimited (`-1` on the NAS); null when unknown."
		descObservedQuotaKnown     = "Whether the NAS reported a known quota state (`observed_quota_bytes` or `observed_quota_unlimited`)."
		descEnc                    = "Encryption status as reported by the NAS."
		descSnapshot               = "Whether snapshots are enabled on the drive as reported by the NAS; null when unreported."
		descRemoteBackup           = "Whether remote backup is enabled on the drive as reported by the NAS; null when unreported."
		descPool                   = "Storage pool of the drive. On creation, resolved via `GET /proxy/drive/api/v2/storage` (defaulting to the sole operational pool when omitted, even on a NAS with zero existing shared drives; falling back to legacy existing-drive pool discovery only if the storage route is absent). Must be non-empty when set. Cannot be changed afterwards."
	)
	computed := func(d string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, Description: d, MarkdownDescription: d,
			PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}}
	}
	resp.Schema = schema.Schema{
		Description:         descResource,
		MarkdownDescription: descResource,
		Attributes: map[string]schema.Attribute{
			"id": computed(descID),
			"name": schema.StringAttribute{
				Required:            true,
				Description:         descName,
				MarkdownDescription: descName,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 63),
				},
			},
			"allow_rename": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				Description:         descAllow,
				MarkdownDescription: descAllow,
			},
			"type":         computed(descType),
			"status":       computed(descStatus),
			"nfs_isolated": schema.BoolAttribute{Computed: true, Description: descIsolated, MarkdownDescription: descIsolated},
			"quota": schema.Int64Attribute{
				Computed:            true,
				DeprecationMessage:  "Use observed_quota_bytes and observed_quota_unlimited instead.",
				Description:         descQuota,
				MarkdownDescription: descQuota,
			},
			"observed_quota_bytes":     schema.Int64Attribute{Computed: true, Description: descObservedQuotaBytes, MarkdownDescription: descObservedQuotaBytes},
			"observed_quota_unlimited": schema.BoolAttribute{Computed: true, Description: descObservedQuotaUnlimited, MarkdownDescription: descObservedQuotaUnlimited},
			"observed_quota_known":     schema.BoolAttribute{Computed: true, Description: descObservedQuotaKnown, MarkdownDescription: descObservedQuotaKnown},
			"encryption_status":        computed(descEnc),
			"snapshot_enabled":         schema.BoolAttribute{Computed: true, Description: descSnapshot, MarkdownDescription: descSnapshot},
			"remote_backup_enabled":    schema.BoolAttribute{Computed: true, Description: descRemoteBackup, MarkdownDescription: descRemoteBackup},
			"storage_pool_id": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Description:         descPool,
				MarkdownDescription: descPool,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
		},
	}
}

func (r *sharedDriveResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c, r.secrets = clientFrom(req.ProviderData, &resp.Diagnostics)
}

// ValidateConfig: the name must be usable as is (no silent trimming, which
// would give an inconsistent result after apply).
func (r *sharedDriveResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var name types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("name"), &name)...)
	if resp.Diagnostics.HasError() || name.IsNull() || name.IsUnknown() {
		return
	}
	if err := client.ValidateSharedDriveName(name.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Invalid shared drive name", err.Error())
	}
}

// ModifyPlan checks creation at plan time (free name, known pool), warns on
// removal, rejects pool changes and renames without allow_rename, verifies the
// prior TOCTOU drive digest on updates, and reports NFS/SMB/Time Machine rename impact.
func (r *sharedDriveResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	switch {
	case req.Plan.Raw.IsNull():
		resp.Diagnostics.AddWarning("The shared drive will not be deleted",
			"unifidrive_shared_drive will only be removed from state. The shared drive and its data stay untouched on the NAS. "+
				"To delete a shared drive, use the UniFi Drive web UI.")
	case req.State.Raw.IsNull():
		r.planCreate(ctx, req, resp)
	default:
		r.planUpdate(ctx, req, resp)
	}
}

// planCreate reads the NAS (read-only), rejects at plan time a name already
// taken or an unknown pool, sets the chosen pool in the plan, and warns about
// empty creation and the fundamental state-loss limit.
// CreateRequest has no Private field in Plugin Framework v1.19.0, so resp.Private
// is deliberately not touched here.
func (r *sharedDriveResource) planCreate(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var plan sharedDriveResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || r.c == nil || plan.Name.IsUnknown() {
		return
	}
	var configuredPool types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("storage_pool_id"), &configuredPool)...)
	if resp.Diagnostics.HasError() || configuredPool.IsUnknown() {
		return
	}
	ds, err := r.c.ListDrives(ctx)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read drives",
			ResourceType: "unifidrive_shared_drive",
			ResourceName: plan.Name.ValueString(),
			Secrets:      r.secrets,
		}, err)
		return
	}
	if !r.checkLiveBlacklist(ctx, plan.Name.ValueString(), path.Root("name"), diagContext{
		Action:       "read reserved share name blacklist",
		ResourceType: "unifidrive_shared_drive",
		ResourceName: plan.Name.ValueString(),
		Secrets:      r.secrets,
	}, &resp.Diagnostics) {
		return
	}

	var pools []client.StoragePool
	if storageInv, storageErr := r.c.GetStorage(ctx); storageErr == nil {
		pools = storageInv.Pools
	} else if !isMissingRouteError(storageErr, "/storage", "/proxy/drive/api/v2/storage") {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read storage pools",
			ResourceType: "unifidrive_shared_drive",
			ResourceName: plan.Name.ValueString(),
			Secrets:      r.secrets,
		}, storageErr)
		return
	}

	pool, _, err := client.PlanCreateSharedDriveWithPools(ds, pools, plan.Name.ValueString(), configuredPool.ValueString())
	if err != nil {
		if client.IsKind(err, client.KindConflict) {
			appendClientAttributeError(&resp.Diagnostics, path.Root("name"), diagContext{
				Action:       "create shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceName: plan.Name.ValueString(),
				Secrets:      r.secrets,
			}, err)
			return
		}
		if client.IsKind(err, client.KindPreconditionFailed) {
			dctx := diagContext{
				Action:       "create shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceName: plan.Name.ValueString(),
				Secrets:      r.secrets,
			}
			if !configuredPool.IsNull() {
				appendClientAttributeError(&resp.Diagnostics, path.Root("storage_pool_id"), dctx, err)
			} else {
				appendClientError(&resp.Diagnostics, dctx, err)
			}
			return
		}
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Creation rejected", redactDiagText(err.Error(), r.secrets...))
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("storage_pool_id"), pool)...)
	resp.Diagnostics.AddWarning("Creating a shared drive",
		fmt.Sprintf("%q will be created empty on pool %s: no quota, no encryption, no member, and not exported to any NFS client. "+
			"Note: if both state and a previously managed drive with this name disappeared from the NAS, the provider cannot detect prior history and will create a new empty drive.",
			plan.Name.ValueString(), pool))
}

func (r *sharedDriveResource) planUpdate(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var before, after sharedDriveResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &before)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &after)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !after.StoragePoolID.IsUnknown() && !after.StoragePoolID.IsNull() && !before.StoragePoolID.IsNull() &&
		after.StoragePoolID.ValueString() != before.StoragePoolID.ValueString() {
		resp.Diagnostics.AddAttributeError(path.Root("storage_pool_id"), "Storage pool change rejected",
			"A shared drive cannot be moved to another storage pool by this provider (current pool: "+before.StoragePoolID.ValueString()+").")
		return
	}

	nameChanged := !after.Name.IsUnknown() && after.Name.ValueString() != before.Name.ValueString()
	if nameChanged && !after.AllowRename.ValueBool() {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Rename rejected",
			`"`+before.Name.ValueString()+`" -> "`+after.Name.ValueString()+`": renaming changes the NFS export path `+
				"and SMB/Time Machine paths, breaking existing mounts. To rename anyway, set allow_rename = true.")
		return
	}

	if r.c == nil || before.ID.IsNull() || before.ID.IsUnknown() {
		return
	}

	live, err := r.c.LookupDriveByID(ctx, before.ID.ValueString(), before.Name.ValueString())
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read shared drive",
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   before.ID.ValueString(),
			ResourceName: before.Name.ValueString(),
			Secrets:      r.secrets,
		}, err)
		return
	}
	if live.Type != "shared" {
		resp.Diagnostics.AddError("Not a shared drive", "unifidrive_shared_drive only manages shared drives; "+before.ID.ValueString()+" is of type "+live.Type+".")
		return
	}

	isUpdate := !req.Plan.Raw.Equal(req.State.Raw)
	liveDigest := client.DriveDigest(live)

	// Fail closed on Update plans lacking a trustworthy prior digest (such as
	// legacy v0 state planned with -refresh=false) so OpenTofu's apply-time
	// ModifyPlan can never overwrite an absent digest with mutated NAS state.
	var priorDigest string
	if isUpdate {
		priorDigest = requirePrivateDigest(ctx, req.Private, privateKeyDriveDigest, &resp.Diagnostics)
	} else {
		priorDigest, _ = getOptionalPrivateDigest(ctx, req.Private, privateKeyDriveDigest, &resp.Diagnostics)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if priorDigest != "" && liveDigest != priorDigest {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "plan shared drive update",
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   before.ID.ValueString(),
			ResourceName: before.Name.ValueString(),
			Secrets:      r.secrets,
		}, &client.Error{
			Kind:    client.KindPreconditionFailed,
			Code:    "precondition_failed",
			Path:    "/drives",
			Message: fmt.Sprintf("drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", live.Name, before.ID.ValueString(), priorDigest, liveDigest),
			Detail:  "Re-run plan to refresh state before applying.",
		})
		return
	}

	if isUpdate {
		setPrivateString(ctx, resp.Private, privateKeyDriveDigest, liveDigest, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	if nameChanged && after.AllowRename.ValueBool() {
		if !r.checkLiveBlacklist(ctx, after.Name.ValueString(), path.Root("name"), diagContext{
			Action:       "read reserved share name blacklist",
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   before.ID.ValueString(),
			ResourceName: after.Name.ValueString(),
			Secrets:      r.secrets,
		}, &resp.Diagnostics) {
			return
		}
		r.warnRenameImpact(ctx, before.ID.ValueString(), before.Name.ValueString(), after.Name.ValueString(), resp)
	}
}

func (r *sharedDriveResource) checkLiveBlacklist(ctx context.Context, name string, attrPath path.Path, dctx diagContext, diags *diag.Diagnostics) bool {
	blacklist, err := r.c.GetBlacklist(ctx)
	if err != nil {
		if isMissingRouteError(err, "/blacklist", "/proxy/drive/api/v1/blacklist") {
			return true
		}
		appendClientError(diags, dctx, err)
		return false
	}
	for _, reserved := range blacklist {
		if strings.EqualFold(reserved, name) {
			diags.AddAttributeError(
				attrPath,
				"Reserved shared drive name",
				fmt.Sprintf("%q is reserved by the NAS blacklist (GET /proxy/drive/api/v1/blacklist) and cannot be used as a shared drive name.", name),
			)
			return false
		}
	}
	return true
}

func isMissingRouteError(err error, allowedPaths ...string) bool {
	if err == nil {
		return false
	}
	var ce *client.Error
	if !errors.As(err, &ce) {
		return false
	}
	validMissing := (ce.Status == http.StatusNotFound && ce.Kind == client.KindNotFound) ||
		(ce.Status == http.StatusMethodNotAllowed && ce.Kind == client.KindUnsupported)
	if !validMissing {
		return false
	}
	for _, p := range allowedPaths {
		if ce.Path == p {
			return true
		}
	}
	return false
}

func (r *sharedDriveResource) warnRenameImpact(ctx context.Context, driveID, oldName, newName string, resp *resource.ModifyPlanResponse) {
	var b strings.Builder
	fmt.Fprintf(&b, "%q will be renamed to %q.\n", oldName, newName)
	fmt.Fprintf(&b, "- NFS export path change: %s%s -> %s%s (mounts using the old path will break).\n", nfsExportPathPrefix, oldName, nfsExportPathPrefix, newName)
	b.WriteString("- SMB / Time Machine impact: clients mounting this share by name or backing up via Time Machine must be reconfigured for the new share name.\n")

	nfs, err := r.c.ReadNFS(ctx)
	if err != nil {
		fmt.Fprintf(&b, "- Affected NFS clients: unable to inspect live NFS exports (%s); verify NFS mounts manually before applying.", redactDiagText(err.Error(), r.secrets...))
	} else {
		var affected []string
		for _, conn := range nfs.Connections {
			for _, sd := range conn.SharedDrives {
				if sd.ID == driveID {
					affected = append(affected, fmt.Sprintf("%s (%s)", conn.Client, sd.Permission))
					break
				}
			}
		}
		sort.Strings(affected)
		if len(affected) == 0 {
			b.WriteString("- Affected NFS clients: none currently export this drive.")
		} else {
			fmt.Fprintf(&b, "- Affected NFS clients: %s.", strings.Join(affected, ", "))
		}
	}

	resp.Diagnostics.AddWarning("Renaming a shared drive", b.String())
}

func (r *sharedDriveResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan sharedDriveResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.checkLiveBlacklist(ctx, plan.Name.ValueString(), path.Root("name"), diagContext{
		Action:       "read reserved share name blacklist",
		ResourceType: "unifidrive_shared_drive",
		ResourceName: plan.Name.ValueString(),
		Secrets:      r.secrets,
	}, &resp.Diagnostics) {
		return
	}
	d, err := r.c.CreateSharedDrive(ctx, plan.Name.ValueString(), plan.StoragePoolID.ValueString())
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "create shared drive",
			ResourceType: "unifidrive_shared_drive",
			ResourceName: plan.Name.ValueString(),
			Secrets:      r.secrets,
		}, err)
		return
	}
	m := modelFromDrive(d)
	m.AllowRename = plan.AllowRename
	setPrivateString(ctx, resp.Private, privateKeyDriveDigest, client.DriveDigest(d), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *sharedDriveResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m sharedDriveResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	id := m.ID.ValueString()
	expectedName := ""
	if !m.Name.IsNull() && !m.Name.IsUnknown() {
		expectedName = m.Name.ValueString()
	}
	// Fail-closed: NEVER call resp.State.RemoveResource(ctx) on vanished or
	// replaced drives. Keep the resource in state and surface recovery guidance.
	d, err := r.c.LookupDriveByID(ctx, id, expectedName)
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
	keep := m.AllowRename
	m = modelFromDrive(d)
	m.AllowRename = keep
	if m.AllowRename.IsNull() || m.AllowRename.IsUnknown() {
		m.AllowRename = types.BoolValue(false) // after an import
	}
	setPrivateString(ctx, resp.Private, privateKeyDriveDigest, client.DriveDigest(d), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *sharedDriveResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan, state sharedDriveResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Fail closed: every Update MUST carry a valid sha256 precondition digest.
	expectedDigest := requirePrivateDigest(ctx, req.Private, privateKeyDriveDigest, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.ID.ValueString()
	renaming := plan.Name.ValueString() != state.Name.ValueString()
	switch {
	case renaming && !plan.AllowRename.ValueBool():
		// Already rejected at plan time; second lock.
		resp.Diagnostics.AddError("Rename rejected", "allow_rename = true is required to rename a shared drive.")
		return

	case renaming && plan.AllowRename.ValueBool():
		if !r.checkLiveBlacklist(ctx, plan.Name.ValueString(), path.Root("name"), diagContext{
			Action:       "read reserved share name blacklist",
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   id,
			ResourceName: plan.Name.ValueString(),
			Secrets:      r.secrets,
		}, &resp.Diagnostics) {
			return
		}
		if err := r.c.RenameSharedDriveWithOptions(ctx, id, plan.Name.ValueString(), expectedDigest); err != nil {
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "rename shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceID:   id,
				ResourceName: state.Name.ValueString(),
				Secrets:      r.secrets,
			}, err)
			return
		}
		d, err := r.c.LookupDriveByID(ctx, id, plan.Name.ValueString())
		if err != nil {
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "read shared drive after update",
				ResourceType: "unifidrive_shared_drive",
				ResourceID:   id,
				ResourceName: plan.Name.ValueString(),
				Secrets:      r.secrets,
			}, err)
			return
		}
		setPrivateString(ctx, resp.Private, privateKeyDriveDigest, client.DriveDigest(d), &resp.Diagnostics)
		m := modelFromDrive(d)
		m.AllowRename = plan.AllowRename
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)

	default:
		// Non-renaming update (e.g. toggling allow_rename true -> false): never
		// mutate the NAS, but verify live drive presence and digest precondition.
		live, err := r.c.LookupDriveByID(ctx, id, state.Name.ValueString())
		if err != nil {
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "verify shared drive before update",
				ResourceType: "unifidrive_shared_drive",
				ResourceID:   id,
				ResourceName: state.Name.ValueString(),
				Secrets:      r.secrets,
			}, err)
			return
		}
		if live.Type != "shared" {
			resp.Diagnostics.AddError("Not a shared drive", "unifidrive_shared_drive only manages shared drives; "+id+" is of type "+live.Type+".")
			return
		}
		if actual := client.DriveDigest(live); actual != expectedDigest {
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "update shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceID:   id,
				ResourceName: state.Name.ValueString(),
				Secrets:      r.secrets,
			}, &client.Error{
				Kind:    client.KindPreconditionFailed,
				Code:    "precondition_failed",
				Path:    "/drives",
				Message: fmt.Sprintf("drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", live.Name, id, expectedDigest, actual),
				Detail:  "Re-run plan to refresh state before applying.",
			})
			return
		}
		setPrivateString(ctx, resp.Private, privateKeyDriveDigest, client.DriveDigest(live), &resp.Diagnostics)
		m := modelFromDrive(live)
		m.AllowRename = plan.AllowRename
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}

// Delete deliberately makes no call to the NAS.
func (r *sharedDriveResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

func (r *sharedDriveResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func modelFromDrive(d client.Drive) sharedDriveResourceModel {
	quotaBytes, quotaUnlimited, quotaKnown := observeQuota(d.Quota)
	return sharedDriveResourceModel{
		ID:                     types.StringValue(d.ID),
		Name:                   types.StringValue(d.Name),
		Type:                   types.StringValue(d.Type),
		Status:                 types.StringValue(d.Status),
		NFSIsolated:            boolPtrValueOrNull(d.NFSIsolated),
		Quota:                  types.Int64Value(d.Quota),
		ObservedQuotaBytes:     quotaBytes,
		ObservedQuotaUnlimited: quotaUnlimited,
		ObservedQuotaKnown:     quotaKnown,
		EncryptionStatus:       types.StringValue(d.Protections.EncryptionStatus),
		SnapshotEnabled:        boolPtrValueOrNull(d.Protections.SnapshotEnabled),
		RemoteBackupEnabled:    boolPtrValueOrNull(d.Protections.RemoteBackupEnabled),
		StoragePoolID:          stringValueOrNull(d.StoragePoolID),
	}
}
