package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
	"github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"
)

// ModifyPlan checks creation at plan time (free name, known pool, encryption
// password), warns on removal, rejects pool changes, encryption toggles,
// initial_access edits, quota reductions below usage, and renames without
// allow_rename, verifies the prior TOCTOU drive digest on updates, and reports
// NFS/SMB/Time Machine rename impact.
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
// taken or an unknown pool, checks encryption WriteOnly password presence,
// sets the chosen pool in the plan, and warns about creation and state-loss limits.
// CreateRequest has no Private field in Plugin Framework v1.19.0, so resp.Private
// is deliberately not touched here.
func (r *sharedDriveResource) planCreate(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var plan, cfg sharedDriveResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	planEnc, planEncKnown := decodeOptionalObject[sharedDriveEncryptionModel](ctx, plan.Encryption, &resp.Diagnostics)
	cfgEnc, cfgEncKnown := decodeOptionalObject[sharedDriveEncryptionModel](ctx, cfg.Encryption, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if planEncKnown && planEnc != nil && !planEnc.Enabled.IsUnknown() && planEnc.Enabled.ValueBool() {
		if cfgEncKnown && (cfgEnc == nil || cfgEnc.PoolPasswordWO.IsNull()) {
			resp.Diagnostics.AddAttributeError(
				path.Root("encryption").AtName("pool_password_wo"),
				"Missing encryption pool password",
				"`encryption.pool_password_wo` is required when creating an encrypted shared drive (`encryption.enabled = true`).",
			)
			return
		}
	}

	if r.c == nil || plan.Name.IsUnknown() {
		return
	}
	var configuredPool types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("storage_pool_id"), &configuredPool)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if configuredPool.IsUnknown() {
		r.checkLiveBlacklist(ctx, plan.Name.ValueString(), path.Root("name"), diagContext{
			Action:       "read reserved share name blacklist",
			ResourceType: "unifidrive_shared_drive",
			ResourceName: plan.Name.ValueString(),
			Secrets:      r.secrets,
		}, &resp.Diagnostics)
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
	} else if !client.IsMissingEndpoint(storageErr, client.EndpointStorage) {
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
		var v *drivecore.Violation
		if errors.As(err, &v) && v.Reason == drivecore.ReasonPoolAmbiguous {
			msg := fmt.Sprintf("unifidrive: %d storage pools found (%s): set storage_pool_id", len(v.IDs), strings.Join(v.IDs, ", "))
			if v.Status == "operational" {
				msg = fmt.Sprintf("unifidrive: %d operational storage pools found (%s): set storage_pool_id", len(v.IDs), strings.Join(v.IDs, ", "))
			}
			resp.Diagnostics.AddAttributeError(path.Root("name"), "Creation rejected", redactDiagText(msg, r.secrets...))
			return
		}
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Creation rejected", redactDiagText(err.Error(), r.secrets...))
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("storage_pool_id"), pool)...)

	var summaryParts []string
	if qp, qpKnown := decodeOptionalObject[sharedDriveQuotaPolicyModel](ctx, plan.QuotaPolicy, &resp.Diagnostics); qpKnown {
		if q, ok := desiredQuotaGB(qp); ok {
			if q == -1 {
				summaryParts = append(summaryParts, "unlimited quota")
			} else {
				summaryParts = append(summaryParts, fmt.Sprintf("%d GB quota", q))
			}
		} else {
			summaryParts = append(summaryParts, "unlimited quota")
		}
	}
	if planEncKnown && planEnc != nil && !planEnc.Enabled.IsUnknown() && planEnc.Enabled.ValueBool() {
		summaryParts = append(summaryParts, "encrypted")
	} else if planEncKnown {
		summaryParts = append(summaryParts, "unencrypted")
	}
	if rb, rbKnown := decodeOptionalObject[sharedDriveRecycleBinModel](ctx, plan.RecycleBin, &resp.Diagnostics); rbKnown && rb != nil && !rb.Enabled.IsUnknown() && rb.Enabled.ValueBool() {
		summaryParts = append(summaryParts, "SMB recycle bin enabled")
	}
	if !plan.InitialAccess.IsNull() && !plan.InitialAccess.IsUnknown() {
		summaryParts = append(summaryParts, "atomic initial_access grants")
	} else if plan.InitialAccess.IsNull() {
		summaryParts = append(summaryParts, "no initial member")
	}
	resp.Diagnostics.AddWarning("Creating a shared drive",
		fmt.Sprintf("%q will be created empty on pool %s (%s, not exported to any NFS client). "+
			"Note: if both state and a previously managed drive with this name disappeared from the NAS, the provider cannot detect prior history and will create a new empty drive.",
			plan.Name.ValueString(), pool, strings.Join(summaryParts, ", ")))
}

func (r *sharedDriveResource) lookupSharedDriveForResource(ctx context.Context, id, expectedName string, requireRich bool) (client.Drive, error) {
	d, err := r.c.LookupSharedDriveByID(ctx, id, expectedName)
	if err == nil {
		return d, nil
	}
	if !requireRich && client.IsMissingEndpoint(err, client.EndpointShared) {
		return r.c.LookupDriveByID(ctx, id, expectedName)
	}
	return client.Drive{}, err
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

	if !after.InitialAccess.IsUnknown() && !before.InitialAccess.IsUnknown() && !before.InitialAccess.Equal(after.InitialAccess) {
		resp.Diagnostics.AddAttributeError(
			path.Root("initial_access"),
			"initial_access is creation-only",
			"`initial_access` is applied atomically only during shared drive creation (`POST /v1/shared`). "+
				"Manage post-creation permissions with `unifidrive_shared_drive_access_policy` (authoritative) or `unifidrive_shared_drive_access_grant` (additive).",
		)
		return
	}

	beforeEnc, beforeEncKnown := decodeOptionalObject[sharedDriveEncryptionModel](ctx, before.Encryption, &resp.Diagnostics)
	afterEnc, afterEncKnown := decodeOptionalObject[sharedDriveEncryptionModel](ctx, after.Encryption, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if beforeEncKnown && afterEncKnown && beforeEnc != nil && afterEnc != nil &&
		!afterEnc.Enabled.IsUnknown() && !beforeEnc.Enabled.IsUnknown() &&
		beforeEnc.Enabled.ValueBool() != afterEnc.Enabled.ValueBool() {
		addInPlaceEncryptionError(&resp.Diagnostics)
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

	requireRich := hasManagedV464Blocks(before) || hasManagedV464Blocks(after)
	live, err := r.lookupSharedDriveForResource(ctx, before.ID.ValueString(), before.Name.ValueString(), requireRich)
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

	if afterEncKnown && afterEnc != nil && !afterEnc.Enabled.IsUnknown() {
		if afterEnc.Enabled.ValueBool() != live.IsEncrypted() {
			addInPlaceEncryptionError(&resp.Diagnostics)
			return
		}
	}

	afterQP, afterQPKnown := decodeOptionalObject[sharedDriveQuotaPolicyModel](ctx, after.QuotaPolicy, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	// Enforce finite quota vs live usage guard at plan time when known.
	if afterQPKnown {
		if quotaGB, ok := desiredQuotaGB(afterQP); ok && quotaGB > 0 && quotaGB != live.Quota {
			allowBelow := !afterQP.AllowBelowUsage.IsNull() && !afterQP.AllowBelowUsage.IsUnknown() && afterQP.AllowBelowUsage.ValueBool()
			if err := drivecore.CheckQuotaAgainstUsage(live, quotaGB, allowBelow); err != nil {
				var v *drivecore.Violation
				if errors.As(err, &v) {
					switch v.Reason {
					case drivecore.ReasonUsageUnknown:
						resp.Diagnostics.AddAttributeError(
							path.Root("quota_policy").AtName("limit_gb"),
							"Quota reduction blocked (usage unknown)",
							fmt.Sprintf("Cannot verify finite quota %d GB against current usage on %q because the NAS omitted usage. Set `quota_policy.allow_below_usage = true` to explicitly bypass the usage guard.", quotaGB, live.Name),
						)
						return
					case drivecore.ReasonQuotaBelowUsage:
						resp.Diagnostics.AddAttributeError(
							path.Root("quota_policy").AtName("limit_gb"),
							"Quota below current usage rejected",
							fmt.Sprintf("Requested quota %d GB (%d bytes) is below current drive usage (%d bytes) on %q. Raise `quota_policy.limit_gb` above current usage or set `quota_policy.allow_below_usage = true` to explicitly allow shrinking quota below current usage.", quotaGB, v.Limit, v.Actual, live.Name),
						)
						return
					}
				}
				resp.Diagnostics.AddAttributeError(path.Root("quota_policy").AtName("limit_gb"), "Invalid quota", err.Error())
				return
			}
		}
	}

	if !before.QuotaPolicy.IsNull() && after.QuotaPolicy.IsNull() {
		resp.Diagnostics.AddWarning("Quota policy unmanaged",
			"`quota_policy` was removed from configuration; the existing quota on the NAS will be left untouched.")
	}
	if !before.RecycleBin.IsNull() && after.RecycleBin.IsNull() {
		resp.Diagnostics.AddWarning("Recycle bin policy unmanaged",
			"`recycle_bin` was removed from configuration; the existing SMB recycle bin setting on the NAS will be left untouched.")
	}

	isUpdate := !req.Plan.Raw.Equal(req.State.Raw)
	liveDigest := client.DriveDigest(live)

	// Fail closed on Update plans lacking a trustworthy prior digest (such as
	// legacy v0 state planned with -refresh=false) so OpenTofu's apply-time
	// ModifyPlan can never overwrite an absent digest with mutated NAS state.
	var priorDigest string
	if isUpdate {
		priorDigest = requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyDriveDigest, &resp.Diagnostics)
	} else {
		priorDigest, _ = getOptionalPrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyDriveDigest, &resp.Diagnostics)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if isUpdate && priorDigest != "" && liveDigest != priorDigest {
		appendPreconditionFailedError(&resp.Diagnostics, r.secrets,
			fmt.Sprintf("drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", live.Name, before.ID.ValueString(), priorDigest, liveDigest))
		return
	}

	if isUpdate {
		setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyDriveDigest, liveDigest, &resp.Diagnostics)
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

func addInPlaceEncryptionError(diags *diag.Diagnostics) {
	diags.AddAttributeError(
		path.Root("encryption").AtName("enabled"),
		"In-place encryption change rejected",
		"UniFi Drive's in-place encryption and decryption permanently delete all existing snapshots (including locked snapshots) and remove NFS connections for the shared drive. "+
			"Encryption can only be selected at creation time.",
	)
}

func (r *sharedDriveResource) checkLiveBlacklist(ctx context.Context, name string, attrPath path.Path, dctx diagContext, diags *diag.Diagnostics) bool {
	blacklist, err := r.c.GetBlacklist(ctx)
	if err != nil {
		if client.IsMissingEndpoint(err, client.EndpointBlacklist) {
			return true
		}
		appendClientError(diags, dctx, err)
		return false
	}
	if drivecore.IsBlacklistedName(blacklist, name) {
		diags.AddAttributeError(
			attrPath,
			"Reserved shared drive name",
			fmt.Sprintf("The proposed shared drive name is reserved by the NAS blacklist (GET %s) and cannot be used.", client.EndpointPath(client.EndpointBlacklist)),
		)
		return false
	}
	return true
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
