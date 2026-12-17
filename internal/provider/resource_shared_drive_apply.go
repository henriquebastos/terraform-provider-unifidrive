package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

func (r *sharedDriveResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan, cfg sharedDriveResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	planQP, _ := decodeOptionalObject[sharedDriveQuotaPolicyModel](ctx, plan.QuotaPolicy, &resp.Diagnostics)
	planRB, _ := decodeOptionalObject[sharedDriveRecycleBinModel](ctx, plan.RecycleBin, &resp.Diagnostics)
	planEnc, _ := decodeOptionalObject[sharedDriveEncryptionModel](ctx, plan.Encryption, &resp.Diagnostics)
	cfgEnc, _ := decodeOptionalObject[sharedDriveEncryptionModel](ctx, cfg.Encryption, &resp.Diagnostics)
	planIA, _ := decodeOptionalObject[sharedDriveInitialAccessModel](ctx, plan.InitialAccess, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	opts := client.CreateSharedDriveOptions{
		Name:          plan.Name.ValueString(),
		StoragePoolID: plan.StoragePoolID.ValueString(),
		QuotaGB:       -1,
		Security:      client.SecurityNone,
	}
	if q, ok := desiredQuotaGB(planQP); ok {
		opts.QuotaGB = q
	}
	if planRB != nil {
		opts.SambaRecycleEnabled = planRB.Enabled.ValueBool()
	}

	secrets := r.secrets
	if planEnc != nil && planEnc.Enabled.ValueBool() {
		if cfgEnc == nil || cfgEnc.PoolPasswordWO.IsNull() || cfgEnc.PoolPasswordWO.ValueString() == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root("encryption").AtName("pool_password_wo"),
				"Missing encryption pool password",
				"`encryption.pool_password_wo` is required when creating an encrypted shared drive (`encryption.enabled = true`).",
			)
			return
		}
		opts.Security = client.SecurityEncryption
		opts.EncryptionPoolPassword = cfgEnc.PoolPasswordWO.ValueString()
		secrets = collectSecrets(append(append([]string(nil), r.secrets...), opts.EncryptionPoolPassword)...)
	}

	if planIA != nil {
		members, groups := extractInitialAccess(ctx, planIA, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
		opts.Members = members
		opts.Groups = groups
	}

	d, err := r.c.CreateSharedDriveWithOptions(ctx, opts)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "create shared drive",
			ResourceType: "unifidrive_shared_drive",
			ResourceName: plan.Name.ValueString(),
			Secrets:      secrets,
		}, err)
		return
	}

	m := modelFromDrive(d)
	m.AllowRename = plan.AllowRename
	m.QuotaPolicy = refreshQuotaPolicyObject(ctx, plan.QuotaPolicy, d, &resp.Diagnostics)
	m.RecycleBin = refreshRecycleBinObject(ctx, plan.RecycleBin, d, &resp.Diagnostics)
	m.Encryption = refreshEncryptionObject(ctx, plan.Encryption, d, &resp.Diagnostics)
	m.InitialAccess = plan.InitialAccess
	if resp.Diagnostics.HasError() {
		return
	}

	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyDriveDigest, client.DriveDigest(d), &resp.Diagnostics)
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

	if !state.InitialAccess.Equal(plan.InitialAccess) {
		resp.Diagnostics.AddAttributeError(
			path.Root("initial_access"),
			"initial_access is creation-only",
			"`initial_access` is applied atomically only during shared drive creation (`POST /v1/shared`). "+
				"Manage post-creation permissions with `unifidrive_shared_drive_access_policy` (authoritative) or `unifidrive_shared_drive_access_grant` (additive).",
		)
		return
	}

	stateEnc, _ := decodeOptionalObject[sharedDriveEncryptionModel](ctx, state.Encryption, &resp.Diagnostics)
	planEnc, _ := decodeOptionalObject[sharedDriveEncryptionModel](ctx, plan.Encryption, &resp.Diagnostics)
	planQP, _ := decodeOptionalObject[sharedDriveQuotaPolicyModel](ctx, plan.QuotaPolicy, &resp.Diagnostics)
	planRB, _ := decodeOptionalObject[sharedDriveRecycleBinModel](ctx, plan.RecycleBin, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Second lock on encryption immutability.
	if stateEnc != nil && planEnc != nil &&
		stateEnc.Enabled.ValueBool() != planEnc.Enabled.ValueBool() {
		addInPlaceEncryptionError(&resp.Diagnostics)
		return
	}

	// Fail closed: every Update MUST carry a valid sha256 precondition digest.
	expectedDigest := requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyDriveDigest, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.ID.ValueString()
	renaming := plan.Name.ValueString() != state.Name.ValueString()
	if renaming && !plan.AllowRename.ValueBool() {
		// Already rejected at plan time; second lock.
		resp.Diagnostics.AddError("Rename rejected", "allow_rename = true is required to rename a shared drive.")
		return
	}

	// Second lock on encryption vs live NAS when adopting encryption block onto an existing drive.
	if planEnc != nil {
		liveCheck, err := r.c.LookupSharedDriveByID(ctx, id, state.Name.ValueString())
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
		if planEnc.Enabled.ValueBool() != isDriveEncrypted(liveCheck) {
			addInPlaceEncryptionError(&resp.Diagnostics)
			return
		}
	}

	opts := client.UpdateSharedDriveOptions{
		ExpectedDigest: expectedDigest,
	}
	if renaming {
		n := plan.Name.ValueString()
		opts.Name = &n
	}
	if q, ok := desiredQuotaGB(planQP); ok {
		opts.QuotaGB = &q
		opts.AllowBelowUsage = !planQP.AllowBelowUsage.IsNull() && planQP.AllowBelowUsage.ValueBool()
	}
	if planRB != nil {
		rb := planRB.Enabled.ValueBool()
		opts.SambaRecycleEnabled = &rb
	}

	action := "update shared drive"
	if renaming && opts.QuotaGB == nil && opts.SambaRecycleEnabled == nil {
		action = "rename shared drive"
	}

	updated, err := r.c.UpdateSharedDrive(ctx, id, opts)
	if err != nil && !hasManagedV464Blocks(plan) && !hasManagedV464Blocks(state) &&
		client.IsMissingRouteError(err, "/shared", "/proxy/drive/api/v1/shared") {
		// Legacy firmware fallback when /v1/shared is confirmed absent (404/405)
		// and no Drive 4.6.4 managed blocks are configured.
		if renaming {
			if renameErr := r.c.RenameSharedDriveWithOptions(ctx, id, plan.Name.ValueString(), expectedDigest); renameErr != nil {
				appendClientError(&resp.Diagnostics, diagContext{
					Action:       "rename shared drive",
					ResourceType: "unifidrive_shared_drive",
					ResourceID:   id,
					ResourceName: state.Name.ValueString(),
					Secrets:      r.secrets,
				}, renameErr)
				return
			}
			updated, err = r.c.LookupDriveByID(ctx, id, plan.Name.ValueString())
		} else {
			var live client.Drive
			live, err = r.c.LookupDriveByID(ctx, id, state.Name.ValueString())
			if err == nil {
				if live.Type != "shared" {
					resp.Diagnostics.AddError("Not a shared drive", "unifidrive_shared_drive only manages shared drives; "+id+" is of type "+live.Type+".")
					return
				}
				if actual := client.DriveDigest(live); actual != expectedDigest {
					err = &client.Error{
						Kind:    client.KindPreconditionFailed,
						Code:    "precondition_failed",
						Path:    "/drives",
						Message: fmt.Sprintf("drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", live.Name, id, expectedDigest, actual),
						Detail:  "Re-run plan to refresh state before applying.",
					}
				} else {
					updated = live
				}
			}
		}
	}
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       action,
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   id,
			ResourceName: state.Name.ValueString(),
			Secrets:      r.secrets,
		}, err)
		return
	}

	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyDriveDigest, client.DriveDigest(updated), &resp.Diagnostics)
	m := modelFromDrive(updated)
	m.AllowRename = plan.AllowRename
	m.QuotaPolicy = refreshQuotaPolicyObject(ctx, plan.QuotaPolicy, updated, &resp.Diagnostics)
	m.RecycleBin = refreshRecycleBinObject(ctx, plan.RecycleBin, updated, &resp.Diagnostics)
	m.Encryption = refreshEncryptionObject(ctx, plan.Encryption, updated, &resp.Diagnostics)
	m.InitialAccess = plan.InitialAccess
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// Delete deliberately makes no call to the NAS.
func (r *sharedDriveResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}
