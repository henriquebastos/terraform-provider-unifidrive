package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"
)

// ValidateConfig validates static invariants across name, quota_policy,
// encryption, and initial_access without contacting the NAS.
func (r *sharedDriveResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg sharedDriveResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if !cfg.Name.IsNull() && !cfg.Name.IsUnknown() {
		if err := drivecore.ValidateSharedDriveName(cfg.Name.ValueString()); err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("name"), "Invalid shared drive name", err.Error())
		}
	}

	if qp, known := decodeOptionalObject[sharedDriveQuotaPolicyModel](ctx, cfg.QuotaPolicy, &resp.Diagnostics); known && qp != nil {
		uKnown := !qp.Unlimited.IsUnknown()
		lKnown := !qp.LimitGB.IsUnknown()
		isUnlimited := uKnown && !qp.Unlimited.IsNull() && qp.Unlimited.ValueBool()
		hasLimit := lKnown && !qp.LimitGB.IsNull()
		if isUnlimited && hasLimit {
			resp.Diagnostics.AddAttributeError(
				path.Root("quota_policy"),
				"Conflicting quota_policy attributes",
				"`quota_policy.unlimited = true` is mutually exclusive with `quota_policy.limit_gb`.",
			)
		} else if uKnown && lKnown && !isUnlimited && !hasLimit {
			resp.Diagnostics.AddAttributeError(
				path.Root("quota_policy"),
				"Incomplete quota_policy",
				"`quota_policy` must set either `unlimited = true` or `limit_gb` (>= 1 SI GB).",
			)
		}
	}

	if enc, known := decodeOptionalObject[sharedDriveEncryptionModel](ctx, cfg.Encryption, &resp.Diagnostics); known && enc != nil {
		if !enc.Enabled.IsUnknown() && !enc.Enabled.IsNull() && !enc.Enabled.ValueBool() {
			if !enc.PoolPasswordWO.IsNull() && !enc.PoolPasswordWO.IsUnknown() {
				resp.Diagnostics.AddAttributeError(
					path.Root("encryption").AtName("pool_password_wo"),
					"Unexpected encryption pool password",
					"`encryption.pool_password_wo` must not be set when `encryption.enabled = false`.",
				)
			}
		}
	}

	if ia, known := decodeOptionalObject[sharedDriveInitialAccessModel](ctx, cfg.InitialAccess, &resp.Diagnostics); known && ia != nil {
		validateUniqueMemberSet(ctx, ia.Members, path.Root("initial_access").AtName("members"), &resp.Diagnostics)
		validateUniqueGroupSet(ctx, ia.Groups, path.Root("initial_access").AtName("groups"), &resp.Diagnostics)
	}
}

func validateNoOuterWhitespaceID(val types.String, attrPath path.Path, label string, diags *diag.Diagnostics) {
	if val.IsNull() || val.IsUnknown() {
		return
	}
	raw := val.ValueString()
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		diags.AddAttributeError(attrPath, "Blank "+label, fmt.Sprintf("%s must be non-empty.", label))
		return
	}
	if trimmed != raw {
		diags.AddAttributeError(attrPath, "Whitespace-padded "+label, fmt.Sprintf("%s must not contain leading or trailing whitespace.", label))
	}
}

func validateUniqueMemberSet(ctx context.Context, set types.Set, attrPath path.Path, diags *diag.Diagnostics) {
	if set.IsNull() || set.IsUnknown() {
		return
	}
	var elems []sharedDriveMemberModel
	diags.Append(set.ElementsAs(ctx, &elems, false)...)
	if diags.HasError() {
		return
	}
	seen := make(map[string]bool, len(elems))
	for _, e := range elems {
		if e.UserID.IsNull() || e.UserID.IsUnknown() {
			continue
		}
		raw := e.UserID.ValueString()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			diags.AddAttributeError(attrPath, "Blank user_id", "Each member entry must have a non-blank user_id.")
			return
		}
		if trimmed != raw {
			diags.AddAttributeError(attrPath, "Whitespace-padded user_id", fmt.Sprintf("user_id %q must not contain leading or trailing whitespace.", raw))
			return
		}
		if seen[raw] {
			diags.AddAttributeError(attrPath, "Duplicate user_id in members", fmt.Sprintf("User %q appears more than once in members; each user may have only one role per shared drive.", raw))
			return
		}
		seen[raw] = true
	}
}

func validateUniqueGroupSet(ctx context.Context, set types.Set, attrPath path.Path, diags *diag.Diagnostics) {
	if set.IsNull() || set.IsUnknown() {
		return
	}
	var elems []sharedDriveGroupModel
	diags.Append(set.ElementsAs(ctx, &elems, false)...)
	if diags.HasError() {
		return
	}
	seen := make(map[string]bool, len(elems))
	for _, e := range elems {
		if e.GroupID.IsNull() || e.GroupID.IsUnknown() {
			continue
		}
		raw := e.GroupID.ValueString()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			diags.AddAttributeError(attrPath, "Blank group_id", "Each group entry must have a non-blank group_id.")
			return
		}
		if trimmed != raw {
			diags.AddAttributeError(attrPath, "Whitespace-padded group_id", fmt.Sprintf("group_id %q must not contain leading or trailing whitespace.", raw))
			return
		}
		if seen[raw] {
			diags.AddAttributeError(attrPath, "Duplicate group_id in groups", fmt.Sprintf("Group %q appears more than once in groups; each group may have only one role per shared drive.", raw))
			return
		}
		seen[raw] = true
	}
}
