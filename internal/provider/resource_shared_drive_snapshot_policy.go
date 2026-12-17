package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

const privateKeySnapshotPolicyDigest = "snapshot_policy_digest"

var (
	_ resource.ResourceWithConfigure      = (*sharedDriveSnapshotPolicyResource)(nil)
	_ resource.ResourceWithImportState    = (*sharedDriveSnapshotPolicyResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*sharedDriveSnapshotPolicyResource)(nil)
	_ resource.ResourceWithValidateConfig = (*sharedDriveSnapshotPolicyResource)(nil)
)

// sharedDriveSnapshotPolicyResource: resource "unifidrive_shared_drive_snapshot_policy".
//
// Safety invariants:
//   - NEVER calls destructive DELETE /v1/snapshot-settings/shared/:name (which
//     permanently wipes all existing snapshots including locked ones).
//   - Setting `schedule_enabled = false` pauses scheduling via PUT without
//     deleting existing snapshots.
//   - First-time `Create` fails closed if the drive already has a differing
//     enabled snapshot policy on the NAS (requiring `import` first) and passes
//     the verified baseline `SnapshotPolicyDigest` to `PutSharedDriveSnapshotPolicy`.
//   - `Read` / `ImportState` fail closed when no snapshot policy is enabled on
//     the drive (`!live.Policy.Enabled`), distinguishing absent policies from
//     existing paused policies (`Enabled=true, Schedule.Enable=false`).
//   - Lowering `max_snapshots` below `existing_snapshot_count` is blocked
//     unless `allow_prune_existing_snapshots = true`.
//   - `Delete` is detach-only with an explicit warning.
//   - `independent_backup` is ALWAYS `false` with a plan-time reminder that
//     Btrfs snapshots live on the same storage pool.
type sharedDriveSnapshotPolicyResource struct {
	c       *client.Client
	secrets []string
}

type sharedDriveSnapshotPolicyModel struct {
	ID                          types.String `tfsdk:"id"`
	SharedDriveID               types.String `tfsdk:"shared_drive_id"`
	ScheduleEnabled             types.Bool   `tfsdk:"schedule_enabled"`
	MaxSnapshots                types.Int64  `tfsdk:"max_snapshots"`
	Weekdays                    types.String `tfsdk:"weekdays"`
	Monthdays                   types.String `tfsdk:"monthdays"`
	FirstRunTime                types.String `tfsdk:"first_run_time"`
	LastRunTime                 types.String `tfsdk:"last_run_time"`
	IntervalMinutes             types.Int64  `tfsdk:"interval_minutes"`
	AllowPruneExistingSnapshots types.Bool   `tfsdk:"allow_prune_existing_snapshots"`
	ExistingSnapshotCount       types.Int64  `tfsdk:"existing_snapshot_count"`
	LockedSnapshotCount         types.Int64  `tfsdk:"locked_snapshot_count"`
	LatestSnapshotAt            types.String `tfsdk:"latest_snapshot_at"`
	IndependentBackup           types.Bool   `tfsdk:"independent_backup"`
}

func newSharedDriveSnapshotPolicyResource() resource.Resource {
	return &sharedDriveSnapshotPolicyResource{}
}

func (r *sharedDriveSnapshotPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_shared_drive_snapshot_policy"
}

func (r *sharedDriveSnapshotPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	const (
		descResource = "Manages the snapshot retention and schedule policy for a UniFi Drive shared drive via `PUT /proxy/drive/api/v1/snapshot-settings/shared/:name`.\n\n" +
			"**Snapshots are NOT independent backups** (`independent_backup` is always `false`): UniFi Drive Btrfs snapshots live on the same storage pool and do not protect against pool or hardware loss.\n\n" +
			"**Adopt before overwriting**: creating a new `unifidrive_shared_drive_snapshot_policy` on a drive that already has a differing enabled snapshot policy on the NAS is rejected; " +
			"import the existing policy first (`tofu import unifidrive_shared_drive_snapshot_policy.<name> <shared_drive_id>`).\n\n" +
			"**Non-destructive pause and detach**: this provider NEVER calls `DELETE /v1/snapshot-settings/shared/:name` (which permanently removes all existing snapshots including locked ones). " +
			"Set `schedule_enabled = false` to pause scheduled snapshots safely via `PUT`. Destroying this resource only detaches it from state without deleting existing snapshots.\n\n" +
			"**Pruning guard**: lowering `max_snapshots` below `existing_snapshot_count` is blocked unless `allow_prune_existing_snapshots = true` because Drive immediately deletes the oldest unlocked snapshots to match the lower cap."
		descID           = "Resource identifier, equal to `shared_drive_id`. Import with `tofu import unifidrive_shared_drive_snapshot_policy.<name> <shared_drive_id>`."
		descDriveID      = "ID of the shared drive. Immutable after creation."
		descSchedEnabled = "Whether scheduled snapshots are active. Setting `false` pauses scheduling via `PUT` without deleting existing snapshots."
		descMaxSnapshots = "Maximum number of snapshots to retain for this shared drive (between `1` and `256` on Drive 4.6.4)."
		descWeekdays     = "Weekday schedule expression (`\"*\"`, `\"\"`, or comma-separated day numbers `0..6`). Defaults to `\"*\"`."
		descMonthdays    = "Monthday schedule expression (`\"\"`, `\"*\"`, or comma-separated day numbers `1..31`). Defaults to `\"\"`."
		descFirstRun     = "Daily schedule window start time in `HH:MM` (24-hour). Defaults to `\"00:00\"`."
		descLastRun      = "Daily schedule window end time in `HH:MM` (24-hour). Defaults to `\"23:59\"`."
		descInterval     = "Interval between repeated scheduled snapshots in minutes (`0`..`720` on Drive 4.6.4; `0` runs once per scheduled day at `first_run_time`, `60` runs hourly, `720` runs every 12 hours). Defaults to `0`."
		descAllowPrune   = "Allow lowering `max_snapshots` below `existing_snapshot_count` (which causes Drive to immediately delete the oldest unlocked snapshots). Defaults to `false`."
		descExisting     = "Observed count of existing snapshots on this shared drive."
		descLocked       = "Observed count of locked snapshots on this shared drive."
		descLatestAt     = "Timestamp of the most recent snapshot on this shared drive; null when no snapshots exist."
		descIndepBackup  = "Always `false`. Reminds consumers that NAS-local Btrfs snapshots are stored on the same pool and are not an independent off-NAS backup."
	)

	resp.Schema = schema.Schema{
		Description:         descResource,
		MarkdownDescription: descResource,
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				Description:         descID,
				MarkdownDescription: descID,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"shared_drive_id": schema.StringAttribute{
				Required:            true,
				Description:         descDriveID,
				MarkdownDescription: descDriveID,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"schedule_enabled": schema.BoolAttribute{
				Required:            true,
				Description:         descSchedEnabled,
				MarkdownDescription: descSchedEnabled,
			},
			"max_snapshots": schema.Int64Attribute{
				Required:            true,
				Description:         descMaxSnapshots,
				MarkdownDescription: descMaxSnapshots,
				Validators:          []validator.Int64{int64validator.Between(client.MinMaxSnapshotsShared, client.MaxSnapshotsShared)},
			},
			"weekdays": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("*"),
				Description:         descWeekdays,
				MarkdownDescription: descWeekdays,
			},
			"monthdays": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
				Description:         descMonthdays,
				MarkdownDescription: descMonthdays,
			},
			"first_run_time": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("00:00"),
				Description:         descFirstRun,
				MarkdownDescription: descFirstRun,
			},
			"last_run_time": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("23:59"),
				Description:         descLastRun,
				MarkdownDescription: descLastRun,
			},
			"interval_minutes": schema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				Default:             int64default.StaticInt64(0),
				Description:         descInterval,
				MarkdownDescription: descInterval,
				Validators:          []validator.Int64{int64validator.Between(0, client.MaxSnapshotIntervalMinutes)},
			},
			"allow_prune_existing_snapshots": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				Description:         descAllowPrune,
				MarkdownDescription: descAllowPrune,
			},
			"existing_snapshot_count": schema.Int64Attribute{
				Computed:            true,
				Description:         descExisting,
				MarkdownDescription: descExisting,
			},
			"locked_snapshot_count": schema.Int64Attribute{
				Computed:            true,
				Description:         descLocked,
				MarkdownDescription: descLocked,
			},
			"latest_snapshot_at": schema.StringAttribute{
				Computed:            true,
				Description:         descLatestAt,
				MarkdownDescription: descLatestAt,
			},
			"independent_backup": schema.BoolAttribute{
				Computed:            true,
				Description:         descIndepBackup,
				MarkdownDescription: descIndepBackup,
			},
		},
	}
}

func (r *sharedDriveSnapshotPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c, r.secrets = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *sharedDriveSnapshotPolicyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg sharedDriveSnapshotPolicyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateNoOuterWhitespaceID(cfg.SharedDriveID, path.Root("shared_drive_id"), "shared_drive_id", &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if cfg.ScheduleEnabled.IsUnknown() || cfg.MaxSnapshots.IsUnknown() ||
		cfg.Weekdays.IsUnknown() || cfg.Monthdays.IsUnknown() ||
		cfg.FirstRunTime.IsUnknown() || cfg.LastRunTime.IsUnknown() ||
		cfg.IntervalMinutes.IsUnknown() {
		return
	}
	policy := snapshotPolicyFromModelWithDefaults(cfg)
	if err := client.ValidateSnapshotPolicy(policy); err != nil {
		resp.Diagnostics.AddError("Invalid snapshot policy", redactDiagText(err.Error(), r.secrets...))
	}
}

func (r *sharedDriveSnapshotPolicyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		resp.Diagnostics.AddWarning(
			"Snapshot policy will only be detached from state",
			"Destroying unifidrive_shared_drive_snapshot_policy only removes it from Terraform/OpenTofu state. "+
				"Existing snapshots and snapshot settings remain untouched on the NAS (this provider never calls destructive DELETE /v1/snapshot-settings/shared/:name).",
		)
		return
	}

	var plan sharedDriveSnapshotPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("independent_backup"), types.BoolValue(false))...)
	if resp.Diagnostics.HasError() {
		return
	}

	if req.State.Raw.IsNull() {
		resp.Diagnostics.AddWarning(
			"Snapshots are not independent backups",
			"UniFi Drive snapshots live on the same storage pool as the shared drive (`independent_backup = false`) and do not protect against pool failure, accidental pool deletion, or NAS loss.",
		)
		if r.c == nil || plan.SharedDriveID.IsNull() || plan.SharedDriveID.IsUnknown() {
			return
		}
		driveID := plan.SharedDriveID.ValueString()
		live, err := r.c.GetSharedDriveSnapshotState(ctx, driveID)
		if err != nil {
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "inspect shared drive snapshot state",
				ResourceType: "unifidrive_shared_drive_snapshot_policy",
				ResourceID:   driveID,
				Secrets:      r.secrets,
			}, err)
			return
		}
		if snapshotPolicyFieldsKnown(plan) {
			if err := checkCreateSnapshotPolicyBaseline(live, snapshotPolicyFromModelWithDefaults(plan)); err != nil {
				resp.Diagnostics.AddError("Existing snapshot policy differs on NAS", err.Error())
				return
			}
		}
		checkSnapshotPruneGuard(plan, live, &resp.Diagnostics)
		return
	}

	var state sharedDriveSnapshotPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if !plan.SharedDriveID.IsUnknown() && plan.SharedDriveID.ValueString() != state.SharedDriveID.ValueString() {
		resp.Diagnostics.AddAttributeError(
			path.Root("shared_drive_id"),
			"shared_drive_id is immutable",
			fmt.Sprintf("Cannot move a snapshot policy from shared drive %q to %q. Create a separate snapshot policy resource for the other shared drive.",
				state.SharedDriveID.ValueString(), plan.SharedDriveID.ValueString()),
		)
		return
	}

	isUpdate := !req.Plan.Raw.Equal(req.State.Raw)
	if isUpdate {
		resp.Diagnostics.AddWarning(
			"Snapshots are not independent backups",
			"Updating a UniFi Drive snapshot policy configures NAS-local Btrfs snapshots on the same storage pool (`independent_backup = false`), not an independent off-NAS backup.",
		)
	}

	if r.c == nil || state.SharedDriveID.IsNull() || state.SharedDriveID.IsUnknown() {
		return
	}

	driveID := state.SharedDriveID.ValueString()
	live, err := r.c.GetSharedDriveSnapshotState(ctx, driveID)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "inspect shared drive snapshot state",
			ResourceType: "unifidrive_shared_drive_snapshot_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	checkSnapshotPruneGuard(plan, live, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	liveDigest := client.SnapshotPolicyDigest(driveID, live.Policy)
	var priorDigest string
	if isUpdate {
		priorDigest = requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeySnapshotPolicyDigest, &resp.Diagnostics)
	} else {
		priorDigest, _ = getOptionalPrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeySnapshotPolicyDigest, &resp.Diagnostics)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if isUpdate && priorDigest != "" && liveDigest != priorDigest {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "plan shared drive snapshot policy update",
			ResourceType: "unifidrive_shared_drive_snapshot_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, &client.Error{
			Kind:    client.KindPreconditionFailed,
			Code:    "precondition_failed",
			Path:    "/snapshot-settings/shared/" + live.DriveName,
			Message: fmt.Sprintf("snapshot policy for drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", live.DriveName, driveID, priorDigest, liveDigest),
			Detail:  "Re-run plan to refresh snapshot policy state before applying.",
		})
		return
	}

	if isUpdate {
		setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeySnapshotPolicyDigest, liveDigest, &resp.Diagnostics)
	}
}

func (r *sharedDriveSnapshotPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan sharedDriveSnapshotPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	driveID := plan.SharedDriveID.ValueString()
	desired := snapshotPolicyFromModelWithDefaults(plan)

	live, err := r.c.GetSharedDriveSnapshotState(ctx, driveID)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "inspect shared drive snapshot baseline before creating policy",
			ResourceType: "unifidrive_shared_drive_snapshot_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}
	if err := checkCreateSnapshotPolicyBaseline(live, desired); err != nil {
		resp.Diagnostics.AddError("Existing snapshot policy differs on NAS", err.Error())
		return
	}

	baselineDigest := client.SnapshotPolicyDigest(driveID, live.Policy)
	after, err := r.c.PutSharedDriveSnapshotPolicy(ctx, driveID, desired, client.SnapshotApplyOptions{
		ExpectedDigest:              baselineDigest,
		AllowPruneExistingSnapshots: plan.AllowPruneExistingSnapshots.ValueBool(),
	})
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "create shared drive snapshot policy",
			ResourceType: "unifidrive_shared_drive_snapshot_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	state := snapshotPolicyModelFromState(after, plan)
	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeySnapshotPolicyDigest, client.SnapshotPolicyDigest(driveID, after.Policy), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *sharedDriveSnapshotPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var prior sharedDriveSnapshotPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	driveID := prior.SharedDriveID.ValueString()
	if driveID == "" {
		driveID = prior.ID.ValueString()
	}

	// Fail-closed: NEVER call resp.State.RemoveResource(ctx) when parent drive vanishes.
	live, err := r.c.GetSharedDriveSnapshotState(ctx, driveID)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read shared drive snapshot policy",
			ResourceType: "unifidrive_shared_drive_snapshot_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	// Fail-closed: distinguish an absent snapshot policy (Enabled == false, e.g.
	// settingId=null and maxCount=0) from an existing paused policy (Enabled == true,
	// Schedule.Enable == false). Never emit an invalid max_snapshots=0 state.
	if !live.Policy.Enabled {
		resp.Diagnostics.AddError(
			"Snapshot policy not enabled on shared drive",
			fmt.Sprintf("Shared drive %q (%s) does not have an enabled snapshot policy on the NAS (settingId is absent and max_snapshots is %d). "+
				"Cannot read or import an absent snapshot policy: create a new `unifidrive_shared_drive_snapshot_policy` resource instead, or detach this resource from state if it was disabled externally.",
				live.DriveName, driveID, live.Policy.MaxSnapshots),
		)
		return
	}

	state := snapshotPolicyModelFromState(live, prior)
	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeySnapshotPolicyDigest, client.SnapshotPolicyDigest(driveID, live.Policy), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *sharedDriveSnapshotPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan, state sharedDriveSnapshotPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if plan.SharedDriveID.ValueString() != state.SharedDriveID.ValueString() {
		resp.Diagnostics.AddAttributeError(
			path.Root("shared_drive_id"),
			"shared_drive_id is immutable",
			"Cannot change shared_drive_id on an existing snapshot policy.",
		)
		return
	}

	expectedDigest := requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeySnapshotPolicyDigest, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	driveID := state.SharedDriveID.ValueString()
	desired := snapshotPolicyFromModelWithDefaults(plan)
	after, err := r.c.PutSharedDriveSnapshotPolicy(ctx, driveID, desired, client.SnapshotApplyOptions{
		ExpectedDigest:              expectedDigest,
		AllowPruneExistingSnapshots: plan.AllowPruneExistingSnapshots.ValueBool(),
	})
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "update shared drive snapshot policy",
			ResourceType: "unifidrive_shared_drive_snapshot_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	updated := snapshotPolicyModelFromState(after, plan)
	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeySnapshotPolicyDigest, client.SnapshotPolicyDigest(driveID, after.Policy), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &updated)...)
}

// Delete is intentionally detach-only and NEVER calls destructive DELETE /v1/snapshot-settings/shared/:name.
func (r *sharedDriveSnapshotPolicyResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"Snapshot policy detached from state",
		"unifidrive_shared_drive_snapshot_policy was removed from state without deleting existing snapshots or disabling snapshot settings on the NAS.",
	)
}

func (r *sharedDriveSnapshotPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if strings.TrimSpace(req.ID) == "" || strings.TrimSpace(req.ID) != req.ID {
		resp.Diagnostics.AddError("Invalid import ID", "Import ID must be a non-empty shared_drive_id without leading or trailing whitespace.")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("shared_drive_id"), req.ID)...)
}

func snapshotPolicyFieldsKnown(m sharedDriveSnapshotPolicyModel) bool {
	return !m.ScheduleEnabled.IsUnknown() && !m.MaxSnapshots.IsUnknown() &&
		!m.Weekdays.IsUnknown() && !m.Monthdays.IsUnknown() &&
		!m.FirstRunTime.IsUnknown() && !m.LastRunTime.IsUnknown() &&
		!m.IntervalMinutes.IsUnknown()
}

func snapshotPoliciesEquivalent(live, desired client.SnapshotPolicy) bool {
	if !live.Enabled || live.MaxSnapshots != desired.MaxSnapshots {
		return false
	}
	return live.Schedule == desired.Schedule
}

func checkCreateSnapshotPolicyBaseline(live client.SharedDriveSnapshotState, desired client.SnapshotPolicy) error {
	if !live.Policy.Enabled {
		return nil
	}
	if snapshotPoliciesEquivalent(live.Policy, desired) {
		return nil
	}
	return fmt.Errorf(
		"shared drive %q (%s) already has an enabled snapshot policy on the NAS (max_snapshots=%d, schedule_enabled=%t) that differs from this configuration: "+
			"import the existing policy first (`tofu import unifidrive_shared_drive_snapshot_policy.<name> %s`) and review the plan before applying",
		live.DriveName, live.DriveID, live.Policy.MaxSnapshots, live.Policy.Schedule.Enable, live.DriveID,
	)
}

func snapshotPolicyFromModelWithDefaults(m sharedDriveSnapshotPolicyModel) client.SnapshotPolicy {
	weekdays := "*"
	if !m.Weekdays.IsNull() && !m.Weekdays.IsUnknown() {
		weekdays = m.Weekdays.ValueString()
	}
	monthdays := ""
	if !m.Monthdays.IsNull() && !m.Monthdays.IsUnknown() {
		monthdays = m.Monthdays.ValueString()
	}
	firstRun := "00:00"
	if !m.FirstRunTime.IsNull() && !m.FirstRunTime.IsUnknown() {
		firstRun = m.FirstRunTime.ValueString()
	}
	lastRun := "23:59"
	if !m.LastRunTime.IsNull() && !m.LastRunTime.IsUnknown() {
		lastRun = m.LastRunTime.ValueString()
	}
	interval := 0
	if !m.IntervalMinutes.IsNull() && !m.IntervalMinutes.IsUnknown() {
		interval = int(m.IntervalMinutes.ValueInt64())
	}
	return client.SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: int(m.MaxSnapshots.ValueInt64()),
		Schedule: client.SnapshotSchedule{
			Enable:       m.ScheduleEnabled.ValueBool(),
			Weekdays:     weekdays,
			Monthdays:    monthdays,
			FirstRunTime: firstRun,
			LastRunTime:  lastRun,
			Interval:     interval,
		},
	}
}

func snapshotPolicyModelFromState(st client.SharedDriveSnapshotState, ref sharedDriveSnapshotPolicyModel) sharedDriveSnapshotPolicyModel {
	allowPrune := ref.AllowPruneExistingSnapshots
	if allowPrune.IsNull() || allowPrune.IsUnknown() {
		allowPrune = types.BoolValue(false)
	}

	sched := st.Policy.Schedule
	weekdays := types.StringValue(sched.Weekdays)
	monthdays := types.StringValue(sched.Monthdays)
	firstRun := types.StringValue(sched.FirstRunTime)
	lastRun := types.StringValue(sched.LastRunTime)
	interval := types.Int64Value(int64(sched.Interval))

	// When schedule_enabled is false (paused), Drive 4.6.4 firmware may either
	// clear inactive schedule fields or retain a prior inactive schedule window.
	// Consistently preserve configured inactive schedule fields from ref (plan or
	// prior state) so paused policies never cause Terraform plan-vs-apply
	// consistency errors.
	if !sched.Enable {
		if !ref.Weekdays.IsNull() && !ref.Weekdays.IsUnknown() {
			weekdays = ref.Weekdays
		}
		if !ref.Monthdays.IsNull() && !ref.Monthdays.IsUnknown() {
			monthdays = ref.Monthdays
		}
		if !ref.FirstRunTime.IsNull() && !ref.FirstRunTime.IsUnknown() {
			firstRun = ref.FirstRunTime
		}
		if !ref.LastRunTime.IsNull() && !ref.LastRunTime.IsUnknown() {
			lastRun = ref.LastRunTime
		}
		if !ref.IntervalMinutes.IsNull() && !ref.IntervalMinutes.IsUnknown() {
			interval = ref.IntervalMinutes
		}
	}

	return sharedDriveSnapshotPolicyModel{
		ID:                          types.StringValue(st.DriveID),
		SharedDriveID:               types.StringValue(st.DriveID),
		ScheduleEnabled:             types.BoolValue(sched.Enable),
		MaxSnapshots:                types.Int64Value(int64(st.Policy.MaxSnapshots)),
		Weekdays:                    weekdays,
		Monthdays:                   monthdays,
		FirstRunTime:                firstRun,
		LastRunTime:                 lastRun,
		IntervalMinutes:             interval,
		AllowPruneExistingSnapshots: allowPrune,
		ExistingSnapshotCount:       types.Int64Value(int64(st.ExistingCount)),
		LockedSnapshotCount:         types.Int64Value(int64(st.LockedCount)),
		LatestSnapshotAt:            stringValueOrNull(st.LatestTimestamp),
		IndependentBackup:           types.BoolValue(false),
	}
}

func checkSnapshotPruneGuard(plan sharedDriveSnapshotPolicyModel, live client.SharedDriveSnapshotState, diags *diag.Diagnostics) {
	if plan.MaxSnapshots.IsNull() || plan.MaxSnapshots.IsUnknown() {
		return
	}
	allowPrune := !plan.AllowPruneExistingSnapshots.IsNull() && !plan.AllowPruneExistingSnapshots.IsUnknown() && plan.AllowPruneExistingSnapshots.ValueBool()
	wantMax := int(plan.MaxSnapshots.ValueInt64())
	if wantMax < live.ExistingCount && !allowPrune {
		diags.AddAttributeError(
			path.Root("max_snapshots"),
			"Snapshot pruning blocked",
			fmt.Sprintf("Requested max_snapshots (%d) is lower than existing_snapshot_count (%d) on shared drive %q. "+
				"UniFi Drive immediately deletes the oldest unlocked snapshots when max_snapshots is lowered below the existing count. "+
				"Raise max_snapshots or set allow_prune_existing_snapshots = true to explicitly allow pruning.",
				wantMax, live.ExistingCount, live.DriveName),
		)
	}
}
