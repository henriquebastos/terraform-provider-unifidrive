package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

// nfsResourceID: the NAS has a single NFS list, so the resource is a singleton.
const (
	nfsResourceID       = "nfs"
	privateKeyNFSDigest = "nfs_digest"
)

var (
	_ resource.ResourceWithConfigure      = (*nfsClientsResource)(nil)
	_ resource.ResourceWithImportState    = (*nfsClientsResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*nfsClientsResource)(nil)
	_ resource.ResourceWithValidateConfig = (*nfsClientsResource)(nil)
)

// nfsClientsResource: resource "unifidrive_nfs_clients". The whole NFS list
// of the NAS.
//
// Safety rails:
//   - at plan time the NAS is read and forgotten NAS clients are rejected even
//     when share drive IDs are still unknown;
//   - removing an existing NAS client requires listing it explicitly in
//     allow_client_removal;
//   - exports removed from existing clients emit explicit plan warnings;
//   - updates carry a fail-closed NFSDigest TOCTOU precondition;
//   - writes only go through ApplyNFSWithOptions (fresh read, digest check,
//     isolation lock);
//   - noRootSquash is not configurable: it is copied from the drive state;
//   - deletion removes the resource from state WITHOUT sending anything to
//     the NAS.
type nfsClientsResource struct {
	c       *client.Client
	secrets []string
}

type declaredClientModel struct {
	Client types.String `tfsdk:"client"`
	Async  types.Bool   `tfsdk:"async"`
	// types.Map rather than map[string]types.String: a key may be unknown at
	// plan time (reference to a unifidrive_shared_drive created in the same
	// apply).
	Shares types.Map `tfsdk:"shares"`
}

type nfsClientsResourceModel struct {
	ID                 types.String          `tfsdk:"id"`
	Clients            []declaredClientModel `tfsdk:"clients"`
	AllowClientRemoval types.Set             `tfsdk:"allow_client_removal"`
}

func newNFSClientsResource() resource.Resource { return &nfsClientsResource{} }

func (r *nfsClientsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_nfs_clients"
}

func (r *nfsClientsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	const (
		descResource = "The WHOLE list of NFS clients of the NAS and their permission on each shared drive, managed through the private, " +
			"undocumented API of the UniFi Drive web application.\n\n" +
			"The NAS replaces the entire list on every write, so this resource manages the whole list: declare every client. " +
			"A client present on the NAS but missing from the configuration makes the plan fail instead of silently losing its access, " +
			"unless that client is explicitly listed in `allow_client_removal`. " +
			"There can be only one instance of this resource per NAS; import the current list with `tofu import unifidrive_nfs_clients.<name> nfs` (or `terraform import`).\n\n" +
			"The NFS Isolated mode (no root squash) is never enabled by this provider, because it is permanent on the NAS: " +
			"drives that are already isolated stay isolated.\n\n" +
			"**Deletion never changes the NAS**: destroying the resource or removing its block only removes it from state; " +
			"the NFS list on the NAS stays as it is."
		descID                 = "Always `nfs`."
		descClients            = "Every NFS client of the NAS and its permissions."
		descClient             = "IP address or host name of the NFS client, without spaces."
		descAsync              = "Use asynchronous writes for this client. Defaults to `false`."
		descShares             = "Map of drive id (see the `unifidrive_drives` data source or `unifidrive_shared_drive.<name>.id`) to permission: `rw` (read-write) or `ro` (read-only)."
		descAllowClientRemoval = "Optional set of existing NAS NFS client addresses or host names explicitly permitted to be omitted from `clients` and removed from the NAS. Any other undeclared NAS client still fails the plan."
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
			"clients": schema.SetNestedAttribute{
				Required:            true,
				Description:         descClients,
				MarkdownDescription: descClients,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"client": schema.StringAttribute{
						Required:            true,
						Description:         descClient,
						MarkdownDescription: descClient,
						Validators: []validator.String{
							stringvalidator.LengthAtLeast(1),
						},
					},
					"async": schema.BoolAttribute{
						Optional:            true,
						Computed:            true,
						Default:             booldefault.StaticBool(false),
						Description:         descAsync,
						MarkdownDescription: descAsync,
					},
					"shares": schema.MapAttribute{
						Required:            true,
						ElementType:         types.StringType,
						Description:         descShares,
						MarkdownDescription: descShares,
						Validators: []validator.Map{
							mapvalidator.ValueStringsAre(stringvalidator.OneOf(client.PermissionRW, client.PermissionRO)),
						},
					},
				}},
			},
			"allow_client_removal": schema.SetAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				Description:         descAllowClientRemoval,
				MarkdownDescription: descAllowClientRemoval,
				Validators: []validator.Set{
					setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
				},
			},
		},
	}
}

func (r *nfsClientsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c, r.secrets = clientFrom(req.ProviderData, &resp.Diagnostics)
}

// ValidateConfig: errors visible without even reading the NAS. Decodes via
// []types.Object so unknown client objects inside a known set never trigger a
// Value Conversion Error.
func (r *nfsClientsResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var clientsSet types.Set
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("clients"), &clientsSet)...)
	if !resp.Diagnostics.HasError() && !clientsSet.IsNull() && !clientsSet.IsUnknown() {
		var objs []types.Object
		resp.Diagnostics.Append(clientsSet.ElementsAs(ctx, &objs, false)...)
		if !resp.Diagnostics.HasError() {
			for _, obj := range objs {
				if obj.IsUnknown() || obj.IsNull() {
					continue
				}
				clientAttr, ok := obj.Attributes()["client"].(types.String)
				if !ok || clientAttr.IsUnknown() || clientAttr.IsNull() {
					continue
				}
				v := clientAttr.ValueString()
				if v == "" || strings.ContainsAny(v, " \t\n") {
					resp.Diagnostics.AddAttributeError(path.Root("clients"), "Invalid client", "empty client or client with a space: "+v)
				}
			}
		}
	}

	var allowSet types.Set
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("allow_client_removal"), &allowSet)...)
	if !resp.Diagnostics.HasError() && !allowSet.IsNull() && !allowSet.IsUnknown() {
		var entries []types.String
		resp.Diagnostics.Append(allowSet.ElementsAs(ctx, &entries, false)...)
		if !resp.Diagnostics.HasError() {
			for _, entry := range entries {
				if entry.IsUnknown() || entry.IsNull() {
					continue
				}
				v := entry.ValueString()
				if v == "" || strings.ContainsAny(v, " \t\n") {
					resp.Diagnostics.AddAttributeError(path.Root("allow_client_removal"), "Invalid client in allow_client_removal",
						"empty client or client with a space: "+v)
				}
			}
		}
	}
}

// ModifyPlan establishes and verifies the update NFSDigest baseline
// independently of config completeness, safely inspects potentially unknown
// set elements, rejects forgotten NAS clients even when share IDs are unknown,
// validates full plans when all values are known, and warns on removed exports
// and client removals.
func (r *nfsClientsResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		resp.Diagnostics.AddWarning("The NAS will not be changed",
			"unifidrive_nfs_clients will only be removed from state. The NFS list on the NAS stays as it is.")
		return
	}
	if r.c == nil {
		return
	}

	current, err := r.c.ReadNFS(ctx)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{Action: "read NFS permissions", ResourceType: "unifidrive_nfs_clients", Secrets: r.secrets}, err)
		return
	}

	isUpdate := !req.State.Raw.IsNull() && !req.Plan.Raw.Equal(req.State.Raw)
	liveDigest := client.NFSDigest(current)
	if !req.State.Raw.IsNull() {
		var priorDigest string
		if isUpdate {
			priorDigest = requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyNFSDigest, &resp.Diagnostics)
		} else {
			priorDigest, _ = getOptionalPrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyNFSDigest, &resp.Diagnostics)
		}
		if resp.Diagnostics.HasError() {
			return
		}
		if priorDigest != "" && liveDigest != priorDigest {
			appendClientError(&resp.Diagnostics, diagContext{Action: "plan NFS permissions", ResourceType: "unifidrive_nfs_clients", Secrets: r.secrets}, &client.Error{
				Kind:    client.KindPreconditionFailed,
				Code:    "precondition_failed",
				Path:    "/services/nfs/advanced-settings",
				Message: fmt.Sprintf("NFS settings changed on the NAS since plan (expected digest %s, got %s)", priorDigest, liveDigest),
				Detail:  "Re-run plan to refresh state before applying.",
			})
			return
		}
		if isUpdate {
			// Persist the verified digest before any unknown-config early returns so
			// Update always receives a valid TOCTOU precondition.
			setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyNFSDigest, liveDigest, &resp.Diagnostics)
			if resp.Diagnostics.HasError() {
				return
			}
		}
	}

	var clientsSet types.Set
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("clients"), &clientsSet)...)
	var allowSet types.Set
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("allow_client_removal"), &allowSet)...)
	if resp.Diagnostics.HasError() || clientsSet.IsUnknown() || clientsSet.IsNull() {
		return
	}

	allowRemove, allowRemoveKnown := allowRemovalStrings(ctx, allowSet, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || !allowRemoveKnown {
		return
	}

	// Decode set elements as []types.Object so an unknown element object inside a
	// known set never fails with a Value Conversion Error.
	var clientObjs []types.Object
	resp.Diagnostics.Append(clientsSet.ElementsAs(ctx, &clientObjs, false)...)
	if resp.Diagnostics.HasError() {
		return
	}

	allNamesKnown := true
	allFieldsKnown := true
	declaredNames := make([]string, 0, len(clientObjs))
	parsedClients := make([]declaredClientModel, 0, len(clientObjs))
	for _, obj := range clientObjs {
		if obj.IsUnknown() || obj.IsNull() {
			allNamesKnown = false
			allFieldsKnown = false
			continue
		}
		attrs := obj.Attributes()
		clientAttr, okC := attrs["client"].(types.String)
		asyncAttr, okA := attrs["async"].(types.Bool)
		sharesAttr, okS := attrs["shares"].(types.Map)
		if !okC || clientAttr.IsUnknown() || clientAttr.IsNull() {
			allNamesKnown = false
			allFieldsKnown = false
			continue
		}
		declaredNames = append(declaredNames, clientAttr.ValueString())
		if !okA || asyncAttr.IsUnknown() || asyncAttr.IsNull() {
			allFieldsKnown = false
		}
		if !okS || sharesAttr.IsUnknown() || sharesAttr.IsNull() {
			allFieldsKnown = false
		} else {
			for _, v := range sharesAttr.Elements() {
				if v.IsUnknown() || v.IsNull() {
					allFieldsKnown = false
				}
			}
		}
		if allFieldsKnown {
			parsedClients = append(parsedClients, declaredClientModel{
				Client: clientAttr,
				Async:  asyncAttr,
				Shares: sharesAttr,
			})
		}
	}
	if !allNamesKnown {
		return // checked again at apply by ApplyNFSWithOptions
	}

	// Partial plan check: even when share keys/values or async are unknown
	// (e.g. referencing a newly created unifidrive_shared_drive), fail immediately
	// if any existing NAS client is missing from clients and not in allow_client_removal.
	if !allFieldsKnown {
		if err := client.CheckForgottenClientsWithAllowed(current, declaredNames, allowRemove); err != nil {
			appendClientError(&resp.Diagnostics, diagContext{Action: "plan NFS permissions", ResourceType: "unifidrive_nfs_clients", Secrets: r.secrets}, err)
		}
		return
	}

	drives, err := r.c.ListDrives(ctx)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{Action: "read drives", ResourceType: "unifidrive_nfs_clients", Secrets: r.secrets}, err)
		return
	}
	declared, diags := declaredClients(ctx, nfsClientsResourceModel{
		Clients:            parsedClients,
		AllowClientRemoval: allowSet,
	})
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	planRes, err := client.PlanNFSWithOptions(current, drives, declared, client.NFSApplyOptions{
		AllowRemoveClients: allowRemove,
	})
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{Action: "plan NFS permissions", ResourceType: "unifidrive_nfs_clients", Secrets: r.secrets}, err)
		return
	}

	for _, rem := range planRes.RemovedExports {
		exportDesc := rem.DriveID
		if rem.DriveName != "" {
			exportDesc = fmt.Sprintf("%s (%s, %s%s)", rem.DriveName, rem.DriveID, nfsExportPathPrefix, rem.DriveName)
		}
		resp.Diagnostics.AddWarning(
			"NFS share export will be removed",
			fmt.Sprintf("Client %s will lose %s access to shared drive %s.", rem.Client, rem.Permission, exportDesc),
		)
	}

	if removedClients := findRemovedClients(current, declaredNames); len(removedClients) > 0 {
		resp.Diagnostics.AddWarning(
			"NFS clients will be removed",
			fmt.Sprintf("The following existing NAS NFS clients are omitted from `clients` and allowed by `allow_client_removal`, so they will lose all NFS access: %s.",
				strings.Join(removedClients, ", ")),
		)
	}
}

func (r *nfsClientsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.apply(ctx, req.Plan, nil, nonNilPrivateWriter(resp.Private), false, &resp.State, &resp.Diagnostics)
}

func (r *nfsClientsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.apply(ctx, req.Plan, nonNilPrivateReader(req.Private), nonNilPrivateWriter(resp.Private), true, &resp.State, &resp.Diagnostics)
}

func (r *nfsClientsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var prior nfsClientsResourceModel
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
		if resp.Diagnostics.HasError() {
			return
		}
	} else {
		prior.AllowClientRemoval = types.SetNull(types.StringType)
	}

	n, err := r.c.ReadNFS(ctx)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{Action: "read NFS permissions", ResourceType: "unifidrive_nfs_clients", Secrets: r.secrets}, err)
		return
	}
	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyNFSDigest, client.NFSDigest(n), &resp.Diagnostics)
	m := stateFromNAS(n)
	m.AllowClientRemoval = prior.AllowClientRemoval
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// Delete deliberately makes no call to the NAS.
func (r *nfsClientsResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

func (r *nfsClientsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID != nfsResourceID {
		resp.Diagnostics.AddError("Invalid import id", "Use: tofu import <address> nfs (or terraform import <address> nfs)")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), nfsResourceID)...)
}

func (r *nfsClientsResource) apply(
	ctx context.Context,
	plan tfsdk.Plan,
	reqPrivate privateStateReader,
	respPrivate privateStateWriter,
	requireDigest bool,
	state *tfsdk.State,
	diags *diag.Diagnostics,
) {
	if r.c == nil {
		diags.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}

	var expectedDigest string
	if requireDigest {
		expectedDigest = requirePrivateDigest(ctx, reqPrivate, privateKeyNFSDigest, diags)
		if diags.HasError() {
			return
		}
	}

	var m nfsClientsResourceModel
	diags.Append(plan.Get(ctx, &m)...)
	if diags.HasError() {
		return
	}
	declared, dd := declaredClients(ctx, m)
	diags.Append(dd...)
	if diags.HasError() {
		return
	}
	allowRemove, allowKnown := allowRemovalStrings(ctx, m.AllowClientRemoval, diags)
	if diags.HasError() {
		return
	}
	if !allowKnown {
		diags.AddError("Unknown allow_client_removal", "allow_client_removal must be known at apply time.")
		return
	}

	opts := client.NFSApplyOptions{
		AllowRemoveClients: allowRemove,
		ExpectedDigest:     expectedDigest,
	}
	if _, err := r.c.ApplyNFSWithOptions(ctx, declared, opts); err != nil {
		appendClientError(diags, diagContext{Action: "update NFS permissions", ResourceType: "unifidrive_nfs_clients", Secrets: r.secrets}, err)
		return
	}
	n, err := r.c.ReadNFS(ctx)
	if err != nil {
		appendClientError(diags, diagContext{Action: "read NFS permissions after the write", ResourceType: "unifidrive_nfs_clients", Secrets: r.secrets}, err)
		return
	}
	setPrivateString(ctx, respPrivate, privateKeyNFSDigest, client.NFSDigest(n), diags)
	s := stateFromNAS(n)
	s.AllowClientRemoval = m.AllowClientRemoval
	diags.Append(state.Set(ctx, &s)...)
}

func allowRemovalStrings(ctx context.Context, set types.Set, diags *diag.Diagnostics) ([]string, bool) {
	if set.IsUnknown() {
		return nil, false
	}
	if set.IsNull() {
		return nil, true
	}
	var elems []types.String
	diags.Append(set.ElementsAs(ctx, &elems, false)...)
	if diags.HasError() {
		return nil, false
	}
	out := make([]string, 0, len(elems))
	for _, el := range elems {
		if el.IsUnknown() {
			return nil, false
		}
		if !el.IsNull() {
			out = append(out, el.ValueString())
		}
	}
	return out, true
}

func findRemovedClients(current client.NFSSettings, declaredNames []string) []string {
	declared := make(map[string]bool, len(declaredNames))
	for _, name := range declaredNames {
		if k := strings.ToLower(strings.TrimSpace(name)); k != "" {
			declared[k] = true
		}
	}
	var removed []string
	for _, conn := range current.Connections {
		if !declared[strings.ToLower(strings.TrimSpace(conn.Client))] {
			removed = append(removed, conn.Client)
		}
	}
	sort.Strings(removed)
	return removed
}

// sharesOf reads the shares map of a client. known = false when the map (or
// one of its keys) is only known at apply time.
func sharesOf(ctx context.Context, c declaredClientModel, diags *diag.Diagnostics) (map[string]types.String, bool) {
	if c.Shares.IsUnknown() {
		return nil, false
	}
	shares := map[string]types.String{}
	if c.Shares.IsNull() {
		return shares, true
	}
	diags.Append(c.Shares.ElementsAs(ctx, &shares, false)...)
	return shares, true
}

// declaredClients is only called when everything is known (apply, or plan
// without unknown values). A value still unknown is an error: nothing is sent
// to the NAS.
func declaredClients(ctx context.Context, m nfsClientsResourceModel) ([]client.DeclaredClient, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := make([]client.DeclaredClient, 0, len(m.Clients))
	for _, c := range m.Clients {
		if c.Client.IsUnknown() || c.Client.IsNull() {
			diags.AddError("Unknown NFS client", "every NFS client address must be known at apply time")
			return nil, diags
		}
		if c.Async.IsUnknown() {
			diags.AddError("Unknown NFS async setting", "the async flag of "+c.Client.ValueString()+" is not known yet")
			return nil, diags
		}
		tfShares, known := sharesOf(ctx, c, &diags)
		if !known {
			diags.AddError("Unknown NFS shares", "the shares of "+c.Client.ValueString()+" are not known yet")
			return nil, diags
		}
		shares := map[string]string{}
		for id, p := range tfShares {
			if p.IsUnknown() || p.IsNull() {
				diags.AddError("Unknown NFS permission", c.Client.ValueString()+" / "+id)
				return nil, diags
			}
			shares[id] = p.ValueString()
		}
		out = append(out, client.DeclaredClient{Client: c.Client.ValueString(), Async: c.Async.ValueBool(), SharedDrives: shares})
	}
	return out, diags
}

func stateFromNAS(n client.NFSSettings) nfsClientsResourceModel {
	cs := append([]client.NFSConnection(nil), n.Connections...)
	sort.Slice(cs, func(i, j int) bool { return cs[i].Client < cs[j].Client })
	m := nfsClientsResourceModel{
		ID:                 types.StringValue(nfsResourceID),
		Clients:            make([]declaredClientModel, 0, len(cs)),
		AllowClientRemoval: types.SetNull(types.StringType),
	}
	for _, c := range cs {
		shares := map[string]attr.Value{}
		for _, p := range c.SharedDrives {
			shares[p.ID] = types.StringValue(p.Permission)
		}
		m.Clients = append(m.Clients, declaredClientModel{
			Client: types.StringValue(c.Client),
			Async:  types.BoolValue(c.Async),
			Shares: types.MapValueMust(types.StringType, shares),
		})
	}
	return m
}
