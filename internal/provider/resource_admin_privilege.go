package provider

import (
	"context"
	"fmt"
	"strconv"

	"terraform-provider-clearpass/internal/client"

	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Ensure provider-defined types implement framework interfaces.
var _ resource.Resource = &adminPrivilegeResource{}
var _ resource.ResourceWithConfigure = &adminPrivilegeResource{}
var _ resource.ResourceWithImportState = &adminPrivilegeResource{}

// adminPrivilegeResource defines the resource implementation.
type adminPrivilegeResource struct {
	client client.ClientInterface
}

// adminPrivilegeResourceModel defines the HCL data model for the resource.
type adminPrivilegeResourceModel struct {
	ID                   types.Int64  `tfsdk:"id"`
	Name                 types.String `tfsdk:"name"`
	Description          types.String `tfsdk:"description"`
	AccessType           types.String `tfsdk:"access_type"`
	CppmPrivileges       types.Map    `tfsdk:"cppm_privileges"`
	InsightPrivileges    types.Map    `tfsdk:"insight_privileges"`
	AllowPasswords       types.Bool   `tfsdk:"allow_passwords"`
	AllowSecurityConfigs types.Bool   `tfsdk:"allow_security_configs"`
}

// NewAdminPrivilegeResource is a factory function for the adminPrivilegeResource.
func NewAdminPrivilegeResource() resource.Resource {
	return &adminPrivilegeResource{}
}

// Metadata returns the resource type name.
func (r *adminPrivilegeResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_admin_privilege"
}

// Schema defines the HCL attributes for the resource.
func (r *adminPrivilegeResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages ClearPass administrative privileges. Admin privileges define access levels to various ClearPass Policy Manager (CPPM) and Insight modules.",
		MarkdownDescription: "Manages ClearPass administrative privileges. Admin privileges define access levels to various ClearPass Policy Manager (CPPM) and Insight modules. " +
			"They control whether administrators have Read (`R`), Read/Write (`RW`), or Read/Write/Delete (`RWD`) permissions for configuration, monitoring, administration, and dashboard modules.",

		Attributes: map[string]schema.Attribute{
			"id": schema.Int64Attribute{
				Description:         "Numeric ID of the admin privilege assigned by ClearPass. Used as the Terraform resource ID.",
				MarkdownDescription: "Numeric ID of the admin privilege assigned by ClearPass. Used as the Terraform resource ID.",
				Computed:            true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Description:         "Unique name of the admin privilege.",
				MarkdownDescription: "Unique name of the admin privilege (e.g., `Super Administrator`, `Network Administrator`, `Help Desk`).",
				Required:            true,
			},
			"description": schema.StringAttribute{
				Description:         "Description of the admin privilege.",
				MarkdownDescription: "Human-readable description explaining the admin privilege's purpose and intended use.",
				Optional:            true,
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"access_type": schema.StringAttribute{
				Description:         "Property to decide the access type of the user (UI, API, FULL).",
				MarkdownDescription: "Access type allowed for users assigned this privilege. Valid values are `UI` (web interface only), `API` (REST API only), or `FULL` (both UI and API access). Defaults to `FULL` in ClearPass.",
				Optional:            true,
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf("UI", "API", "FULL"),
				},
			},
			"cppm_privileges": schema.MapAttribute{
				Description: "Privilege list for ClearPass Policy Manager tasks and permission levels (R, RW, RWD).",
				MarkdownDescription: "Map of ClearPass Policy Manager task/module IDs to permission levels. Valid permission levels are `R` (Read), `RW` (Read/Write), or `RWD` (Read/Write/Delete).\n\n" +
					"Common top-level module task IDs include:\n" +
					"- `adm`: Administration (includes sub-tasks such as `adm.accts`, `adm.cm.*` for certificates, `adm.di.*` for diagnostics, `adm.mg.*` for server manager, `adm.po.*` for policy manager admin, `adm.su.*` for support, `adm.us.*` for admin users/privileges, `adm.xs.*` for external servers)\n" +
					"- `con`: Configuration (includes sub-tasks such as `con.au.*` for auth methods/sources, `con.en.*` for enforcement profiles/policies, `con.id.*` for identity/users/roles, `con.nw.*` for network devices/groups, `con.ps`, `con.pv.*`, `con.se` for services, `con.sh`)\n" +
					"- `mon`: Monitoring (includes sub-tasks such as `mon.av` for audit viewer, `mon.bl` for blacklist, `mon.df`, `mon.ev` for event viewer, `mon.li.*` for live monitoring/Access Tracker, `mon.nw.*` for network discovery)\n" +
					"- `dnd`: Dashboard",
				Required:    true,
				ElementType: types.StringType,
				Validators: []validator.Map{
					mapvalidator.ValueStringsAre(
						stringvalidator.OneOf("R", "RW", "RWD"),
					),
				},
			},
			"insight_privileges": schema.MapAttribute{
				Description: "Privilege list for ClearPass Insight modules and permission levels (R, RW, RWD).",
				MarkdownDescription: "Map of ClearPass Insight module names to permission levels. Valid permission levels are `R` (Read), `RW` (Read/Write), or `RWD` (Read/Write/Delete).\n\n" +
					"Valid Insight module keys are:\n" +
					"- `insight_administration`: Insight system and server administration\n" +
					"- `insight_alerts`: Real-time alert monitoring and thresholds\n" +
					"- `insight_dashboard`: Graphical dashboards and widgets\n" +
					"- `insight_inventory`: Device profiling and network inventory\n" +
					"- `insight_reports`: Scheduled and on-demand report generation",
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.Map{
					mapvalidator.ValueStringsAre(
						stringvalidator.OneOf("R", "RW", "RWD"),
					),
				},
			},
			"allow_passwords": schema.BoolAttribute{
				Description:         "If selected, all passwords may be displayed in the response.",
				MarkdownDescription: "Whether passwords may be displayed in ClearPass API and UI responses for users with this privilege. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"allow_security_configs": schema.BoolAttribute{
				Description:         "If selected, Admin user will have access to security configuration.",
				MarkdownDescription: "Whether admin users assigned this privilege have access to security configuration settings. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

// Configure passes the API client to the resource.
func (r *adminPrivilegeResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	client, ok := req.ProviderData.(client.ClientInterface)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected client.ClientInterface, got: %T. Please report this issue to the provider developer.", req.ProviderData),
		)
		return
	}
	r.client = client
}

// Create is called when the resource is created.
func (r *adminPrivilegeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan adminPrivilegeResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	apiPayload := &client.AdminPrivilegeCreate{
		Name: plan.Name.ValueString(),
	}

	if !plan.Description.IsNull() {
		apiPayload.Description = plan.Description.ValueString()
	}
	if !plan.AccessType.IsNull() {
		apiPayload.AccessType = plan.AccessType.ValueString()
	}

	if !plan.CppmPrivileges.IsNull() {
		cppm := make(map[string]string)
		diag := plan.CppmPrivileges.ElementsAs(ctx, &cppm, false)
		resp.Diagnostics.Append(diag...)
		if resp.Diagnostics.HasError() {
			return
		}
		apiPayload.CppmPrivileges = cppm
	}

	if !plan.InsightPrivileges.IsNull() {
		insight := make(map[string]string)
		diag := plan.InsightPrivileges.ElementsAs(ctx, &insight, false)
		resp.Diagnostics.Append(diag...)
		if resp.Diagnostics.HasError() {
			return
		}
		apiPayload.InsightPrivileges = insight
	}

	if !plan.AllowPasswords.IsNull() {
		val := plan.AllowPasswords.ValueBool()
		apiPayload.AllowPasswords = &val
	}

	if !plan.AllowSecurityConfigs.IsNull() {
		val := plan.AllowSecurityConfigs.ValueBool()
		apiPayload.AllowSecurityConfigs = &val
	}

	created, err := r.client.CreateAdminPrivilege(ctx, apiPayload)
	if err != nil {
		resp.Diagnostics.AddError("ClearPass API Error", fmt.Sprintf("Failed to create admin privilege: %s", err))
		return
	}

	// Save API response back to state
	plan.ID = types.Int64Value(int64(created.ID))
	plan.Name = types.StringValue(created.Name)
	plan.Description = types.StringValue(created.Description)
	plan.AccessType = types.StringValue(created.AccessType)
	plan.AllowPasswords = types.BoolValue(created.AllowPasswords)
	plan.AllowSecurityConfigs = types.BoolValue(created.AllowSecurityConfigs)

	if len(created.CppmPrivileges) > 0 {
		cppm, diag := types.MapValueFrom(ctx, types.StringType, created.CppmPrivileges)
		resp.Diagnostics.Append(diag...)
		if resp.Diagnostics.HasError() {
			return
		}
		plan.CppmPrivileges = cppm
	} else {
		plan.CppmPrivileges = types.MapNull(types.StringType)
	}

	if len(created.InsightPrivileges) > 0 {
		insight, diag := types.MapValueFrom(ctx, types.StringType, created.InsightPrivileges)
		resp.Diagnostics.Append(diag...)
		if resp.Diagnostics.HasError() {
			return
		}
		plan.InsightPrivileges = insight
	} else {
		plan.InsightPrivileges = types.MapNull(types.StringType)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read is called to refresh the resource state.
func (r *adminPrivilegeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state adminPrivilegeResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	numericID := state.ID.ValueInt64()
	privilege, err := r.client.GetAdminPrivilege(ctx, int(numericID))
	if err != nil {
		resp.Diagnostics.AddError("ClearPass API Error", fmt.Sprintf("Failed to read admin privilege: %s", err))
		return
	}

	if privilege == nil {
		resp.Diagnostics.AddWarning("Resource Not Found", "Admin privilege not found, removing from state.")
		resp.State.RemoveResource(ctx)
		return
	}

	// Refresh state with data from API
	state.ID = types.Int64Value(int64(privilege.ID))
	state.Name = types.StringValue(privilege.Name)
	state.Description = types.StringValue(privilege.Description)
	state.AccessType = types.StringValue(privilege.AccessType)
	state.AllowPasswords = types.BoolValue(privilege.AllowPasswords)
	state.AllowSecurityConfigs = types.BoolValue(privilege.AllowSecurityConfigs)

	if len(privilege.CppmPrivileges) > 0 {
		cppm, diag := types.MapValueFrom(ctx, types.StringType, privilege.CppmPrivileges)
		resp.Diagnostics.Append(diag...)
		if resp.Diagnostics.HasError() {
			return
		}
		state.CppmPrivileges = cppm
	} else {
		state.CppmPrivileges = types.MapNull(types.StringType)
	}

	if len(privilege.InsightPrivileges) > 0 {
		insight, diag := types.MapValueFrom(ctx, types.StringType, privilege.InsightPrivileges)
		resp.Diagnostics.Append(diag...)
		if resp.Diagnostics.HasError() {
			return
		}
		state.InsightPrivileges = insight
	} else {
		state.InsightPrivileges = types.MapNull(types.StringType)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update is called when the resource is updated.
func (r *adminPrivilegeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan adminPrivilegeResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	apiPayload := &client.AdminPrivilegeUpdate{}

	if !plan.Name.IsNull() && !plan.Name.IsUnknown() {
		apiPayload.Name = plan.Name.ValueString()
	}
	if !plan.Description.IsNull() && !plan.Description.IsUnknown() {
		apiPayload.Description = plan.Description.ValueString()
	}
	if !plan.AccessType.IsNull() && !plan.AccessType.IsUnknown() {
		apiPayload.AccessType = plan.AccessType.ValueString()
	}

	if !plan.CppmPrivileges.IsNull() && !plan.CppmPrivileges.IsUnknown() {
		cppm := make(map[string]string)
		diag := plan.CppmPrivileges.ElementsAs(ctx, &cppm, false)
		resp.Diagnostics.Append(diag...)
		if resp.Diagnostics.HasError() {
			return
		}
		apiPayload.CppmPrivileges = cppm
	}

	if !plan.InsightPrivileges.IsNull() && !plan.InsightPrivileges.IsUnknown() {
		insight := make(map[string]string)
		diag := plan.InsightPrivileges.ElementsAs(ctx, &insight, false)
		resp.Diagnostics.Append(diag...)
		if resp.Diagnostics.HasError() {
			return
		}
		apiPayload.InsightPrivileges = insight
	}

	if !plan.AllowPasswords.IsNull() && !plan.AllowPasswords.IsUnknown() {
		val := plan.AllowPasswords.ValueBool()
		apiPayload.AllowPasswords = &val
	}

	if !plan.AllowSecurityConfigs.IsNull() && !plan.AllowSecurityConfigs.IsUnknown() {
		val := plan.AllowSecurityConfigs.ValueBool()
		apiPayload.AllowSecurityConfigs = &val
	}

	numericID := plan.ID.ValueInt64()
	updated, err := r.client.UpdateAdminPrivilege(ctx, int(numericID), apiPayload)
	if err != nil {
		resp.Diagnostics.AddError("ClearPass API Error", fmt.Sprintf("Failed to update admin privilege: %s", err))
		return
	}

	// Save updated data to state
	plan.ID = types.Int64Value(int64(updated.ID))
	plan.Name = types.StringValue(updated.Name)
	plan.Description = types.StringValue(updated.Description)
	plan.AccessType = types.StringValue(updated.AccessType)
	plan.AllowPasswords = types.BoolValue(updated.AllowPasswords)
	plan.AllowSecurityConfigs = types.BoolValue(updated.AllowSecurityConfigs)

	if len(updated.CppmPrivileges) > 0 {
		cppm, diag := types.MapValueFrom(ctx, types.StringType, updated.CppmPrivileges)
		resp.Diagnostics.Append(diag...)
		if resp.Diagnostics.HasError() {
			return
		}
		plan.CppmPrivileges = cppm
	} else {
		plan.CppmPrivileges = types.MapNull(types.StringType)
	}

	if len(updated.InsightPrivileges) > 0 {
		insight, diag := types.MapValueFrom(ctx, types.StringType, updated.InsightPrivileges)
		resp.Diagnostics.Append(diag...)
		if resp.Diagnostics.HasError() {
			return
		}
		plan.InsightPrivileges = insight
	} else {
		plan.InsightPrivileges = types.MapNull(types.StringType)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete is called when the resource is destroyed.
func (r *adminPrivilegeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state adminPrivilegeResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	numericID := state.ID.ValueInt64()
	err := r.client.DeleteAdminPrivilege(ctx, int(numericID))
	if err != nil {
		resp.Diagnostics.AddError("ClearPass API Error", fmt.Sprintf("Failed to delete admin privilege with ID %d: %s", numericID, err))
		return
	}
}

// ImportState is called to import an existing resource.
func (r *adminPrivilegeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	numericID, err := strconv.ParseInt(req.ID, 10, 64)
	if err != nil {
		resp.Diagnostics.AddError(
			"Invalid Import ID",
			fmt.Sprintf("Expected a numeric ID for import, got %q. Error: %s", req.ID, err.Error()),
		)
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(
		ctx,
		path.Root("id"),
		numericID,
	)...)
}
