package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Sandbox volumes: a persistent disk that outlives the sandbox it is mounted
// in, through platform-api's /api/v1/volumes, and the `volumes` argument of
// create_sandbox that mounts one. Beta, per organization: the API answers 404
// volumes_not_enabled for an organization that does not have them.

const (
	// The API's own bounds, checked here so a plainly wrong call is not sent.
	// The organization's limits (how many volumes, how many GiB in all) are
	// the API's answer.
	volumeDefaultGb   = 10
	volumeMaxGb       = 20
	sandboxMaxVolumes = 4
	volumeMaxPerOrg   = 10
	volumeMaxOrgGb    = 50
	mountPathMaxLen   = 255
)

// volumeRefRe is the shape of a volume name, and of a volume id: both are
// what the `volume` argument takes, and both go into a URL path.
var volumeRefRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// volumeUUIDRe is a UUID in either case: a volume's name may not look like an
// id, so the two can never be confused.
var volumeUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// validVolumeRef checks a volume id or name before it is put in a path.
func validVolumeRef(ref string) error {
	if !volumeRefRe.MatchString(ref) || strings.Trim(ref, ".") == "" {
		return errors.New("volume must be a volume id or name from create_volume or list_volumes")
	}
	return nil
}

func validVolumeName(name string) error {
	if !volumeRefRe.MatchString(name) || strings.Trim(name, ".") == "" || volumeUUIDRe.MatchString(name) {
		return errors.New("name must be 1 to 64 letters, digits, '.', '_' or '-', and not shaped like an id")
	}
	return nil
}

// --- wire shapes ------------------------------------------------------------------------

type platformVolume struct {
	ID               string `json:"id"`
	Region           string `json:"region"`
	Name             string `json:"name"`
	SizeGb           int    `json:"sizeGb"`
	State            string `json:"state"`
	AttachedTo       string `json:"attachedTo"`
	MountPath        string `json:"mountPath"`
	StoredBytes      int64  `json:"storedBytes"`
	UsedBytes        int64  `json:"usedBytes"`
	CreatedAt        string `json:"createdAt"`
	LastAttachedAt   string `json:"lastAttachedAt"`
	LastCheckpointAt string `json:"lastCheckpointAt"`
	LastDetach       string `json:"lastDetach"`
}

type volumeOut struct {
	ID               string `json:"id"`
	Name             string `json:"name,omitempty" jsonschema:"the volume's name; every volume argument takes it in place of the id"`
	State            string `json:"state" jsonschema:"available (free to mount), attached (mounted by a sandbox), detaching (its last sandbox is writing its data to storage) or deleted"`
	Region           string `json:"region,omitempty" jsonschema:"where the volume is kept; only sandboxes in this region can mount it"`
	SizeGb           int    `json:"size_gb" jsonschema:"the volume's size in GiB"`
	AttachedTo       string `json:"attached_to,omitempty" jsonschema:"the id of the sandbox that has it mounted"`
	MountPath        string `json:"mount_path,omitempty" jsonschema:"where that sandbox sees it"`
	StoredBytes      int64  `json:"stored_bytes" jsonschema:"bytes held in storage for the volume"`
	UsedBytes        int64  `json:"used_bytes" jsonschema:"bytes of files on the volume, as of the last time it was stored"`
	CreatedAt        string `json:"created_at,omitempty"`
	LastAttachedAt   string `json:"last_attached_at,omitempty"`
	LastCheckpointAt string `json:"last_checkpoint_at,omitempty" jsonschema:"when the volume's data was last written to storage"`
	LastDetach       string `json:"last_detach,omitempty" jsonschema:"how the last sandbox let go of it: clean (everything was stored), or host_lost (the sandbox's machine was lost; writes after last_checkpoint_at may be missing)"`
}

func toVolumeOut(p platformVolume) volumeOut {
	return volumeOut{ID: p.ID, Name: p.Name, State: p.State, Region: p.Region, SizeGb: p.SizeGb, AttachedTo: p.AttachedTo,
		MountPath: p.MountPath, StoredBytes: p.StoredBytes, UsedBytes: p.UsedBytes, CreatedAt: p.CreatedAt,
		LastAttachedAt: p.LastAttachedAt, LastCheckpointAt: p.LastCheckpointAt, LastDetach: p.LastDetach}
}

// platformSandboxVolume is one mounted volume on a sandbox, as the API
// reports it.
type platformSandboxVolume struct {
	VolumeID  string `json:"volumeId"`
	Name      string `json:"name"`
	MountPath string `json:"mountPath"`
}

type sandboxVolumeOut struct {
	VolumeID  string `json:"volume_id"`
	Name      string `json:"name,omitempty"`
	MountPath string `json:"mount_path"`
}

func toSandboxVolumesOut(vols []platformSandboxVolume) []sandboxVolumeOut {
	if len(vols) == 0 {
		return nil
	}
	out := make([]sandboxVolumeOut, 0, len(vols))
	for _, v := range vols {
		out = append(out, sandboxVolumeOut{VolumeID: v.VolumeID, Name: v.Name, MountPath: v.MountPath})
	}
	return out
}

// sandboxVolumeMount is one entry of create_sandbox's `volumes`.
type sandboxVolumeMount struct {
	Volume    string `json:"volume" jsonschema:"the volume's id or name, from create_volume or list_volumes"`
	MountPath string `json:"mount_path" jsonschema:"the absolute path the sandbox sees the volume at, such as /data"`
}

// sandboxVolumeMounts turns create_sandbox's volumes into the API's list, or
// nil when the caller mounts nothing. Whether the volumes exist, are free and
// may be mounted at those paths is the API's answer.
func sandboxVolumeMounts(vols []sandboxVolumeMount) ([]map[string]string, error) {
	if len(vols) == 0 {
		return nil, nil
	}
	if len(vols) > sandboxMaxVolumes {
		return nil, fmt.Errorf("volumes takes at most %d entries", sandboxMaxVolumes)
	}
	out := make([]map[string]string, 0, len(vols))
	seenVolume, seenPath := map[string]bool{}, map[string]bool{}
	for _, v := range vols {
		if err := validVolumeRef(v.Volume); err != nil {
			return nil, errors.New("volumes: " + err.Error())
		}
		if !strings.HasPrefix(v.MountPath, "/") || len(v.MountPath) > mountPathMaxLen {
			return nil, fmt.Errorf("volumes: mount_path must be an absolute path of at most %d characters, such as /data", mountPathMaxLen)
		}
		if seenVolume[v.Volume] {
			return nil, errors.New("volumes: a volume can be mounted once per sandbox")
		}
		if seenPath[v.MountPath] {
			return nil, errors.New("volumes: each volume needs its own mount_path")
		}
		seenVolume[v.Volume], seenPath[v.MountPath] = true, true
		out = append(out, map[string]string{"volumeId": v.Volume, "mountPath": v.MountPath})
	}
	return out, nil
}

// --- registration -----------------------------------------------------------------------------

// volumeFacts is what every volume description starts from.
var volumeFacts = fmt.Sprintf("A volume is a persistent disk that outlives its sandbox: a later sandbox in the same region can mount it and find the files. "+
	"One sandbox at a time can mount a volume. Its data is written to storage when the sandbox is paused or deleted, and every 5 minutes while the sandbox runs. "+
	"An organization can have up to %d volumes and %d GiB in all; a sandbox can mount up to %d. Volumes are in beta and are turned on per organization.",
	volumeMaxPerOrg, volumeMaxOrgGb, sandboxMaxVolumes)

// createSandboxVolumesNote is the part of create_sandbox's description about
// its volumes argument.
var createSandboxVolumesNote = fmt.Sprintf("`volumes` mounts up to %d persistent volumes (create_volume, list_volumes), each at its own `mount_path`: files written there are kept after the sandbox is deleted. "+
	"The sandbox runs in its volumes' region, and a volume another sandbox has mounted is refused. ", sandboxMaxVolumes)

func registerSandboxVolumeTools(s *mcp.Server, c *Client, add func(name, title, desc string, readOnly, destructive, openWorld bool) *mcp.Tool) {
	mcp.AddTool(s, add("create_volume", "Create a sandbox volume",
		fmt.Sprintf("Create an empty volume for sandboxes to mount (create_sandbox with `volumes`). "+volumeFacts+" "+
			"`name` is how to refer to it later. `size_gb` is its size in GiB (default %d, at most %d). "+
			"`region` is where it is kept (list_sandbox_regions; default the organization's default region): only sandboxes in that region can mount it. "+
			"Typical use: keep a checkout, a package cache or build output on a volume and mount it in each new sandbox.",
			volumeDefaultGb, volumeMaxGb),
		false, false, false), guarded(c, "create_volume", createVolume(c)))
	mcp.AddTool(s, add("list_volumes", "List sandbox volumes",
		"List the organization's volumes in every region: id, name, size, state, which sandbox has each one mounted and where, and when its data was last stored, with the total size and the organization's volume limits.",
		true, false, false), guarded(c, "list_volumes", listVolumes(c)))
	mcp.AddTool(s, add("get_volume", "Get a sandbox volume",
		"Read one volume by id or name: size, region, state (available, attached, detaching or deleted), the sandbox that has it mounted, and when its data was last stored.",
		true, false, false), guarded(c, "get_volume", getVolume(c)))
	mcp.AddTool(s, add("delete_volume", "Delete a sandbox volume",
		"Delete a volume and every file on it. This cannot be undone. A volume a sandbox has mounted is refused: delete or pause that sandbox first (get_volume shows which one in attached_to).",
		false, true, false), guarded(c, "delete_volume", deleteVolume(c)))
}

// --- handlers ---------------------------------------------------------------------------------

type createVolumeInput struct {
	Name   string `json:"name" jsonschema:"the volume's name: 1 to 64 letters, digits, '.', '_' or '-'; unique in its region"`
	SizeGb int    `json:"size_gb,omitempty" jsonschema:"the volume's size in GiB (default 10, at most 20)"`
	Region string `json:"region,omitempty" jsonschema:"where the volume is kept, a name from list_sandbox_regions such as us-west-2 (default the organization's default region); only sandboxes in this region can mount it"`
}

func createVolume(c *Client) mcp.ToolHandlerFor[createVolumeInput, volumeOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in createVolumeInput) (*mcp.CallToolResult, volumeOut, error) {
		if err := validVolumeName(in.Name); err != nil {
			return nil, volumeOut{}, err
		}
		if in.SizeGb < 0 || in.SizeGb > volumeMaxGb {
			return nil, volumeOut{}, fmt.Errorf("size_gb must be 1 to %d (leave it out for the default, %d)", volumeMaxGb, volumeDefaultGb)
		}
		if in.Region != "" && !sandboxRegionRe.MatchString(in.Region) {
			return nil, volumeOut{}, errors.New("region must be a region name from list_sandbox_regions, such as us-west-2")
		}
		body := map[string]any{"name": in.Name}
		// Sent only when the caller chose: absent, the API's defaults apply.
		if in.SizeGb > 0 {
			body["sizeGb"] = in.SizeGb
		}
		if in.Region != "" {
			body["region"] = in.Region
		}
		var p platformVolume
		if _, err := c.sandboxCall(ctx, http.MethodPost, "/api/v1/volumes", nil, body, &p); err != nil {
			return nil, volumeOut{}, err
		}
		return nil, toVolumeOut(p), nil
	}
}

type listVolumesInput struct{}

type volumeLimitsOut struct {
	MaxVolumes        int     `json:"max_volumes,omitempty" jsonschema:"the most volumes the organization can have"`
	MaxTotalGb        int     `json:"max_total_gb,omitempty" jsonschema:"the most GiB its volumes can add up to"`
	MaxVolumeGb       int     `json:"max_volume_gb,omitempty" jsonschema:"the largest one volume can be"`
	DefaultVolumeGb   int     `json:"default_volume_gb,omitempty"`
	MaxPerSandbox     int     `json:"max_per_sandbox,omitempty" jsonschema:"the most volumes one sandbox can mount"`
	CheckpointSeconds int     `json:"checkpoint_seconds,omitempty" jsonschema:"how often a running sandbox's volume data is written to storage"`
	GBHoursThisMonth  float64 `json:"gb_hours_this_month,omitempty" jsonschema:"volume storage this calendar month (UTC), in GB-hours"`
}

type listVolumesOutput struct {
	Volumes            []volumeOut      `json:"volumes"`
	TotalGb            int              `json:"total_gb" jsonschema:"the size of the organization's volumes added up, in GiB"`
	Limits             *volumeLimitsOut `json:"limits,omitempty"`
	UnavailableRegions []string         `json:"unavailable_regions,omitempty" jsonschema:"regions that did not answer; their volumes are missing from the list"`
}

func listVolumes(c *Client) mcp.ToolHandlerFor[listVolumesInput, listVolumesOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, _ listVolumesInput) (*mcp.CallToolResult, listVolumesOutput, error) {
		var p struct {
			Volumes []platformVolume `json:"volumes"`
			TotalGb int              `json:"totalGb"`
			Limits  *struct {
				MaxVolumes        int     `json:"maxVolumes"`
				MaxTotalGb        int     `json:"maxTotalGb"`
				MaxVolumeGb       int     `json:"maxVolumeGb"`
				DefaultVolumeGb   int     `json:"defaultVolumeGb"`
				MaxPerSandbox     int     `json:"maxPerSandbox"`
				CheckpointSeconds int     `json:"checkpointSeconds"`
				GBHoursThisMonth  float64 `json:"gbHoursThisMonth"`
			} `json:"limits"`
			UnavailableRegions []string `json:"unavailableRegions"`
		}
		if _, err := c.sandboxCall(ctx, http.MethodGet, "/api/v1/volumes", nil, nil, &p); err != nil {
			return nil, listVolumesOutput{}, err
		}
		out := listVolumesOutput{Volumes: make([]volumeOut, 0, len(p.Volumes)), TotalGb: p.TotalGb,
			UnavailableRegions: p.UnavailableRegions}
		for _, v := range p.Volumes {
			out.Volumes = append(out.Volumes, toVolumeOut(v))
		}
		if l := p.Limits; l != nil {
			out.Limits = &volumeLimitsOut{MaxVolumes: l.MaxVolumes, MaxTotalGb: l.MaxTotalGb, MaxVolumeGb: l.MaxVolumeGb,
				DefaultVolumeGb: l.DefaultVolumeGb, MaxPerSandbox: l.MaxPerSandbox, CheckpointSeconds: l.CheckpointSeconds,
				GBHoursThisMonth: l.GBHoursThisMonth}
		}
		return nil, out, nil
	}
}

type volumeRefInput struct {
	Volume string `json:"volume" jsonschema:"the volume's id or name, from create_volume or list_volumes"`
}

func volumeAction(c *Client, method string) mcp.ToolHandlerFor[volumeRefInput, volumeOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in volumeRefInput) (*mcp.CallToolResult, volumeOut, error) {
		if err := validVolumeRef(in.Volume); err != nil {
			return nil, volumeOut{}, err
		}
		var p platformVolume
		if _, err := c.sandboxCall(ctx, method, "/api/v1/volumes/"+in.Volume, nil, nil, &p); err != nil {
			return nil, volumeOut{}, err
		}
		return nil, toVolumeOut(p), nil
	}
}

func getVolume(c *Client) mcp.ToolHandlerFor[volumeRefInput, volumeOut] {
	return volumeAction(c, http.MethodGet)
}

func deleteVolume(c *Client) mcp.ToolHandlerFor[volumeRefInput, volumeOut] {
	return volumeAction(c, http.MethodDelete)
}
