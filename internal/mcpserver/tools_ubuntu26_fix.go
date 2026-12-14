package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// open_ubuntu_26_fix_pr: the fixes from check_ubuntu_26_readiness as one
// pull request in one repository, over platform-api
// POST /api/v1/runners/ubuntu-26-readiness/fix-pr.
//
// Two calls, never one: without confirm it returns the diff and a
// fingerprint and writes nothing; only confirm=true with that fingerprint
// opens the pull request (branch buildpulse/ubuntu-26-04, opened by the
// BuildPulse GitHub App, never a commit to the base branch). It writes to a
// customer repository, so it is listed only where the operator switched it on
// (Options.Ubuntu26FixTool).

func registerUbuntu26FixTool(s *mcp.Server, c *Client) {
	mcp.AddTool(s, &mcp.Tool{
		Name:  "open_ubuntu_26_fix_pr",
		Title: "Open a pull request that prepares a repository for Ubuntu 26.04",
		Description: "Prepares one repository's GitHub Actions jobs for bp-ubuntu-latest-* moving to Ubuntu 26.04 (2027-01-12) as ONE pull request, opened by the BuildPulse GitHub App from the branch buildpulse/ubuntu-26-04 (never a commit to the base branch). " +
			"ALWAYS call it first WITHOUT confirm: that returns the diff (`diffs`), what happens to each job (`jobs`, `options`), what it will not change (`by_hand`), whether the GitHub App may change workflow files there (`permission`) and a `fingerprint`, and writes nothing. " +
			"Show the diff to the user. Only when they approve, call again with the same arguments plus confirm=true and that fingerprint; it opens the pull request only if the plan is unchanged and returns `pr_url`. " +
			"Per job (`jobs`: [{path, job_id, action}], path and job_id \"*\" set every job not named): try-26 (default where it can fix everything red: adds setup-python/node/java with the 24.04 version before the first step that needs it, renames apt packages 26.04 lacks, and runs the job on bp-ubuntu-26-* in the pull request so its checks prove it), fix (same, keeps the latest label), keep-24 (pins bp-ubuntu-24-*), skip. " +
			"If permission.granted is false, an owner must approve the App's workflows permission at permission.settings_url first. For users in multiple organizations, pass `organization_id`.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			OpenWorldHint:   closedWorld(),
			DestructiveHint: nonDestructive(),
			Title:           "Open a pull request that prepares a repository for Ubuntu 26.04",
		},
	}, guarded(c, "open_ubuntu_26_fix_pr", openUbuntu26FixPR(c)))
}

type ubuntu26FixJobIn struct {
	Path   string `json:"path" jsonschema:"workflow file, e.g. .github/workflows/ci.yml, or * for every job not named"`
	JobID  string `json:"job_id" jsonschema:"the job's id in the workflow (the key under jobs:), or *"`
	Action string `json:"action" jsonschema:"try-26 | fix | keep-24 | skip"`
}

type ubuntu26FixInput struct {
	Repository     string             `json:"repository" jsonschema:"owner/name"`
	Ref            string             `json:"ref,omitempty" jsonschema:"base branch; default the repository's default branch"`
	Jobs           []ubuntu26FixJobIn `json:"jobs,omitempty" jsonschema:"what to do per job; jobs not named get the suggested action"`
	Confirm        bool               `json:"confirm,omitempty" jsonschema:"false (default): preview only, nothing written. true: open the pull request; needs fingerprint"`
	Fingerprint    string             `json:"fingerprint,omitempty" jsonschema:"from the preview the user approved; required with confirm"`
	OrganizationID string             `json:"organization_id,omitempty" jsonschema:"organization UUID (the id field from list_my_organizations). Required for multi-tenant users; ignored for single-org tokens."`
}

type ubuntu26FixFile struct {
	Path string `json:"path"`
	Diff string `json:"diff" jsonschema:"unified diff"`
}

type ubuntu26FixJob struct {
	Path    string   `json:"path"`
	JobID   string   `json:"job_id"`
	JobName string   `json:"job_name"`
	Action  string   `json:"action"`
	Changes []string `json:"changes"`
}

type ubuntu26FixOption struct {
	Path          string `json:"path"`
	JobID         string `json:"job_id"`
	JobName       string `json:"job_name"`
	Severity      string `json:"severity"`
	Action        string `json:"action"`
	DefaultAction string `json:"default_action"`
}

type ubuntu26ByHand struct {
	Path    string `json:"path"`
	JobName string `json:"job_name"`
	Line    int    `json:"line"`
	What    string `json:"what"`
	Fix     string `json:"fix"`
}

type ubuntu26Permission struct {
	Granted     bool   `json:"granted"`
	SettingsURL string `json:"settings_url"`
}

type ubuntu26FixOutput struct {
	Opened      bool                `json:"opened" jsonschema:"false: a preview, nothing written"`
	Repository  string              `json:"repository,omitempty"`
	Base        string              `json:"base,omitempty"`
	Fingerprint string              `json:"fingerprint,omitempty" jsonschema:"pass with confirm=true to open exactly this"`
	Diffs       []ubuntu26FixFile   `json:"diffs,omitempty"`
	Jobs        []ubuntu26FixJob    `json:"jobs,omitempty" jsonschema:"the jobs the pull request changes and how"`
	Options     []ubuntu26FixOption `json:"options,omitempty" jsonschema:"every job on a bp-ubuntu-latest label with its action"`
	ByHand      []ubuntu26ByHand    `json:"by_hand,omitempty" jsonschema:"findings the pull request does not change; listed in its body"`
	Permission  *ubuntu26Permission `json:"permission,omitempty"`
	PRURL       string              `json:"pr_url,omitempty"`
	PRNumber    int                 `json:"pr_number,omitempty"`
	Branch      string              `json:"branch,omitempty"`
	AlreadyOpen bool                `json:"already_open,omitempty"`
	WebURL      string              `json:"web_url"`
}

type platformUbuntu26Fix struct {
	Opened      bool              `json:"opened"`
	Repository  string            `json:"repository"`
	Base        string            `json:"base"`
	Fingerprint string            `json:"fingerprint"`
	Diffs       []ubuntu26FixFile `json:"diffs"`
	Jobs        []struct {
		Path    string   `json:"path"`
		JobID   string   `json:"jobId"`
		JobName string   `json:"jobName"`
		Action  string   `json:"action"`
		Changes []string `json:"changes"`
	} `json:"jobs"`
	Options []struct {
		Path          string `json:"path"`
		JobID         string `json:"jobId"`
		JobName       string `json:"jobName"`
		Severity      string `json:"severity"`
		Action        string `json:"action"`
		DefaultAction string `json:"defaultAction"`
	} `json:"options"`
	ByHand []struct {
		Path    string `json:"path"`
		JobName string `json:"jobName"`
		Line    int    `json:"line"`
		What    string `json:"what"`
		Fix     string `json:"fix"`
	} `json:"byHand"`
	Permission *struct {
		Granted     bool   `json:"granted"`
		SettingsURL string `json:"settingsUrl"`
	} `json:"permission"`
	PRURL       string `json:"prUrl"`
	PRNumber    int    `json:"prNumber"`
	Branch      string `json:"branch"`
	AlreadyOpen bool   `json:"alreadyOpen"`
	WebURL      string `json:"web_url"`
}

func openUbuntu26FixPR(c *Client) mcp.ToolHandlerFor[ubuntu26FixInput, ubuntu26FixOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ubuntu26FixInput) (*mcp.CallToolResult, ubuntu26FixOutput, error) {
		repo := strings.TrimSpace(in.Repository)
		if strings.Count(repo, "/") != 1 {
			return nil, ubuntu26FixOutput{}, fmt.Errorf("repository must be owner/name, e.g. acme/api")
		}
		if in.Confirm && strings.TrimSpace(in.Fingerprint) == "" {
			return nil, ubuntu26FixOutput{}, fmt.Errorf("confirm=true needs the fingerprint from a preview: call once without confirm, show the diff, then confirm")
		}
		orgID, err := resolveOrgID(ctx, c, in.OrganizationID)
		if err != nil {
			return nil, ubuntu26FixOutput{}, err
		}
		params := url.Values{}
		addOrgParam(params, orgID)
		jobs := make([]map[string]string, 0, len(in.Jobs))
		for _, j := range in.Jobs {
			jobs = append(jobs, map[string]string{"path": j.Path, "jobId": j.JobID, "action": j.Action})
		}
		body := map[string]any{"repository": repo, "ref": strings.TrimSpace(in.Ref), "jobs": jobs, "confirm": in.Confirm, "fingerprint": strings.TrimSpace(in.Fingerprint)}
		var r platformUbuntu26Fix
		if err := c.postJSON(ctx, "/api/v1/runners/ubuntu-26-readiness/fix-pr", params, body, &r); err != nil {
			return nil, ubuntu26FixOutput{}, err
		}
		out := ubuntu26FixOutput{
			Opened: r.Opened, Repository: r.Repository, Base: r.Base, Fingerprint: r.Fingerprint, Diffs: r.Diffs,
			PRURL: r.PRURL, PRNumber: r.PRNumber, Branch: r.Branch, AlreadyOpen: r.AlreadyOpen, WebURL: r.WebURL,
		}
		for _, j := range r.Jobs {
			out.Jobs = append(out.Jobs, ubuntu26FixJob{Path: j.Path, JobID: j.JobID, JobName: j.JobName, Action: j.Action, Changes: j.Changes})
		}
		for _, o := range r.Options {
			out.Options = append(out.Options, ubuntu26FixOption(o))
		}
		for _, b := range r.ByHand {
			out.ByHand = append(out.ByHand, ubuntu26ByHand(b))
		}
		if r.Permission != nil {
			out.Permission = &ubuntu26Permission{Granted: r.Permission.Granted, SettingsURL: r.Permission.SettingsURL}
		}
		return nil, out, nil
	}
}

// postJSON POSTs a JSON body to platform-api. A refusal comes back as an error
// carrying platform-api's code, message and (for a missing GitHub App
// permission) settings URL, so an agent can relay it.
func (c *Client) postJSON(ctx context.Context, path string, params url.Values, in, out any) error {
	full, err := c.resolveAPIURL(path, params)
	if err != nil {
		return err
	}
	if c.authRejected() {
		return errTokenRejected
	}
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, full, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "token "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent())
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("platform API request failed: %w", err)
	}
	defer resp.Body.Close()
	c.noteAuth(resp.StatusCode)
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return errTokenRejected
	case resp.StatusCode == http.StatusForbidden:
		if pe := parsePlanRequired(body); pe != nil {
			return pe
		}
	}
	if resp.StatusCode >= 400 {
		var refusal struct {
			Error       string `json:"error"`
			Message     string `json:"message"`
			SettingsURL string `json:"settingsUrl"`
		}
		if json.Unmarshal(body, &refusal) == nil && refusal.Error != "" {
			msg := fmt.Sprintf("%s (%d): %s", refusal.Error, resp.StatusCode, refusal.Message)
			if refusal.SettingsURL != "" {
				msg += " Approve it at " + refusal.SettingsURL
			}
			return fmt.Errorf("%s", msg)
		}
		return fmt.Errorf("platform API returned %d: %s", resp.StatusCode, truncate(body, 200))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode JSON: %w", err)
	}
	return nil
}
