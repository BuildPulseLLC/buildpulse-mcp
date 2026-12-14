package mcpserver

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// check_ubuntu_26_readiness: a typed view over platform-api's
// GET /api/v1/runners/ubuntu-26-readiness. On 2027-01-12 the
// bp-ubuntu-latest-* runner labels move from Ubuntu 24.04 to 26.04; this
// tells an agent which of the organization's GitHub Actions jobs move and
// what in each is likely to break, with a one-line fix per finding.
// Organization-scoped and read-only, like the other runner tools: nothing is
// written to any repository.

func registerUbuntu26Tool(s *mcp.Server, c *Client) {
	mcp.AddTool(s, &mcp.Tool{
		Name:  "check_ubuntu_26_readiness",
		Title: "Check workflows for the Ubuntu 26.04 move",
		Description: "On 2027-01-12 the BuildPulse runner labels bp-ubuntu-latest-* move from Ubuntu 24.04 to 26.04. " +
			"This reads the organization's GitHub Actions workflow files (through the BuildPulse GitHub App, default branches of the 50 most recently pushed repositories) " +
			"and returns every job on a bp-ubuntu-latest-* label with a `severity`: red (will likely fail), yellow (likely fine, but something it uses changes) or green (nothing found). " +
			"Each finding has the file `line`, `what` changes, `why` it matters and a one-line `fix` (pin a version with a setup action, rename an apt package, or pin the job to bp-ubuntu-24-*). " +
			"It flags Python/Node.js/Java used without a setup action (3.12 to 3.14, 22 to 24, 21 to 25), apt packages 26.04 does not have, commands removed from the image (apt-key, the gold linker, versioned compilers), " +
			"GCC/Clang/CMake/PostgreSQL client major changes, and PPAs or apt sources fixed to 24.04. " +
			"`pinned` lists jobs already on bp-ubuntu-24-* or bp-ubuntu-26-* (unaffected); jobs on GitHub-hosted or other runners are left out. " +
			"Static analysis cannot see scripts or Makefiles a step calls: relay `limits` and `try_it` (run the workflow once on a branch with bp-ubuntu-26-*). " +
			"Pass `repository` (owner/name) and optionally `ref` (a branch) to re-check one repository, for example after fixing it on a branch. Read-only. For users in multiple organizations, pass `organization_id`.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			OpenWorldHint:   closedWorld(),
			DestructiveHint: nonDestructive(),
			Title:           "Check workflows for the Ubuntu 26.04 move",
		},
	}, guarded(c, "check_ubuntu_26_readiness", checkUbuntu26Readiness(c)))
}

type ubuntu26Input struct {
	Repository     string `json:"repository,omitempty" jsonschema:"one repository as owner/name; default: the organization's repositories (up to 50, most recently pushed)"`
	Ref            string `json:"ref,omitempty" jsonschema:"branch, tag or commit of repository; default its default branch. Needs repository."`
	OrganizationID string `json:"organization_id,omitempty" jsonschema:"organization UUID (the id field from list_my_organizations). Required for multi-tenant users; ignored for single-org tokens."`
}

type ubuntu26Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity" jsonschema:"red | yellow"`
	Line     int    `json:"line" jsonschema:"1-based line in the workflow file"`
	Subject  string `json:"subject" jsonschema:"the command, package or value the finding is about"`
	What     string `json:"what"`
	Why      string `json:"why"`
	Fix      string `json:"fix"`
}

type ubuntu26Job struct {
	Repo     string            `json:"repo"`
	Path     string            `json:"path"`
	JobID    string            `json:"job_id"`
	JobName  string            `json:"job_name"`
	Line     int               `json:"line" jsonschema:"line of the job's runs-on"`
	Labels   []string          `json:"labels"`
	Severity string            `json:"severity" jsonschema:"red | yellow | green"`
	Findings []ubuntu26Finding `json:"findings"`
	Note     string            `json:"note,omitempty"`
	URL      string            `json:"url,omitempty" jsonschema:"the runs-on line on GitHub"`
}

type ubuntu26Pinned struct {
	Repo    string `json:"repo"`
	Path    string `json:"path"`
	JobName string `json:"job_name"`
	Line    int    `json:"line"`
	Label   string `json:"label"`
	Version string `json:"version" jsonschema:"24.04 | 26.04"`
}

type ubuntu26Unclear struct {
	Repo   string `json:"repo"`
	Path   string `json:"path"`
	JobID  string `json:"job_id"`
	Line   int    `json:"line"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

type ubuntu26Recent struct {
	Repo         string `json:"repo"`
	WorkflowName string `json:"workflow_name,omitempty"`
	JobName      string `json:"job_name,omitempty"`
	Label        string `json:"label"`
}

type ubuntu26Summary struct {
	ReposScanned  int `json:"repos_scanned"`
	ReposTotal    int `json:"repos_total"`
	WorkflowFiles int `json:"workflow_files"`
	AffectedJobs  int `json:"affected_jobs"`
	Red           int `json:"red"`
	Yellow        int `json:"yellow"`
	Green         int `json:"green"`
	PinnedJobs    int `json:"pinned_jobs"`
	UnclearJobs   int `json:"unclear_jobs"`
}

type ubuntu26Output struct {
	LatestMovesOn  string            `json:"latest_moves_on"`
	ImageFrom      string            `json:"image_from"`
	ImageTo        string            `json:"image_to"`
	Summary        ubuntu26Summary   `json:"summary"`
	Jobs           []ubuntu26Job     `json:"jobs" jsonschema:"jobs on a bp-ubuntu-latest label, red first"`
	Pinned         []ubuntu26Pinned  `json:"pinned" jsonschema:"jobs on a version label: unaffected"`
	Unclear        []ubuntu26Unclear `json:"unclear" jsonschema:"jobs whose runs-on comes from an input, variable or another job"`
	RecentNotFound []ubuntu26Recent  `json:"recent_not_found" jsonschema:"jobs that ran on a bp-ubuntu-latest label recently that no default-branch workflow names"`
	Limits         []string          `json:"limits" jsonschema:"what static analysis cannot see; relay these"`
	TryIt          string            `json:"try_it"`
	WebURL         string            `json:"web_url" jsonschema:"the check in the BuildPulse app"`
}

// platformUbuntu26 is platform-api's wire shape (camelCase).
type platformUbuntu26 struct {
	LatestMovesOn string `json:"latestMovesOn"`
	Images        struct {
		From string `json:"from"`
		To   string `json:"to"`
	} `json:"images"`
	Summary struct {
		ReposScanned  int `json:"reposScanned"`
		ReposTotal    int `json:"reposTotal"`
		WorkflowFiles int `json:"workflowFiles"`
		AffectedJobs  int `json:"affectedJobs"`
		Red           int `json:"red"`
		Yellow        int `json:"yellow"`
		Green         int `json:"green"`
		PinnedJobs    int `json:"pinnedJobs"`
		UnclearJobs   int `json:"unclearJobs"`
	} `json:"summary"`
	Jobs []struct {
		Repo     string            `json:"repo"`
		Path     string            `json:"path"`
		JobID    string            `json:"jobId"`
		JobName  string            `json:"jobName"`
		Line     int               `json:"line"`
		Labels   []string          `json:"labels"`
		Severity string            `json:"severity"`
		Findings []ubuntu26Finding `json:"findings"`
		Note     string            `json:"note"`
		URL      string            `json:"url"`
	} `json:"jobs"`
	Pinned []struct {
		Repo    string `json:"repo"`
		Path    string `json:"path"`
		JobName string `json:"jobName"`
		Line    int    `json:"line"`
		Label   string `json:"label"`
		Version string `json:"version"`
	} `json:"pinned"`
	Unclear []struct {
		Repo   string `json:"repo"`
		Path   string `json:"path"`
		JobID  string `json:"jobId"`
		Line   int    `json:"line"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	} `json:"unclear"`
	RecentNotFound []struct {
		Repo         string `json:"repo"`
		WorkflowName string `json:"workflowName"`
		JobName      string `json:"jobName"`
		Label        string `json:"label"`
	} `json:"recentNotFound"`
	Limits []string `json:"limits"`
	TryIt  string   `json:"tryIt"`
	WebURL string   `json:"web_url"`
}

func checkUbuntu26Readiness(c *Client) mcp.ToolHandlerFor[ubuntu26Input, ubuntu26Output] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ubuntu26Input) (*mcp.CallToolResult, ubuntu26Output, error) {
		repo := strings.TrimSpace(in.Repository)
		ref := strings.TrimSpace(in.Ref)
		if ref != "" && repo == "" {
			return nil, ubuntu26Output{}, fmt.Errorf("ref needs repository (owner/name)")
		}
		if repo != "" && strings.Count(repo, "/") != 1 {
			return nil, ubuntu26Output{}, fmt.Errorf("repository must be owner/name, e.g. acme/api")
		}
		orgID, err := resolveOrgID(ctx, c, in.OrganizationID)
		if err != nil {
			return nil, ubuntu26Output{}, err
		}
		params := url.Values{}
		addOrgParam(params, orgID)
		if repo != "" {
			params.Set("repository", repo)
		}
		if ref != "" {
			params.Set("ref", ref)
		}
		var r platformUbuntu26
		if err := c.GetJSON(ctx, "/api/v1/runners/ubuntu-26-readiness", params, &r); err != nil {
			if strings.Contains(err.Error(), "(404)") {
				return nil, ubuntu26Output{}, fmt.Errorf("not found (404): either Ubuntu 26.04 runners are not offered for this organization yet, or %s is not reachable through the organization's BuildPulse GitHub App", orDefault(repo, "a repository"))
			}
			return nil, ubuntu26Output{}, err
		}
		out := ubuntu26Output{
			LatestMovesOn:  r.LatestMovesOn,
			ImageFrom:      r.Images.From,
			ImageTo:        r.Images.To,
			Summary:        ubuntu26Summary(r.Summary),
			Jobs:           make([]ubuntu26Job, 0, len(r.Jobs)),
			Pinned:         make([]ubuntu26Pinned, 0, len(r.Pinned)),
			Unclear:        make([]ubuntu26Unclear, 0, len(r.Unclear)),
			RecentNotFound: make([]ubuntu26Recent, 0, len(r.RecentNotFound)),
			Limits:         r.Limits,
			TryIt:          r.TryIt,
			WebURL:         r.WebURL,
		}
		for _, j := range r.Jobs {
			findings := j.Findings
			if findings == nil {
				findings = []ubuntu26Finding{}
			}
			out.Jobs = append(out.Jobs, ubuntu26Job{Repo: j.Repo, Path: j.Path, JobID: j.JobID, JobName: j.JobName, Line: j.Line,
				Labels: j.Labels, Severity: j.Severity, Findings: findings, Note: j.Note, URL: j.URL})
		}
		for _, p := range r.Pinned {
			out.Pinned = append(out.Pinned, ubuntu26Pinned(p))
		}
		for _, u := range r.Unclear {
			out.Unclear = append(out.Unclear, ubuntu26Unclear(u))
		}
		for _, x := range r.RecentNotFound {
			out.RecentNotFound = append(out.RecentNotFound, ubuntu26Recent(x))
		}
		return nil, out, nil
	}
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
