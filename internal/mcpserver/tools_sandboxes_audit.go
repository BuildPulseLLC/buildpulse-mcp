package mcpserver

import (
	"context"
	"sync"
	"time"
)

// The audit line for a sandbox tool says which organization, which
// credential and which sandbox: a sandbox call spends money and runs code,
// so "who did what to which machine" has to be answerable from the log alone.
//
// The credential and the sandbox come from the call. The organization does
// not: the sandbox tools take no organization_id, the organization is the
// credential's own. The hosted server therefore asks the Platform API once
// per credential (Options.AuditOrganization) and remembers the answer.

// sandboxTools are the agent sandbox tools, by name. A test keeps this in
// step with what registerSandboxTools registers.
var sandboxTools = map[string]bool{
	"create_sandbox": true, "run_command": true, "get_command_result": true, "write_file": true, "read_file": true,
	"list_sandboxes": true, "pause_sandbox": true, "resume_sandbox": true, "delete_sandbox": true,
	"list_sandbox_regions": true,
	"create_snapshot":      true, "list_snapshots": true, "get_snapshot": true, "delete_snapshot": true,
	"create_preview_url": true, "list_preview_urls": true, "revoke_preview_url": true,
	"get_command_output": true, "kill_command": true, "list_processes": true, "restart_sandbox": true,
	"list_sandbox_sizes": true,
	"create_volume":      true, "list_volumes": true, "get_volume": true, "delete_volume": true,
}

const (
	auditOrgTTL        = 10 * time.Minute
	auditOrgUnknownTTL = time.Minute
	auditOrgMaxEntries = 10000
	auditOrgTimeout    = 2 * time.Second
)

type auditOrgAnswer struct {
	org     string
	expires time.Time
}

var auditOrgs = struct {
	sync.Mutex
	m map[string]auditOrgAnswer
}{m: map[string]auditOrgAnswer{}}

// completeSandboxAudit fills in what the call's input did not carry: the
// sandbox a create made, and the organization the credential belongs to.
func (c *Client) completeSandboxAudit(ctx context.Context, e *auditEntry, out any) {
	if e.Sandbox == "" {
		if s, ok := out.(sandboxOut); ok {
			e.Sandbox = s.ID
		}
	}
	if e.Org == "" && c != nil && c.auditOrganization {
		e.Org = c.auditOrg(ctx)
	}
}

// auditOrg is the one organization this credential acts for, or "" when it
// cannot be told (the lookup failed, or the credential spans several). The
// answer is remembered per credential; the lookup never fails the tool call.
func (c *Client) auditOrg(ctx context.Context) string {
	key := c.rejectionKey()
	now := time.Now()
	auditOrgs.Lock()
	if a, ok := auditOrgs.m[key]; ok && now.Before(a.expires) {
		auditOrgs.Unlock()
		return a.org
	}
	auditOrgs.Unlock()

	// The tool call is over; its context may already be cancelled.
	lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditOrgTimeout)
	defer cancel()
	org, ttl := "", auditOrgUnknownTTL
	if orgs, err := c.cachedOrganizations(lookupCtx); err == nil && len(orgs) == 1 {
		org, ttl = orgs[0].ID, auditOrgTTL
	}

	auditOrgs.Lock()
	defer auditOrgs.Unlock()
	if len(auditOrgs.m) >= auditOrgMaxEntries {
		for k, a := range auditOrgs.m {
			if !now.Before(a.expires) {
				delete(auditOrgs.m, k)
			}
		}
		if len(auditOrgs.m) >= auditOrgMaxEntries {
			auditOrgs.m = map[string]auditOrgAnswer{}
		}
	}
	auditOrgs.m[key] = auditOrgAnswer{org: org, expires: now.Add(ttl)}
	return org
}
