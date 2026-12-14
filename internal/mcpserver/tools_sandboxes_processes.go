package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Sandbox sizes, background commands and the tools around them: read a
// command's output while it runs, kill it, list what is running, restart a
// sandbox, and list the sizes a region offers.
//
// Reading output: the public API streams a command's output as server-sent
// events (GET .../commands/{id}/stream, resumable with ?after=<cursor>). One
// MCP call cannot hold a stream open, so get_command_output opens the stream
// from the caller's cursor, reads for at most wait_seconds, and closes it. It
// returns as soon as some output has arrived (after gathering for a moment
// longer, so one call carries more than one line), when the command
// finishes, or when the wait runs out with nothing new. The cursor of the
// last whole event it read comes back for the next call, so no output is read
// twice or skipped.

const (
	sandboxDefaultSize = "x64-2x"
	// sandboxPricePerVCPUMinute is the public list price per vCPU-minute.
	sandboxPricePerVCPUMinute = 0.0013
	// sandboxMaxBackgroundSeconds bounds a background command's timeout: a
	// sandbox lives at most a day.
	sandboxMaxBackgroundSeconds = 24 * 60 * 60
	// sandboxOutputMaxWait is the longest get_command_output waits (the
	// API's own long-poll limit).
	sandboxOutputMaxWait     = 25
	sandboxOutputDefaultWait = 10
	// sandboxOutputGather is how long get_command_output keeps reading once
	// output has arrived.
	sandboxOutputGather = 500 * time.Millisecond
	// sandboxOutputMaxBytes is the most output one get_command_output call
	// returns; the rest is read by the next call from the cursor.
	sandboxOutputMaxBytes = 64 << 10
	// sandboxStreamMaxEvent bounds one server-sent event.
	sandboxStreamMaxEvent = 8 << 20
	sandboxCursorMaxLen   = 512
)

// sandboxSizes are the sizes create_sandbox takes, smallest first, by vCPU
// count. Memory is 2 GiB per vCPU; the disk is 20 GiB.
var sandboxSizes = []struct {
	name  string
	vcpus int
}{{"x64-1x", 1}, {"x64-2x", 2}, {"x64-4x", 4}, {"x64-8x", 8}, {"x64-16x", 16}, {"x64-32x", 32}}

func sandboxSizeNames() []string {
	out := make([]string, 0, len(sandboxSizes))
	for _, s := range sandboxSizes {
		out = append(out, s.name)
	}
	return out
}

func validSandboxSize(name string) bool {
	for _, s := range sandboxSizes {
		if s.name == name {
			return true
		}
	}
	return false
}

// sandboxSizePriceList is the size list for create_sandbox's description.
func sandboxSizePriceList() string {
	parts := make([]string, 0, len(sandboxSizes))
	for _, s := range sandboxSizes {
		parts = append(parts, fmt.Sprintf("%s (%d vCPU, %d GiB, $%.4f a minute)", s.name, s.vcpus, 2*s.vcpus,
			float64(s.vcpus)*sandboxPricePerVCPUMinute))
	}
	return strings.Join(parts, ", ")
}

var sandboxSignals = []string{"KILL", "TERM", "INT", "HUP", "QUIT", "USR1", "USR2"}

// schemaWithEnums is the input schema inferred for In, with the named
// properties limited to the given values, so a client can offer the choices.
func schemaWithEnums[In any](enums map[string][]string) *jsonschema.Schema {
	s, err := jsonschema.For[In](nil)
	if err != nil {
		panic(fmt.Sprintf("input schema: %v", err))
	}
	for prop, values := range enums {
		p, ok := s.Properties[prop]
		if !ok {
			panic("input schema has no property " + prop)
		}
		p.Enum = make([]any, 0, len(values))
		for _, v := range values {
			p.Enum = append(p.Enum, v)
		}
	}
	return s
}

// sandboxVCPUPrice is the per-vCPU price as the descriptions say it.
func sandboxVCPUPrice() string {
	return fmt.Sprintf("$%.4f per vCPU-minute, billed per second", sandboxPricePerVCPUMinute)
}

// sandboxCapNote says how long the default spend cap lasts at the smallest
// default and the largest size, computed from the same price.
func sandboxCapNote() string {
	minutes := func(vcpus int) int {
		return int(sandboxDefaultMaxCostUSD / (float64(vcpus) * sandboxPricePerVCPUMinute))
	}
	largest := sandboxSizes[len(sandboxSizes)-1]
	return fmt.Sprintf("The cap counts the size: the default %g lasts about %d minutes on %s and %d on %s, so a larger size usually needs a higher max_cost_usd. ",
		sandboxDefaultMaxCostUSD, minutes(2), sandboxDefaultSize, minutes(largest.vcpus), largest.name)
}

func createSandboxSchema() *jsonschema.Schema {
	s := schemaWithEnums[createSandboxInput](map[string][]string{"size": sandboxSizeNames()})
	// The prices are written from the one price constant, never by hand.
	s.Properties["size"].Description = "the machine size, default " + sandboxDefaultSize + ", at " + sandboxVCPUPrice() + ": " +
		sandboxSizePriceList() + "; list_sandbox_sizes shows what a region offers"
	return s
}

// --- registration -----------------------------------------------------------------------------

func registerSandboxProcessTools(s *mcp.Server, c *Client, add func(name, title, desc string, readOnly, destructive, openWorld bool) *mcp.Tool) {
	mcp.AddTool(s, add("get_command_output", "Read a sandbox command's output as it runs",
		"Read the output a command has written since the last call, while it runs: for a command started with run_command `background` true, or a long one run_command answered as `running`. "+
			"Pass the `cursor` from the previous answer as `after` (leave it out the first time to read from the start). "+
			"The call waits up to wait_seconds (default 10, at most 25) for new output and returns as soon as some arrives, the command finishes, or the wait runs out. "+
			"`done` true means the command has finished: `exit_code` is set and there is nothing more to read. At most 64 KB comes back per call; `more` true means there is more to read now. "+
			"Output is kept for 24 hours, up to 4 MB per stream.",
		true, false, false), guarded(c, "get_command_output", getCommandOutput(c)))
	killTool := add("kill_command", "Stop a sandbox command",
		"Send a signal to a running command in a sandbox and every process it started: KILL (default) ends it at once, TERM or INT ask it to stop. "+
			"A killed command ends as `done` with exit code 128 plus the signal number (137 for KILL, 143 for TERM) and `signal` set. A command that has already finished is returned as it is.",
		false, true, false)
	killTool.InputSchema = schemaWithEnums[killCommandInput](map[string][]string{"signal": sandboxSignals})
	mcp.AddTool(s, killTool, guarded(c, "kill_command", killCommand(c)))
	mcp.AddTool(s, add("list_processes", "List a sandbox's running commands",
		"List the commands running in a sandbox, newest first: command_id, command, pid and whether it was started in the background. "+
			"`all` true also lists the commands that finished in the last 24 hours. Output is not included; read it with get_command_output or get_command_result.",
		true, false, false), guarded(c, "list_processes", listProcesses(c)))
	mcp.AddTool(s, add("restart_sandbox", "Restart a sandbox",
		"Restart a ready sandbox: it boots again from its own disk in about a second. Files are kept; memory and every running process, background commands included, are gone. Billing continues. "+
			"Use it when the sandbox is in a bad state, or when a background command is refused with background_not_supported_restart_sandbox. A paused sandbox needs resume_sandbox first.",
		false, true, false), guarded(c, "restart_sandbox", restartSandbox(c)))
	mcp.AddTool(s, add("list_sandbox_sizes", "List sandbox sizes",
		"List the sizes a sandbox can have in a region, smallest first, with vCPUs, memory, disk and price per minute and per hour, and which one is the default. "+
			"For the `size` argument of create_sandbox. Without `region`, the organization's default region.",
		true, false, false), guarded(c, "list_sandbox_sizes", listSandboxSizes(c)))
}

// --- get_command_output -----------------------------------------------------------------------

type commandOutputInput struct {
	SandboxID   string `json:"sandbox_id"`
	CommandID   int64  `json:"command_id" jsonschema:"the command_id run_command returned"`
	After       string `json:"after,omitempty" jsonschema:"the cursor from the previous get_command_output answer; leave it out to read from the start"`
	WaitSeconds *int   `json:"wait_seconds,omitempty" jsonschema:"how long to wait for new output (0 to 25, default 10)"`
}

type commandOutputOut struct {
	CommandID       int64  `json:"command_id"`
	Stdout          string `json:"stdout,omitempty" jsonschema:"stdout written since the cursor"`
	Stderr          string `json:"stderr,omitempty" jsonschema:"stderr written since the cursor"`
	Cursor          string `json:"cursor,omitempty" jsonschema:"pass it as after on the next call"`
	Done            bool   `json:"done" jsonschema:"the command has finished; nothing more to read"`
	State           string `json:"state" jsonschema:"running, done or failed (could not run)"`
	ExitCode        *int   `json:"exit_code,omitempty"`
	Error           string `json:"error,omitempty"`
	More            bool   `json:"more,omitempty" jsonschema:"this answer stopped at the size limit; call again with the cursor for the rest"`
	OutputTruncated bool   `json:"output_truncated,omitempty" jsonschema:"part of the output was cut (a piece over 64 KB, or more than the 4 MB kept per stream); get_command_result has the last 128 KB"`
}

func validCursor(s string) error {
	if len(s) > sandboxCursorMaxLen {
		return errors.New("after must be a cursor from get_command_output")
	}
	for _, r := range s {
		if r > unicode.MaxASCII || unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("after must be a cursor from get_command_output")
		}
	}
	return nil
}

func getCommandOutput(c *Client) mcp.ToolHandlerFor[commandOutputInput, commandOutputOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in commandOutputInput) (*mcp.CallToolResult, commandOutputOut, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, commandOutputOut{}, err
		}
		if in.CommandID < 1 {
			return nil, commandOutputOut{}, errors.New("command_id is required")
		}
		if err := validCursor(in.After); err != nil {
			return nil, commandOutputOut{}, err
		}
		wait := sandboxOutputDefaultWait
		if in.WaitSeconds != nil {
			wait = *in.WaitSeconds
		}
		if wait < 0 || wait > sandboxOutputMaxWait {
			return nil, commandOutputOut{}, fmt.Errorf("wait_seconds must be 0 to %d", sandboxOutputMaxWait)
		}
		// Zero still gives the stream a second to answer with what is there.
		window := time.Duration(wait) * time.Second
		if window < time.Second {
			window = time.Second
		}
		var params url.Values
		if in.After != "" {
			params = url.Values{"after": {in.After}}
		}
		path := fmt.Sprintf("/api/v1/sandboxes/%s/commands/%d/stream", in.SandboxID, in.CommandID)
		out, err := c.readCommandStream(ctx, path, params, window, sandboxOutputMaxBytes)
		if err != nil {
			return nil, commandOutputOut{}, err
		}
		out.CommandID = in.CommandID
		if out.Cursor == "" {
			out.Cursor = in.After
		}
		return nil, out, nil
	}
}

// readCommandStream reads a command's server-sent events for at most wait,
// stopping early once output has arrived (plus sandboxOutputGather), when the
// command finishes, or at maxBytes. Only whole events count: the cursor is
// the id of the last one read.
func (c *Client) readCommandStream(ctx context.Context, path string, params url.Values, wait time.Duration, maxBytes int) (commandOutputOut, error) {
	out := commandOutputOut{State: "running"}
	full, err := c.resolveAPIURL(path, params)
	if err != nil {
		return out, err
	}
	if c.authRejected() {
		return out, &SandboxError{Status: http.StatusUnauthorized, Msg: "the token is missing, invalid or expired"}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// stopped is set when this function ends the read on purpose (the wait
	// ran out); a cancelled read is then a normal end, not a failure.
	var stopped atomic.Bool
	deadline := time.Now().Add(wait)
	timer := time.AfterFunc(wait, func() { stopped.Store(true); cancel() })
	defer timer.Stop()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, full, nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("User-Agent", userAgent())
	resp, err := sandboxHTTP.Do(req)
	if err != nil {
		if stopped.Load() {
			return out, nil
		}
		return out, fmt.Errorf("sandbox API request failed: %w", err)
	}
	defer resp.Body.Close()
	c.noteAuth(resp.StatusCode)
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		se := &SandboxError{Status: resp.StatusCode}
		if json.Unmarshal(bytes.TrimSpace(b), se) != nil || se.Msg == "" {
			se.Msg = strings.TrimSpace(truncate(b, 200))
		}
		if resp.StatusCode == http.StatusUnauthorized {
			se.Msg = "the token is missing, invalid or expired"
		}
		return out, se
	}

	var stdout, stderr strings.Builder
	n := 0
	gathering := false
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), sandboxStreamMaxEvent)
	var id, event string
	var data []string
	finished := false
	// dispatch handles one whole event; it reports whether to stop reading.
	dispatch := func() (bool, error) {
		defer func() { id, event, data = "", "", nil }()
		payload := strings.Join(data, "\n")
		switch event {
		case "stdout", "stderr":
			var chunk struct {
				Data string `json:"data"`
			}
			if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
				return true, fmt.Errorf("decode output event: %w", err)
			}
			text := chunk.Data
			if room := maxBytes - n; len(text) > room {
				if n > 0 {
					// Leave this event for the next call: its cursor is not
					// taken, so it is read again from the start.
					out.More = true
					return true, nil
				}
				text, out.OutputTruncated = text[:room], true
			}
			if event == "stdout" {
				stdout.WriteString(text)
			} else {
				stderr.WriteString(text)
			}
			n += len(text)
			if id != "" {
				out.Cursor = id
			}
			if n >= maxBytes {
				out.More = true
				return true, nil
			}
			if !gathering {
				gathering = true
				if rest := time.Until(deadline); rest > sandboxOutputGather {
					timer.Reset(sandboxOutputGather)
				}
			}
		case "exit":
			var exit struct {
				ExitCode  *int   `json:"exitCode"`
				State     string `json:"state"`
				Error     string `json:"error"`
				Truncated bool   `json:"truncated"`
			}
			if err := json.Unmarshal([]byte(payload), &exit); err != nil {
				return true, fmt.Errorf("decode exit event: %w", err)
			}
			out.Done, out.ExitCode, out.Error = true, exit.ExitCode, exit.Error
			out.State = exit.State
			if out.State == "" {
				out.State = "done"
			}
			if exit.Truncated {
				out.OutputTruncated = true
			}
			if id != "" {
				out.Cursor = id
			}
			finished = true
			return true, nil
		}
		// Events this server does not know are skipped.
		return false, nil
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if id == "" && event == "" && data == nil {
				continue
			}
			stop, err := dispatch()
			if err != nil {
				return out, err
			}
			if stop {
				break
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "id":
			id = value
		case "event":
			event = value
		case "data":
			data = append(data, value)
		}
	}
	// A read the wait ended is a normal end; anything else is a failure.
	if err := sc.Err(); err != nil && !stopped.Load() && !finished && !out.More {
		return out, fmt.Errorf("read output stream: %w", err)
	}
	out.Stdout, out.Stderr = stdout.String(), stderr.String()
	return out, nil
}

// --- kill_command -----------------------------------------------------------------------------

type killCommandInput struct {
	SandboxID string `json:"sandbox_id"`
	CommandID int64  `json:"command_id" jsonschema:"the command_id run_command or list_processes returned"`
	Signal    string `json:"signal,omitempty" jsonschema:"KILL (default, ends it at once), TERM or INT (ask it to stop), HUP, QUIT, USR1 or USR2"`
}

func killCommand(c *Client) mcp.ToolHandlerFor[killCommandInput, commandOut] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in killCommandInput) (*mcp.CallToolResult, commandOut, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, commandOut{}, err
		}
		if in.CommandID < 1 {
			return nil, commandOut{}, errors.New("command_id is required")
		}
		signal := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(in.Signal)), "SIG")
		if signal == "" {
			signal = "KILL"
		}
		known := false
		for _, s := range sandboxSignals {
			known = known || s == signal
		}
		if !known {
			return nil, commandOut{}, fmt.Errorf("signal must be one of %s", strings.Join(sandboxSignals, ", "))
		}
		var p platformCommand
		path := fmt.Sprintf("/api/v1/sandboxes/%s/commands/%d/kill", in.SandboxID, in.CommandID)
		if _, err := c.sandboxCall(ctx, http.MethodPost, path, nil, map[string]any{"signal": signal}, &p); err != nil {
			return nil, commandOut{}, err
		}
		return nil, toCommandOut(p), nil
	}
}

// --- list_processes ---------------------------------------------------------------------------

type listProcessesInput struct {
	SandboxID string `json:"sandbox_id"`
	All       bool   `json:"all,omitempty" jsonschema:"true: also list the commands that finished in the last 24 hours (default: running only)"`
}

type listProcessesOutput struct {
	Commands []commandOut `json:"commands"`
}

func listProcesses(c *Client) mcp.ToolHandlerFor[listProcessesInput, listProcessesOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in listProcessesInput) (*mcp.CallToolResult, listProcessesOutput, error) {
		if err := validSandboxID(in.SandboxID); err != nil {
			return nil, listProcessesOutput{}, err
		}
		var params url.Values
		if !in.All {
			params = url.Values{"state": {"running"}}
		}
		var p struct {
			Commands []platformCommand `json:"commands"`
		}
		if _, err := c.sandboxCall(ctx, http.MethodGet, "/api/v1/sandboxes/"+in.SandboxID+"/commands", params, nil, &p); err != nil {
			return nil, listProcessesOutput{}, err
		}
		out := listProcessesOutput{Commands: make([]commandOut, 0, len(p.Commands))}
		for _, cmd := range p.Commands {
			o := toCommandOut(cmd)
			// The list carries no output; drop anything that came anyway.
			o.Stdout, o.Stderr = "", ""
			out.Commands = append(out.Commands, o)
		}
		return nil, out, nil
	}
}

// --- restart_sandbox --------------------------------------------------------------------------

func restartSandbox(c *Client) mcp.ToolHandlerFor[sandboxIDInput, sandboxOut] {
	return sandboxAction(c, http.MethodPost, "/restart")
}

// --- list_sandbox_sizes -----------------------------------------------------------------------

type listSandboxSizesInput struct {
	Region string `json:"region,omitempty" jsonschema:"a region from list_sandbox_regions (default the organization's default region)"`
}

type sandboxSizeOut struct {
	Name                 string  `json:"name" jsonschema:"the value for create_sandbox's size argument"`
	Arch                 string  `json:"arch,omitempty"`
	VCPUs                int     `json:"vcpus"`
	MemoryMiB            int     `json:"memory_mib"`
	DiskGiB              int     `json:"disk_gib"`
	CostPerMinuteUSD     float64 `json:"cost_per_minute_usd"`
	CostPerHourUSD       float64 `json:"cost_per_hour_usd"`
	CostPerVCPUMinuteUSD float64 `json:"cost_per_vcpu_minute_usd,omitempty"`
	Default              bool    `json:"default,omitempty"`
}

type listSandboxSizesOutput struct {
	Sizes   []sandboxSizeOut `json:"sizes"`
	Default string           `json:"default,omitempty" jsonschema:"the size a create with no size gets"`
}

func listSandboxSizes(c *Client) mcp.ToolHandlerFor[listSandboxSizesInput, listSandboxSizesOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in listSandboxSizesInput) (*mcp.CallToolResult, listSandboxSizesOutput, error) {
		var params url.Values
		if in.Region != "" {
			if !sandboxRegionRe.MatchString(in.Region) {
				return nil, listSandboxSizesOutput{}, errors.New("region must be a region name from list_sandbox_regions, such as us-west-2")
			}
			params = url.Values{"region": {in.Region}}
		}
		var p struct {
			Sizes []struct {
				Name                 string  `json:"name"`
				Arch                 string  `json:"arch"`
				VCPUs                int     `json:"vcpus"`
				MemoryMiB            int     `json:"memoryMiB"`
				DiskGiB              int     `json:"diskGiB"`
				CostPerMinuteUSD     float64 `json:"costPerMinuteUsd"`
				CostPerHourUSD       float64 `json:"costPerHourUsd"`
				CostPerVCPUMinuteUSD float64 `json:"costPerVcpuMinuteUsd"`
				Default              bool    `json:"default"`
			} `json:"sizes"`
			Default string `json:"default"`
		}
		if _, err := c.sandboxCall(ctx, http.MethodGet, "/api/v1/sandboxes/sizes", params, nil, &p); err != nil {
			return nil, listSandboxSizesOutput{}, err
		}
		out := listSandboxSizesOutput{Sizes: make([]sandboxSizeOut, 0, len(p.Sizes)), Default: p.Default}
		for _, s := range p.Sizes {
			out.Sizes = append(out.Sizes, sandboxSizeOut{Name: s.Name, Arch: s.Arch, VCPUs: s.VCPUs, MemoryMiB: s.MemoryMiB,
				DiskGiB: s.DiskGiB, CostPerMinuteUSD: s.CostPerMinuteUSD, CostPerHourUSD: s.CostPerHourUSD,
				CostPerVCPUMinuteUSD: s.CostPerVCPUMinuteUSD, Default: s.Default})
		}
		return nil, out, nil
	}
}
