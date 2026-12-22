package mcpserver

// The pinned ChatGPT surface.
//
// OpenAI reviews a ChatGPT plugin against a snapshot of the server: the tool
// list (names, titles, descriptions, input and output schemas, annotations)
// and the server instructions, as its portal scanned them. OpenAI then
// re-scans the live server, and any difference is held for review again.
// So a ChatGPT session is not served what the code registers today. It is
// served chatgpt_surface.json, the reviewed snapshot, whatever the
// operator's switches (run_in_job, sandboxes, the Ubuntu tools) say.
//
// Only the definitions are pinned. A call still runs the live handler of
// the tool with that name, so a fix to what a tool returns reaches ChatGPT
// at once; a change to what a tool says about itself does not, until it is
// shipped as a new plugin version (docs/chatgpt-plugin.md).
//
// Which sessions are on this surface is decided by the hosted server
// (cmd/mcp-remote/surface.go), from the host the OAuth authorization code
// was delivered to. The stdio binary never sets it.

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

//go:embed chatgpt_surface.json
var chatGPTSurfaceJSON []byte

// ChatGPTSurface is the parsed chatgpt_surface.json.
type ChatGPTSurface struct {
	// Version is the ChatGPT plugin version this surface was reviewed as.
	// It is the version in the plugin package's plugin.json.
	Version      string          `json:"version"`
	Reviewed     json.RawMessage `json:"reviewed"`
	Instructions string          `json:"instructions"`
	Tools        []pinnedTool    `json:"tools"`
}

// pinnedTool is one tool definition as reviewed. The schemas are kept as raw
// JSON so they are served byte for byte as they are in the file.
type pinnedTool struct {
	Name         string               `json:"name"`
	Title        string               `json:"title,omitempty"`
	Description  string               `json:"description,omitempty"`
	Annotations  *mcp.ToolAnnotations `json:"annotations,omitempty"`
	InputSchema  json.RawMessage      `json:"inputSchema"`
	OutputSchema json.RawMessage      `json:"outputSchema,omitempty"`
}

func (p pinnedTool) tool() *mcp.Tool {
	t := &mcp.Tool{
		Name:        p.Name,
		Title:       p.Title,
		Description: p.Description,
		InputSchema: p.InputSchema,
	}
	if p.Annotations != nil {
		a := *p.Annotations
		t.Annotations = &a
	}
	if len(p.OutputSchema) > 0 {
		t.OutputSchema = p.OutputSchema
	}
	return t
}

// PinnedChatGPTSurface returns the reviewed ChatGPT surface. It panics on a
// file that does not parse: the file is embedded, so that is a build defect,
// and TestChatGPTSurfaceIsPinned catches it first.
func PinnedChatGPTSurface() ChatGPTSurface {
	var s ChatGPTSurface
	if err := json.Unmarshal(chatGPTSurfaceJSON, &s); err != nil {
		panic(fmt.Sprintf("chatgpt_surface.json: %v", err))
	}
	if s.Version == "" || s.Instructions == "" || len(s.Tools) == 0 {
		panic("chatgpt_surface.json: version, instructions and tools are required")
	}
	return s
}

// names is the set of tool names on the surface.
func (s ChatGPTSurface) names() map[string]bool {
	out := make(map[string]bool, len(s.Tools))
	for _, t := range s.Tools {
		out[t.Name] = true
	}
	return out
}

// newChatGPTServer is NewWithOptions for a ChatGPT session: the reviewed
// instructions, the live handlers of the reviewed tools and nothing else,
// listed with the reviewed definitions.
func newChatGPTServer(client *Client, opts Options) *mcp.Server {
	surface := PinnedChatGPTSurface()
	s := mcp.NewServer(ServerImplementation, &mcp.ServerOptions{Instructions: surface.Instructions})
	if client != nil {
		client.auditOrganization = opts.AuditOrganization
	}
	// The live handlers. No Ubuntu, sandbox, volume or run_in_job tool is
	// registered here, so none can be called, whatever opts says.
	registerRunnerTools(s, client)
	registerTools(s, client)
	registerPrompts(s)
	registerResources(s, client)

	allowed := surface.names()
	listed := make([]*mcp.Tool, 0, len(surface.Tools))
	for _, t := range surface.Tools {
		listed = append(listed, t.tool())
	}
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch method {
			case "tools/list":
				// Fresh copies, so nothing downstream can edit the pin.
				out := make([]*mcp.Tool, len(listed))
				for i, t := range listed {
					c := *t
					out[i] = &c
				}
				return &mcp.ListToolsResult{Tools: out}, nil
			case "tools/call":
				if r, ok := req.(*mcp.CallToolRequest); ok && r.Params != nil && !allowed[r.Params.Name] {
					return nil, fmt.Errorf("unknown tool %q", r.Params.Name)
				}
			}
			return next(ctx, method, req)
		}
	})
	return s
}
