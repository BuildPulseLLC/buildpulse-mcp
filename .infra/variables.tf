variable "environment" {
  type    = string
  default = "development"
}

variable "name" {
  type    = string
  default = "mcp-remote"
}

variable "description" {
  type = string
  # AWS resource tags only permit: letters, spaces, digits, _ . / = + - : @
  # No parens, no em-dash. See reference_kms_tag_character_restrictions.
  default = "BuildPulse MCP server Streamable HTTP - managed by Terraform"
}

variable "version_tag" {
  type    = string
  default = "latest"
}

variable "backend_bucket" {
  type        = string
  description = "The name of the S3 bucket for Terraform state."
}

variable "domain" {
  type = object({
    development = string
    production  = string
  })
  default = {
    development = "mcp.dev.buildpulse.io"
    production  = "mcp.buildpulse.io"
  }
}

variable "priority" {
  type        = number
  description = "ALB listener-rule priority. Pick a value distinct from platform-api's (1001)."
  default     = 1002
}

variable "platform_api_url" {
  type        = string
  description = "Base URL of the platform-api this MCP talks to (no trailing slash). Empty uses the env default. Hosted MCP may only call platform.buildpulse.io / platform.dev.buildpulse.io."
  default     = ""

  validation {
    condition     = var.platform_api_url == "" || can(regex("^https://platform(\\.dev)?\\.buildpulse\\.io/?$", var.platform_api_url))
    error_message = "platform_api_url must be empty (use the environment default) or https://platform.buildpulse.io / https://platform.dev.buildpulse.io."
  }
}

# Empty until a ChatGPT plugin submission is in flight. See the
# OPENAI_APPS_CHALLENGE entry in main.tf for why it lives here.
variable "openai_apps_challenge" {
  description = "Domain-ownership token issued by OpenAI's plugin submission form, served verbatim as plain text at /.well-known/openai-apps-challenge. Empty leaves that path unrouted."
  type        = string
  default     = ""
}

# The run_in_job tool and its OAuth permission (cmd/mcp-remote, README "Run a
# command in a running job"). Anything but "on" leaves both out entirely.
variable "job_exec_tool" {
  description = "Per environment: \"on\" offers the run_in_job tool and the buildpulse.jobs.exec permission to signed-in people. An environment with no entry has neither."
  type        = map(string)
  default = {
    development = "on"
    production  = "on"
  }
}
