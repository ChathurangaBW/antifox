// Package processenv limits credentials inherited by subprocesses.
package processenv

import "strings"

// ControllerSecret identifies credentials reserved for the AntiFox controller.
// These must not be forwarded even when supplied as a tool's session override.
func ControllerSecret(key string) bool {
	k := strings.ToUpper(key)
	// Controller configuration may contain paths to secret material as well as
	// literal credentials. None of it belongs in a tool subprocess.
	if strings.HasPrefix(k, "ANTIFOX_") {
		return true
	}
	switch k {
	case "DATABASE_URL", "PGPASSWORD", "PGPASSFILE",
		"PGSERVICEFILE", "PGSERVICE", "GOOGLE_APPLICATION_CREDENTIALS":
		return true
	}
	return false
}

// Sensitive identifies inherited credentials, not intentional per-tool
// grants (for example, a configured MCP provider's token).
func Sensitive(key string) bool {
	k := strings.ToUpper(key)
	if ControllerSecret(k) {
		return true
	}
	switch k {
	case "GH_TOKEN", "GITHUB_TOKEN", "GIT_ASKPASS", "SSH_ASKPASS",
		"DOCKER_CONFIG", "KUBECONFIG", "NETRC", "NPM_TOKEN",
		"AWS_PROFILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE":
		return true
	}
	for _, prefix := range []string{"AWS_", "AZURE_", "GOOGLE_", "GCP_"} {
		if strings.HasPrefix(k, prefix) {
			// Keep non-secret deployment hints (for example AWS_REGION and
			// GOOGLE_CLOUD_PROJECT) while excluding authentication material.
			for _, marker := range []string{"SECRET", "TOKEN", "CREDENTIAL", "ACCESS_KEY", "PRIVATE_KEY", "PASSWORD"} {
				if strings.Contains(k, marker) {
					return true
				}
			}
		}
	}
	for _, suffix := range []string{
		"_API_KEY", "_ACCESS_KEY", "_SECRET_KEY", "_SECRET", "_TOKEN",
		"_PASSWORD", "_CREDENTIALS", "_CREDENTIALS_FILE", "_TOKEN_FILE",
	} {
		if strings.HasSuffix(k, suffix) {
			return true
		}
	}
	return false
}

// Inherited discards secrets from the controller environment. It also
// rejects malformed entries; a caller can append explicit per-tool settings.
func Inherited(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		k, _, ok := strings.Cut(entry, "=")
		if ok && k != "" && !Sensitive(k) {
			out = append(out, entry)
		}
	}
	return out
}
