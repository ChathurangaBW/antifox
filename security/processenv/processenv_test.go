package processenv

import "testing"

func TestInheritedSecretsAreFiltered(t *testing.T) {
	input := []string{
		"PATH=/usr/bin", "HTTP_PROXY=http://127.0.0.1:3128",
		"ANTIFOX_PG_DSN=synthetic", "PGPASSWORD=synthetic",
		"DATABASE_URL=synthetic", "OPENAI_API_KEY=synthetic",
		"GITHUB_TOKEN=synthetic", "AWS_SESSION_TOKEN=synthetic",
		"GOOGLE_APPLICATION_CREDENTIALS=/private/file", "CUSTOM_PASSWORD=synthetic",
		"malformed", "AWS_REGION=eu-west-1", "GOOGLE_CLOUD_PROJECT=fixture-project",
	}
	out := Inherited(input)
	if len(out) != 4 || out[0] != input[0] || out[1] != input[1] ||
		out[2] != "AWS_REGION=eu-west-1" || out[3] != "GOOGLE_CLOUD_PROJECT=fixture-project" {
		t.Fatalf("unexpected inherited variables: %v", out)
	}
	if !ControllerSecret("ANTIFOX_PG_DSN") || !ControllerSecret("pgpassword") ||
		ControllerSecret("HTTP_PROXY") || !Sensitive("TAVILY_API_KEY") {
		t.Fatal("credential classification mismatch")
	}
}
