package processenv

import "testing"

func TestInheritedSecretsAreFiltered(t *testing.T) {
	input := []string{
		"PATH=/usr/bin", "HTTP_PROXY=http://127.0.0.1:3128",
		"ANTIFOX_PG_DSN=synthetic", "PGPASSWORD=synthetic",
		"DATABASE_URL=synthetic", "OPENAI_API_KEY=synthetic",
		"GITHUB_TOKEN=synthetic", "AWS_SESSION_TOKEN=synthetic",
		"GOOGLE_APPLICATION_CREDENTIALS=/private/file", "CUSTOM_PASSWORD=synthetic",
		"malformed",
	}
	out := Inherited(input)
	if len(out) != 2 || out[0] != input[0] || out[1] != input[1] {
		t.Fatalf("unexpected inherited variables: %v", out)
	}
	if !ControllerSecret("ANTIFOX_PG_DSN") || !ControllerSecret("pgpassword") ||
		ControllerSecret("HTTP_PROXY") || !Sensitive("TAVILY_API_KEY") {
		t.Fatal("credential classification mismatch")
	}
}
