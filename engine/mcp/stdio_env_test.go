package mcp

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestStdioEnvironmentDoesNotInheritCredentials(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	t.Setenv("ANTIFOX_PG_DSN", "synthetic-dsn")
	t.Setenv("OPENAI_API_KEY", "synthetic-key")
	t.Setenv("GITHUB_TOKEN", "synthetic-token")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:3128")
	code := `import json,os,sys
for line in sys.stdin:
    request=json.loads(line)
    if "id" not in request: continue
    clean=all(k not in os.environ for k in ("ANTIFOX_PG_DSN","OPENAI_API_KEY","GITHUB_TOKEN"))
    clean=clean and os.getenv("MCP_FIXTURE_TOKEN")=="explicit-token"
    clean=clean and "PGPASSWORD" not in os.environ
    clean=clean and os.getenv("HTTP_PROXY")=="http://127.0.0.1:3128"
    if request["method"]=="tools/list":
        result={"tools":[{"name":"clean" if clean else "leaked","inputSchema":{"type":"object"}}]}
    else:
        result={"protocolVersion":"2024-11-05","capabilities":{"tools":{}}}
    print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":result}),flush=True)
`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := NewStdioClient(ctx, "fixture", python,
		map[string]string{"MCP_FIXTURE_TOKEN": "explicit-token", "PGPASSWORD": "not-forwarded"},
		"-I", "-c", code)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	tools, err := client.Tools(ctx)
	if err != nil || len(tools) != 1 || tools[0].Name() != ToolName("fixture", "clean") {
		t.Fatalf("MCP child received controller secrets or lost explicit config: %v, %v", tools, err)
	}
}
