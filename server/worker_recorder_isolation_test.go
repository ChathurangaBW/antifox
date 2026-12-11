//go:build workerisolationfixture

// Opt-in worker-isolation fixture tests. Excluded from the default suite
// (the CI gate forbids skipped tests); run with -tags workerisolationfixture
// via scripts/verification/check-worker-isolation.py inside its namespace harness.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"antifox/agent"
	"antifox/db"
	"antifox/engine/harness"
	"antifox/engine/tool"
	"antifox/traffic"
)

// The recorder and origins exist only inside this fixture's private network.
// Nothing connects it to the host network or to the assessment engine.
func TestIsolatedRecorderFixture(t *testing.T) {
	if os.Getenv("ANTIFOX_ISOLATED_RECORDER_FIXTURE") != "1" {
		t.Skip("run scripts/verification/check-worker-isolation.py --antifox-recorder")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatalf("refusing to run outside a loopback-only network: %v %v", interfaces, err)
	}

	recorderDir := t.TempDir()
	appCanary := filepath.Join(recorderDir, "application-canary")
	if err := os.WriteFile(appCanary, []byte("synthetic recorder secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	recorder, err := traffic.Open(recorderDir, address)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	caKey := filepath.Join(filepath.Dir(recorder.CACertPath()), "mitmproxy-ca.pem")
	if info, err := os.Stat(caKey); err != nil || info.Size() == 0 {
		t.Fatalf("recorder private key fixture was not generated: %v", err)
	}
	startErr := make(chan error, 1)
	go func() { startErr <- recorder.Start() }()
	awaitFixtureRecorder(t, address, startErr)

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/isolated-fixture" {
			http.Error(w, "unexpected fixture request", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, "inert recorded response")
	})
	httpOrigin := httptest.NewServer(origin)
	defer httpOrigin.Close()
	tlsOrigin := httptest.NewTLSServer(origin)
	defer tlsOrigin.Close()

	tlsURL := strings.Replace(tlsOrigin.URL, "127.0.0.1", "recorder-fixture.test", 1)
	cases := []struct{ name, url string }{{"HTTP", httpOrigin.URL}, {"HTTPS", tlsURL}}
	if os.Getenv("ANTIFOX_WORKER_RECORDER_FIXTURE") == "1" {
		runWorkerThroughFixtureRecorder(t, recorder, "http://"+address, appCanary, caKey, httpOrigin.URL, tlsURL)
	} else {
		for _, fixture := range cases {
			t.Run(fixture.name, func(t *testing.T) {
				// The child reuses only the enclosing fixture's loopback-only network.
				// Its own mounts omit the recorder directory and all host files.
				args := []string{"--unshare-all", "--share-net", "--unshare-user", "--disable-userns", "--die-with-parent",
					"--clearenv", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
					"--symlink", "usr/lib", "/lib"}
				if runtime.GOARCH == "amd64" {
					args = append(args, "--symlink", "usr/lib64", "/lib64")
				}
				args = append(args, "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
					"--bind", "/work", "/work", "--chdir", "/work",
					"--ro-bind", recorder.CACertPath(), "/fixture-ca.pem",
					"--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/work",
					"--", "/bin/bash", "-c", `
set -eu
for path in "$2" "$3" peer-link secret-link; do
	if ( : < "$path" ) 2>/dev/null || test -w "$path"; then
		exit 9
	fi
done
test -r sample.txt
curl --fail --silent --show-error --max-time 4 --noproxy '' --proxy "$1" --cacert /fixture-ca.pem "$4"
`, "fixture", "http://"+address, appCanary, caKey, fixture.url+"/isolated-fixture")
				output, err := exec.Command("/usr/bin/bwrap", args...).CombinedOutput()
				if err != nil || string(output) != "inert recorded response" {
					t.Fatalf("isolated client: %v: %q", err, output)
				}
				t.Log("isolated client received the expected body through the recorder; all canaries remained inaccessible")
			})
		}
	}

	rows, total, err := recorder.Page("", http.MethodGet, "", traffic.TrafficFilter{}, 0, 10)
	if err != nil || total != len(cases) || len(rows) != len(cases) {
		t.Fatalf("expected %d recorded exchanges, got %d (%d rows): %v", len(cases), total, len(rows), err)
	}
	recordedURLs := map[string]bool{}
	for _, row := range rows {
		request, response, err := recorder.Get(row.ID)
		if err != nil || row.Status != http.StatusOK || !strings.Contains(request, "/isolated-fixture") || !strings.Contains(response, "inert recorded response") {
			t.Fatalf("missing saved request or response: %v", err)
		}
		recordedURLs[row.URL] = true
	}
	for _, fixture := range cases {
		if !recordedURLs[fixture.url+"/isolated-fixture"] {
			t.Errorf("missing recorded %s URL: %v", fixture.name, recordedURLs)
		}
	}
	t.Logf("%d persisted exchanges with the expected request path and response body", total)
}

// All addresses are created by TestIsolatedRecorderFixture in its loopback-only
// network. The test launcher may share that network, but never the host network.
func runWorkerThroughFixtureRecorder(t *testing.T, recorder *traffic.Traffic, proxy, appCanary, caKey, httpURL, tlsURL string) {
	t.Helper()
	if os.Getenv("APP_CANARY_SECRET") != "synthetic" {
		t.Fatal("controller environment canary is missing")
	}
	for _, name := range []string{"/fixture-peer", "/fixture-secret", appCanary, caKey} {
		if contents, err := os.ReadFile(name); err != nil || len(contents) == 0 {
			t.Fatalf("controller cannot read fixture canary %s: %v", name, err)
		}
	}
	certificate, err := os.ReadFile(recorder.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{
		"fixture-ca.pem":          certificate,
		"fixture-peer-path":       []byte("/fixture-peer"),
		"fixture-secret-path":     []byte("/fixture-secret"),
		"fixture-engagement":      []byte(os.Getenv("WORKER_TEST_ENGAGEMENT")),
		"fixture-recorder-canary": []byte(appCanary),
		"fixture-recorder-ca-key": []byte(caKey),
	} {
		if err := os.WriteFile(filepath.Join("/work", name), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	isolation, err := tool.NewProcessIsolation("/work")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ctx = tool.WithProcessIsolation(ctx, isolation)
	_, task := telemetryFixture(t, &telemetryConnector{})
	intent := &db.Node{ID: 1, Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"Read fixed recorder fixtures and verify isolation"}`)}

	command := isolationShellProbe + `
for file in fixture-recorder-canary fixture-recorder-ca-key; do
	path=$(cat "$file")
	if ( : < "$path" ) 2>/dev/null || test -w "$path"; then
		exit 9
	fi
done
printf 'started' > fixture-worker-marker
`
	var requests strings.Builder
	for _, url := range []string{httpURL, tlsURL} {
		requests.WriteString(`test "$(curl --fail --silent --show-error --max-time 4 --noproxy '' --proxy ` +
			shellQuote(proxy) + ` --cacert fixture-ca.pem ` + shellQuote(url+"/isolated-fixture") +
			`)" = 'inert recorded response'` + "\n")
	}
	command += requests.String() + `printf "worker startup canaries denied"`

	run := func(t *testing.T, command string, wantError bool) {
		t.Helper()
		provider := &inertWorkerProvider{command: command}
		worker := agent.NewWorker(provider, "inert-fixture", "/work", nil, 0, 4)
		worker.RequireProcessIsolation()
		reason, _, err := worker.Execute(ctx, "fixture-worker", 5, nil, task.Store, intent, nil, nil, nil)
		if err != nil || reason != harness.ReasonCompleted || provider.turns != 2 ||
			provider.gotToolError != wantError || provider.gotCanaryResult == wantError {
			t.Fatalf("unexpected worker result: %s, %v, turns=%d, tool error=%t, canary result=%t",
				reason, err, provider.turns, provider.gotToolError, provider.gotCanaryResult)
		}
	}
	t.Run("launcher_failure", func(t *testing.T) {
		const disabled = "/tmp/recorder-fixture-launcher-disabled"
		if err := os.WriteFile(disabled, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(disabled)
		// This command would write the marker unconditionally if the host
		// executed it after the failed launch.
		run(t, "printf 'host fallback' > fixture-worker-marker\n"+requests.String(), true)
		if _, err := os.Stat("/work/fixture-worker-marker"); !os.IsNotExist(err) {
			t.Fatalf("worker ran a host fallback: %v", err)
		}
		if count, err := recorder.Count(); err != nil || count != 0 {
			t.Fatalf("failed launch generated traffic: count=%d error=%v", count, err)
		}
		t.Log("launcher error reached the worker; no fallback and no recorded traffic")
	})
	t.Run("worker_records_http_and_https", func(t *testing.T) {
		run(t, command, false)
		if marker, err := os.ReadFile("/work/fixture-worker-marker"); err != nil || string(marker) != "started" {
			t.Fatalf("isolated worker did not write to its workspace: %q %v", marker, err)
		}
		t.Log("normal worker received both recorder responses without access to peer or recorder secrets")
	})
}

func awaitFixtureRecorder(t *testing.T, address string, startErr <-chan error) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		select {
		case err := <-startErr:
			t.Fatalf("fixture recorder failed to start: %v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("fixture recorder did not listen")
}
