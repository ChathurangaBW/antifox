package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"antifox/db"
	actool "antifox/engine/tool"
	"antifox/security/processenv"
)

// KaliToolSpec describes one entry in the built-in Kali & ProjectDiscovery CLI
// tool catalog. Each entry is seeded into the PostgreSQL `tools` table as a
// `kind="shell"` environment declaration (bound by default to worker, pentest,
// and auto), and carries dynamic self-installer / updater metadata in `exec` so
// tools are never frozen at an outdated embedded version.
type KaliToolSpec struct {
	Key            string   `json:"key"`
	Binary         string   `json:"binary"`
	Category       string   `json:"category"` // recon | web_discovery | vuln_scan | exploitation | auth_crypto | networking | reverse_engineering
	Description    string   `json:"description"`
	InstallMethod  string   `json:"install_method"`            // github_release | git_script | pip | apt
	GitHubRepo     string   `json:"github_repo,omitempty"`     // owner/repo for github_release or git_script
	GitEntryScript string   `json:"git_entry,omitempty"`       // relative script path inside git repo (for git_script)
	GitInterpreter string   `json:"git_interpreter,omitempty"` // python3 | bash | ruby | perl
	AptPkg         string   `json:"apt_pkg,omitempty"`
	PipPkg         string   `json:"pip_pkg,omitempty"`
	PostInstallCmd string   `json:"post_install_cmd,omitempty"`
	VersionArgs    []string `json:"version_args,omitempty"`
}

// KaliToolStatus reports the live installation status of a catalog tool.
type KaliToolStatus struct {
	Key           string `json:"key"`
	Binary        string `json:"binary"`
	Category      string `json:"category"`
	Installed     bool   `json:"installed"`
	Path          string `json:"path,omitempty"`
	Version       string `json:"version,omitempty"`
	InstallMethod string `json:"install_method"`
	GitHubRepo    string `json:"github_repo,omitempty"`
	Message       string `json:"message,omitempty"`
}

const settingKaliCatalogVersion = "kali_tool_catalog_v2"

// kaliCatalogFingerprint identifies the current catalog contents. Seeding is
// skipped only when the stored fingerprint matches, so adding or editing a
// catalog entry re-seeds automatically instead of requiring a manual version
// bump. Keys are included in order because the catalog order is meaningful.
func kaliCatalogFingerprint() string {
	h := sha256.New()
	for _, sp := range KaliToolCatalog() {
		fmt.Fprintf(h, "%s|%s|%s|%s\n", sp.Key, sp.Binary, sp.Category, sp.InstallMethod)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// settingToolRuntimeInstall is the legacy agent-side policy. Its true value
// never overrides the hard filesystem boundary required by
// InstallOrUpdateKaliTool; false additionally audits early refusals.
const settingToolRuntimeInstall = "tool_runtime_install"

// runtimeToolInstallAllowed reads the legacy policy, not an isolation grant.
func runtimeToolInstallAllowed(pg *db.DB) bool {
	if pg == nil {
		return true
	}
	v, ok, err := pg.GetSetting(settingToolRuntimeInstall)
	if err != nil {
		return true
	}
	return runtimeInstallAllowedValue(v, ok)
}

// runtimeInstallAllowedValue preserves legacy policy semantics; a true value
// does not bypass the independent fail-closed filesystem boundary.
func runtimeInstallAllowedValue(v string, ok bool) bool {
	if !ok {
		return true
	}
	return v == "true" || v == "1"
}

// auditToolInstall records one install/update attempt in the audit log. Agent
// installs change the host toolchain, so they must be attributable even though
// there is no HTTP request to take an actor or IP from.
func auditToolInstall(pg *db.DB, tool, action string, err error) {
	if pg == nil {
		return
	}
	result, message := "success", action+" "+tool
	if err != nil {
		result, message = "fail", message+": "+err.Error()
	}
	pg.RecordAudit("agent", "tool", action, result, "", message, map[string]any{"tool": tool})
}

// refuseToolInstall audits a blocked install/update attempt and returns the
// error shown to the agent. Refusals are the only trace of an agent trying to
// bypass build-time provisioning, so they must be recorded like attempts.
func refuseToolInstall(pg *db.DB, tool, action string) error {
	if pg != nil {
		pg.RecordAudit("agent", "tool", action, "refused", "",
			"runtime tool installation is disabled",
			map[string]any{"tool": tool, "setting": settingToolRuntimeInstall})
	}
	return fmt.Errorf("runtime tool installation is disabled (%s=false); tools must be provisioned by the deployment image. Use action=\"status\" to see what is missing.", settingToolRuntimeInstall)
}

// KaliToolCatalog returns the curated Kali Linux & ProjectDiscovery CLI toolset.
// Descriptions explicitly include structured JSON/JSONL output flags that pair
// with `insert_assets(scan_file=...)` for deterministic graph & asset ingestion.
func KaliToolCatalog() []KaliToolSpec {
	return []KaliToolSpec{
		// ── Reconnaissance & Asset Discovery ──────────────────────────────────
		{
			Key:           "subfinder",
			Binary:        "subfinder",
			Category:      "recon",
			Description:   "Fast passive subdomain enumeration (ProjectDiscovery). Usage: `subfinder -d example.com -silent -json -o subfinder.jsonl`, then call `insert_assets(scan_file=\"subfinder.jsonl\")`.",
			InstallMethod: "github_release",
			GitHubRepo:    "projectdiscovery/subfinder",
			VersionArgs:   []string{"-version"},
		},
		{
			Key:           "dnsx",
			Binary:        "dnsx",
			Category:      "recon",
			Description:   "Fast multi-purpose DNS toolkit and resolver (ProjectDiscovery). Usage: `dnsx -l subdomains.txt -a -cname -resp -silent -json -o dnsx.jsonl`, then call `insert_assets(scan_file=\"dnsx.jsonl\")`.",
			InstallMethod: "github_release",
			GitHubRepo:    "projectdiscovery/dnsx",
			VersionArgs:   []string{"-version"},
		},
		{
			Key:           "naabu",
			Binary:        "naabu",
			Category:      "recon",
			Description:   "Fast SYN/CONNECT port scanner (ProjectDiscovery). Usage: `naabu -host example.com -p - -rate 1000 -silent -json -o naabu.jsonl`, then call `insert_assets(scan_file=\"naabu.jsonl\")`.",
			InstallMethod: "github_release",
			GitHubRepo:    "projectdiscovery/naabu",
			VersionArgs:   []string{"-version"},
		},
		{
			Key:           "httpx",
			Binary:        "httpx",
			Category:      "recon",
			Description:   "HTTP probe & technology fingerprinter (ProjectDiscovery). Usage: `httpx -l targets.txt -status-code -title -tech-detect -follow-redirects -silent -json -o httpx.jsonl`, then call `insert_assets(scan_file=\"httpx.jsonl\")`.",
			InstallMethod: "github_release",
			GitHubRepo:    "projectdiscovery/httpx",
			VersionArgs:   []string{"-version"},
		},
		{
			Key:           "vulnx",
			Binary:        "vulnx",
			Category:      "recon",
			Description:   "CVE intelligence lookup (ProjectDiscovery vulnx, formerly CVEMap): query CVE details and affected products/hosts as JSON for evidence review.",
			InstallMethod: "github_release",
			GitHubRepo:    "projectdiscovery/cvemap",
			VersionArgs:   []string{"-version"},
		},
		{
			Key:           "nmap",
			Binary:        "nmap",
			Category:      "recon",
			Description:   "Network mapper for port scanning, service/version detection, and NSE scripts. Usage: `nmap -sV -sC -T4 -Pn -oN nmap.txt <target>`.",
			InstallMethod: "apt",
			AptPkg:        "nmap",
			VersionArgs:   []string{"--version"},
		},
		{
			Key:            "whatweb",
			Binary:         "whatweb",
			Category:       "recon",
			Description:    "Next-generation web scanner identifying CMS, frameworks, server headers, and versions. Usage: `whatweb -a 3 --color=never <url>`.",
			InstallMethod:  "apt",
			AptPkg:         "whatweb",
			GitHubRepo:     "urbanadventurer/WhatWeb",
			GitEntryScript: "whatweb",
			GitInterpreter: "ruby",
			VersionArgs:    []string{"--version"},
		},
		{
			Key:           "wafw00f",
			Binary:        "wafw00f",
			Category:      "recon",
			Description:   "Web Application Firewall (WAF) fingerprinting tool. Run before aggressive fuzzing to detect Cloudflare/ModSecurity/AWS WAF. Usage: `wafw00f <url>`.",
			InstallMethod: "pip",
			PipPkg:        "wafw00f",
			AptPkg:        "wafw00f",
			VersionArgs:   []string{"--version"},
		},

		// ── Web Crawling, Content & Parameter Discovery ───────────────────────
		{
			Key:           "katana",
			Binary:        "katana",
			Category:      "web_discovery",
			Description:   "Next-generation web crawler with JS parsing (ProjectDiscovery). Usage: `katana -u https://example.com -d 3 -jc -silent -jsonl -o katana.jsonl`, then call `insert_assets(scan_file=\"katana.jsonl\")`.",
			InstallMethod: "github_release",
			GitHubRepo:    "projectdiscovery/katana",
			VersionArgs:   []string{"-version"},
		},
		{
			Key:           "ffuf",
			Binary:        "ffuf",
			Category:      "web_discovery",
			Description:   "Fast web fuzzer for directories, vhosts, and parameters. Usage: `ffuf -u https://example.com/FUZZ -w wordlist.txt -mc 200,204,301,302,307,401,403 -ac -of json -o ffuf.json`, then call `insert_assets(scan_file=\"ffuf.json\")`.",
			InstallMethod: "github_release",
			GitHubRepo:    "ffuf/ffuf",
			AptPkg:        "ffuf",
			VersionArgs:   []string{"-V"},
		},
		{
			Key:           "gobuster",
			Binary:        "gobuster",
			Category:      "web_discovery",
			Description:   "Directory/file, DNS, and vhost busting tool. Usage: `gobuster dir -u https://example.com -w wordlist.txt -q -no-error`.",
			InstallMethod: "github_release",
			GitHubRepo:    "OJ/gobuster",
			AptPkg:        "gobuster",
			VersionArgs:   []string{"version"},
		},
		{
			Key:           "feroxbuster",
			Binary:        "feroxbuster",
			Category:      "web_discovery",
			Description:   "Fast recursive content discovery tool in Rust. Usage: `feroxbuster -u https://example.com -w wordlist.txt --auto-bail --silent`.",
			InstallMethod: "github_release",
			GitHubRepo:    "epi052/feroxbuster",
			VersionArgs:   []string{"--version"},
		},
		{
			Key:           "arjun",
			Binary:        "arjun",
			Category:      "web_discovery",
			Description:   "HTTP parameter discovery suite for finding hidden GET/POST/JSON parameters. Usage: `arjun -u https://example.com/api/ endpoint -oJ arjun.json`.",
			InstallMethod: "pip",
			PipPkg:        "arjun",
			VersionArgs:   []string{"--help"},
		},

		// ── Vulnerability Scanning & Verification ─────────────────────────────
		{
			Key:            "nuclei",
			Binary:         "nuclei",
			Category:       "vuln_scan",
			Description:    "Template-based vulnerability scanner for CVEs, misconfigurations, and exposures (ProjectDiscovery). Usage: `nuclei -u https://example.com -severity critical,high,medium -silent -jsonl -o nuclei.jsonl`.",
			InstallMethod:  "github_release",
			GitHubRepo:     "projectdiscovery/nuclei",
			PostInstallCmd: "nuclei -ut -silent",
			VersionArgs:    []string{"-version"},
		},
		{
			Key:            "nikto",
			Binary:         "nikto",
			Category:       "vuln_scan",
			Description:    "Web server scanner for dangerous files, outdated server software, and misconfigurations. Usage: `nikto -h https://example.com -Tuning 123457890ab -maxtime 180s`.",
			InstallMethod:  "git_script",
			GitHubRepo:     "sullo/nikto",
			GitEntryScript: "program/nikto.pl",
			GitInterpreter: "perl",
			AptPkg:         "nikto",
			VersionArgs:    []string{"-Version"},
		},
		{
			Key:           "dalfox",
			Binary:        "dalfox",
			Category:      "vuln_scan",
			Description:   "Parameter analysis and XSS scanner in Go. Usage: `dalfox url \"https://example.com/search?q=test\" --silence --format json`.",
			InstallMethod: "github_release",
			GitHubRepo:    "hahwul/dalfox",
			VersionArgs:   []string{"version"},
		},
		{
			Key:            "testssl",
			Binary:         "testssl",
			Category:       "vuln_scan",
			Description:    "Comprehensive TLS/SSL cipher, protocol, and cryptographic vulnerability scanner (testssl.sh). Usage: `testssl --quiet --fast https://example.com`.",
			InstallMethod:  "git_script",
			GitHubRepo:     "drwetter/testssl.sh",
			GitEntryScript: "testssl.sh",
			GitInterpreter: "bash",
			VersionArgs:    []string{"--version"},
		},
		{
			Key:           "sslscan",
			Binary:        "sslscan",
			Category:      "vuln_scan",
			Description:   "Fast SSL/TLS cipher suite and certificate scanner. Usage: `sslscan --no-colour example.com:443`.",
			InstallMethod: "apt",
			AptPkg:        "sslscan",
			VersionArgs:   []string{"--version"},
		},

		// ── Exploitation, OOB & Auth/Crypto Verification ──────────────────────
		{
			Key:            "sqlmap",
			Binary:         "sqlmap",
			Category:       "exploitation",
			Description:    "Automatic SQL injection detection and exploitation tool. Always keeps latest upstream rules via git/pip. Usage: `sqlmap -u \"https://example.com/item?id=1\" --batch --random-agent --level=2 --risk=2`.",
			InstallMethod:  "git_script",
			GitHubRepo:     "sqlmapproject/sqlmap",
			GitEntryScript: "sqlmap.py",
			GitInterpreter: "python3",
			AptPkg:         "sqlmap",
			PipPkg:         "sqlmap",
			VersionArgs:    []string{"--version"},
		},
		{
			Key:           "interactsh_client",
			Binary:        "interactsh-client",
			Category:      "exploitation",
			Description:   "Out-of-Band (OOB) interaction client (DNS/HTTP/SMTP callbacks) for confirming blind SSRF, blind XXE, blind RCE, and Log4Shell (ProjectDiscovery). Usage: `interactsh-client -json -o oob.jsonl`.",
			InstallMethod: "github_release",
			GitHubRepo:    "projectdiscovery/interactsh",
			VersionArgs:   []string{"-version"},
		},
		{
			Key:            "jwt_tool",
			Binary:         "jwt_tool",
			Category:       "auth_crypto",
			Description:    "Toolkit for validating, forging, and attacking JSON Web Tokens (alg=none, RS256->HS256 key confusion, weak HMAC keys, kid injection). Usage: `jwt_tool <JWT> -M at`.",
			InstallMethod:  "git_script",
			GitHubRepo:     "ticarpi/jwt_tool",
			GitEntryScript: "jwt_tool.py",
			GitInterpreter: "python3",
			VersionArgs:    []string{"-h"},
		},
		{
			Key:           "hydra",
			Binary:        "hydra",
			Category:      "auth_crypto",
			Description:   "Parallelized network login cracker supporting HTTP forms, Basic Auth, SSH, FTP, MySQL, PostgreSQL, Redis, and SMB. Usage: `hydra -l admin -P pass.txt <target> <service>`.",
			InstallMethod: "apt",
			AptPkg:        "hydra",
			VersionArgs:   []string{"-h"},
		},

		// ── Network Utilities ────────────────────────────────────────────────
		{
			Key:           "dig",
			Binary:        "dig",
			Category:      "networking",
			Description:   "DNS lookup utility (BIND9). Usage: `dig +short example.com A` or `dig @resolver example.com MX`.",
			InstallMethod: "apt",
			AptPkg:        "bind9-dnsutils",
			VersionArgs:   []string{"-v"},
		},
		{
			Key:           "nslookup",
			Binary:        "nslookup",
			Category:      "networking",
			Description:   "Interactive DNS query utility (BIND9). Usage: `nslookup example.com` or `nslookup -type=MX example.com`.",
			InstallMethod: "apt",
			AptPkg:        "bind9-dnsutils",
		},
		{
			Key:           "nc",
			Binary:        "nc",
			Category:      "networking",
			Description:   "Netcat network swiss-army knife for banners, raw TCP/UDP probes, and file transfer. Usage: `nc -nv <target> <port>` or `nc -lvnp 4444`.",
			InstallMethod: "apt",
			AptPkg:        "netcat-openbsd",
			VersionArgs:   []string{"-h"},
		},
		{
			Key:           "tftp",
			Binary:        "tftp",
			Category:      "networking",
			Description:   "Trivial File Transfer Protocol client for fetching or pushing files from TFTP servers. Usage: `tftp <target>` then `get file`.",
			InstallMethod: "apt",
			AptPkg:        "tftp-hpa",
		},
		{
			Key:           "rpcinfo",
			Binary:        "rpcinfo",
			Category:      "networking",
			Description:   "Enumerates portmapper and RPC services (NFS, mountd, ypbind). Usage: `rpcinfo -p <target>`.",
			InstallMethod: "apt",
			AptPkg:        "rpcbind",
		},
		{
			Key:           "ntpdate",
			Binary:        "ntpdate",
			Category:      "networking",
			Description:   "One-shot NTP time query and clock sync client. Usage: `ntpdate -q <target>` to query a time server without changing the clock.",
			InstallMethod: "apt",
			AptPkg:        "ntpsec-ntpdate",
		},
		{
			Key:           "snmpwalk",
			Binary:        "snmpwalk",
			Category:      "networking",
			Description:   "Walks an SNMP MIB tree on a target agent. Usage: `snmpwalk -v2c -c public <target>`.",
			InstallMethod: "apt",
			AptPkg:        "snmp",
		},
		{
			Key:           "snmpget",
			Binary:        "snmpget",
			Category:      "networking",
			Description:   "Reads a single SNMP OID from a target agent. Usage: `snmpget -v2c -c public <target> sysDescr.0`.",
			InstallMethod: "apt",
			AptPkg:        "snmp",
		},
		{
			Key:           "onesixtyone",
			Binary:        "onesixtyone",
			Category:      "networking",
			Description:   "Fast SNMP community-string scanner for host discovery. Usage: `onesixtyone -c community.txt <target>`.",
			InstallMethod: "apt",
			AptPkg:        "onesixtyone",
		},

		// ── Post-exploitation & Reverse Engineering ─────────────────────────
		{
			Key:           "metasploit",
			Binary:        "msfconsole",
			Category:      "exploitation",
			Description:   "Metasploit exploitation framework. Usage: `msfconsole -q -x \"use auxiliary/scanner/ssh/ssh_version; set RHOSTS <target>; run; exit\"` for non-interactive runs.",
			InstallMethod: "apt",
			AptPkg:        "metasploit-framework",
			VersionArgs:   []string{"--version"},
		},
		{
			Key:           "netexec",
			Binary:        "nxc",
			Category:      "exploitation",
			Description:   "Network service exploitation and authentication testing (NetExec, formerly CrackMapExec). Usage: `nxc smb <target> -u user -p pass`.",
			InstallMethod: "apt",
			AptPkg:        "netexec",
			VersionArgs:   []string{"--version"},
		},
		{
			Key:           "certipy",
			Binary:        "certipy",
			Category:      "auth_crypto",
			Description:   "Active Directory Certificate Services enumeration and exploitation toolkit. Usage: `certipy find -u user@corp.local -p pass -dc-ip <dc>`.",
			InstallMethod: "pip",
			PipPkg:        "certipy-ad",
			VersionArgs:   []string{"--version"},
		},
		{
			Key:           "gdb",
			Binary:        "gdb",
			Category:      "reverse_engineering",
			Description:   "GNU debugger for binary analysis and exploit development. Usage: `gdb -q ./binary`, `checksec`, `info functions`.",
			InstallMethod: "apt",
			AptPkg:        "gdb",
			VersionArgs:   []string{"--version"},
		},
		{
			Key:           "radare2",
			Binary:        "r2",
			Category:      "reverse_engineering",
			Description:   "Reverse engineering framework and disassembler. Usage: `r2 -A ./binary` then `afl`, `pdf @ main`.",
			InstallMethod: "apt",
			AptPkg:        "radare2",
			VersionArgs:   []string{"-v"},
		},
		{
			Key:           "binwalk",
			Binary:        "binwalk",
			Category:      "reverse_engineering",
			Description:   "Firmware and binary blob analysis for embedded files and compression signatures. Usage: `binwalk -e firmware.bin`.",
			InstallMethod: "apt",
			AptPkg:        "binwalk",
			VersionArgs:   []string{"--version"},
		},
		{
			Key:           "strace",
			Binary:        "strace",
			Category:      "reverse_engineering",
			Description:   "Traces system calls and signals of a process. Usage: `strace -f -s 200 ./binary`.",
			InstallMethod: "apt",
			AptPkg:        "strace",
			VersionArgs:   []string{"-V"},
		},
		{
			Key:           "ltrace",
			Binary:        "ltrace",
			Category:      "reverse_engineering",
			Description:   "Traces library calls of a process. Usage: `ltrace -f -s 200 ./binary`.",
			InstallMethod: "apt",
			AptPkg:        "ltrace",
			VersionArgs:   []string{"-V"},
		},
		{
			Key:           "binutils",
			Binary:        "objdump",
			Category:      "reverse_engineering",
			Description:   "Binary utilities (objdump, readelf, nm, strings, addr2line) for ELF inspection. Usage: `objdump -d ./binary | less` or `readelf -h ./binary`.",
			InstallMethod: "apt",
			AptPkg:        "binutils",
			VersionArgs:   []string{"--version"},
		},
		{
			Key:           "file",
			Binary:        "file",
			Category:      "reverse_engineering",
			Description:   "Identifies file types from magic bytes. Usage: `file <path>`.",
			InstallMethod: "apt",
			AptPkg:        "file",
			VersionArgs:   []string{"--version"},
		},
		{
			Key:           "upx",
			Binary:        "upx",
			Category:      "reverse_engineering",
			Description:   "Executable packer and unpacker used for payload compression and unpacking. Usage: `upx -d ./packed` or `upx ./binary`.",
			InstallMethod: "apt",
			AptPkg:        "upx-ucl",
			VersionArgs:   []string{"--version"},
		},
	}
}

// LookupKaliSpec finds a catalog spec by tool key or binary name.
func LookupKaliSpec(name string) (KaliToolSpec, bool) {
	q := strings.ToLower(strings.TrimSpace(name))
	q = strings.ReplaceAll(q, "-", "_")
	for _, sp := range KaliToolCatalog() {
		if sp.Key == q || strings.ReplaceAll(strings.ToLower(sp.Binary), "-", "_") == q {
			return sp, true
		}
	}
	return KaliToolSpec{}, false
}

// ensureKaliBinDir prepares `<dataDir>/bin` and `<dataDir>/tools`, writes the
// standalone `antifox-tool` CLI self-installer script into `<dataDir>/bin`, and
// prepends `<dataDir>/bin` and `$HOME/.local/bin` to the process PATH so any
// tool installed on demand is immediately available to Bash, shell_open, and
// child processes across container restarts.
func ensureKaliBinDir(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = filepath.Join(os.TempDir(), "antifox-data")
	}
	binDir := filepath.Join(dataDir, "bin")
	toolsDir := filepath.Join(dataDir, "tools")
	_ = os.MkdirAll(binDir, 0o755)
	_ = os.MkdirAll(toolsDir, 0o755)

	// Write the standalone `antifox-tool` CLI helper into binDir so agents and
	// operators can also run `antifox-tool status|install|update <tool>` in Bash.
	cliPath := filepath.Join(binDir, "antifox-tool")
	_ = os.WriteFile(cliPath, []byte(antifoxToolCLIScript), 0o755)

	// Install any scanner binaries bundled with the distribution package
	// (<exeDir>/tools, shipped in release ZIPs and the Docker image) into
	// binDir so a fresh install has its tools ready with no network step.
	installBundledTools(binDir)

	// Prepend binDir and ~/.local/bin to PATH idempotently.
	curPath := os.Getenv("PATH")
	parts := filepath.SplitList(curPath)
	has := func(dir string) bool {
		for _, p := range parts {
			if filepath.Clean(p) == filepath.Clean(dir) {
				return true
			}
		}
		return false
	}
	var prepend []string
	if absBin, err := filepath.Abs(binDir); err == nil && !has(absBin) {
		prepend = append(prepend, absBin)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		localBin := filepath.Join(home, ".local", "bin")
		if !has(localBin) {
			prepend = append(prepend, localBin)
		}
	}
	if len(prepend) > 0 {
		newPath := strings.Join(prepend, string(os.PathListSeparator))
		if curPath != "" {
			newPath += string(os.PathListSeparator) + curPath
		}
		_ = os.Setenv("PATH", newPath)
	}
	return binDir
}

// installBundledTools copies scanner binaries shipped in the distribution
// package's tools/ directory (beside the executable — the only trusted
// location) into binDir. Only the six bundled tool names are considered,
// symlink entries are ignored, and VERSIONS.txt hashes are verified when
// present. Replacement across package upgrades is hash-based: a bundled
// tool is replaced only while the installed copy still matches the hash
// AntiFox recorded when it installed it (.bundled-hashes). A tool with no
// record, or whose bytes were changed locally, is preserved — never
// overwritten or downgraded. Legacy v2.1.21/v2.1.22 installs recorded only
// a version (.bundled-versions): a hash baseline is adopted only for
// copies whose bytes match a trusted hash (the previous bundle's
// tools.old/VERSIONS.txt, or the embedded published v2.1.22 hashes) —
// version output from the installed file is never trusted or executed.
// Bundled nuclei-templates.zip is extracted to ~/nuclei-templates and
// tracked per file (.bundled-templates-manifest) so upgrades update,
// add and remove managed templates while preserving local modifications
// and custom files. sqlmap ships the same way (tools/sqlmap.zip):
// extracted to <binDir>/sqlmap-lib with a generated `sqlmap` launcher.
func installBundledTools(binDir string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	installBundledToolsFrom(filepath.Dir(exe), binDir)
}

var bundledToolNames = map[string]bool{
	"nuclei": true, "subfinder": true, "httpx": true,
	"katana": true, "naabu": true, "vulnx": true,
}

func parseBundledManifest(dir string) (versions, hashes map[string]string) {
	versions, hashes = map[string]string{}, map[string]string{}
	data, err := os.ReadFile(filepath.Join(dir, "VERSIONS.txt"))
	if err != nil {
		return versions, hashes
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if strings.HasSuffix(key, ".sha256") {
			hashes[strings.TrimSuffix(key, ".sha256")] = value
		} else {
			versions[key] = value
		}
	}
	return versions, hashes
}

const (
	bundledVersionsFile          = ".bundled-versions"
	bundledHashesFile            = ".bundled-hashes"
	bundledTemplatesFile         = ".bundled-templates"
	bundledTemplatesManifestFile = ".bundled-templates-manifest"
)

func readRecordFile(path string) map[string]string {
	record := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return record
	}
	for _, line := range strings.Split(string(data), "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			record[key] = value
		}
	}
	return record
}

func writeRecordFile(path string, record map[string]string) {
	keys := make([]string, 0, len(record))
	for key := range record {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&b, "%s=%s\n", key, record[key])
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".record-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(b.String()); err != nil {
		tmp.Close()
		return
	}
	if err := tmp.Close(); err == nil {
		_ = os.Rename(tmpName, path)
	}
}

// preservedLogOnce throttles "preserved your copy" logs: the installer runs
// on every tools-list request, so a permanently preserved tool must not
// spam the log on each call. Keys include the bundled version/hash in
// play, so a later package upgrade logs again once.
var preservedLogOnce sync.Map

func logPreservedOnce(key, format string, args ...any) {
	if _, seen := preservedLogOnce.LoadOrStore(key, struct{}{}); seen {
		return
	}
	log.Printf(format, args...)
}

// legacyBundledHashes are the SHA-256 of the six bundled tool
// binaries in the published v2.1.22 release packages, per
// platform (from each package's tools/VERSIONS.txt). They are
// the trust baseline for adopting legacy version-only records
// (v2.1.21/v2.1.22 installs wrote .bundled-versions but no
// hashes): an installed copy is treated as bundle-managed
// only when its bytes match these hashes — or the hashes in
// the previous bundle's tools.old/VERSIONS.txt (see
// legacyTrustedHash). A locally modified binary can print any
// version string, so version output is never trusted.
var legacyBundledHashes = map[string]map[string]string{
	"darwin/amd64": {
		"nuclei":    "210c3a197ff53659af7905e2363391664c41755d0569a0ab0566e9884b811ad1",
		"subfinder": "d955da837d78dfdc0736a3b7c20f0566b95a248ce047f4e34395a050394aa6b2",
		"httpx":     "77d8781d9830f18faedb5aa0328070a08760d25b2f863677329ee74d2b66c4d4",
		"katana":    "f7378c4c26c8df36529588c1b89f805b2938f3b3ca0e9c921ca02aea76a1e6e4",
		"naabu":     "b00ee18a3c8cee2f2c17529a00fbbea0e43ebb2a73695bf7ff5c0bcffc81e8da",
		"vulnx":     "3f562879e3e678f1ce149973f4d44d6891f984baf6669b106a98dbc7385656b4",
	},
	"darwin/arm64": {
		"nuclei":    "f427ae885dcd60be25cf27c34a416ef18a803b29e153d5568057d7b6012a454d",
		"subfinder": "ddef1d9d1eb6659987d3685b49fdf4a8680be4b4dbf14545d5c25a8aba436f92",
		"httpx":     "1271cb3f416016ef1b4d0105c3eadd86ae84ec3ac257d3ae0b83bb98fa74fdbf",
		"katana":    "0638a12261511ccfd12acbeb8d71f76dabe5f4baa4b3dc200409df4d4a86551c",
		"naabu":     "9254f50ffde1202ff6b181affea34e61a9313562092c1fd99c378c571bc0162d",
		"vulnx":     "846e114fd98545525f1d441cd0d28456ebe7f936e0c0c223fa9f50465a073b1d",
	},
	"linux/amd64": {
		"nuclei":    "c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251",
		"subfinder": "bf4ad8590702b0bb92be9b3be185f96a230b047c9b97f2831cf8914344f0b15a",
		"httpx":     "c7cb77a48c3666d02b5a972da948ac9c7d55277422415a9c5787c17fb40c43b9",
		"katana":    "8e9a8abe00a7bfa5d1408704ae70286661612bae0b4cdcc4640b0ae6be978228",
		"naabu":     "db3f4a827af78e4cf9f1b67742e1a5461ae2fe1f63e085cd7119eea6f8800635",
		"vulnx":     "b6ab552b90410ac9a85b5bd5d6d0917626a0b9ae48ac846256e79170049784d0",
	},
	"linux/arm64": {
		"nuclei":    "f27098e0be0cc370af52274611608ad61896d7f0a024e35b136327d39e725477",
		"subfinder": "e6a8fb863f26315b8ab79a956d79847fd91970045979c374874e0755cabe7588",
		"httpx":     "f38e8bddbcd3cf4e60a583e3f045467049e53f503b2743cf7a0495912d5a14a9",
		"katana":    "08ff7ff7b0c1203e974f3e17a0b4e24940b948e7291137abd0918217fdec5332",
		"naabu":     "5af5533b48f413ff08f68b2ed724e3e44cf532fe788d71c5be9498d663d7a545",
		"vulnx":     "b4f268f78d256a01f703f74188cb7daedcca5ea5bb437903f62a8d93ab511258",
	},
	"windows/amd64": {
		"nuclei":    "73d5e5b0dde9ea5d5fc15dcc34c756148ccae20dc431a21e611af11b8649b480",
		"subfinder": "163c509636aaea3d333c5f3119fd9152cf661d7aef7212522509c14aa20475c6",
		"httpx":     "b7d21ca3003c24b261bef79b610834431bd2c6f1ce88b73558335c7296e273de",
		"katana":    "8b3d145db473a3a24f1559c2f25cb8415aa9930e516cee1d9ee81a9fac3eb05d",
		"naabu":     "2867cdfafa95160c2123cd778da571032a25f48bbc5c9e83149fbb3ca590b1d8",
		"vulnx":     "3508518f29585cf3bd263056bd95ada60733b8e00e5a015299b98e86010ace66",
	},
}

// legacyTrustedHash returns the trusted SHA-256 baseline for a
// legacy-recorded tool: the previous bundle generation's
// manifest (tools.old/VERSIONS.txt beside the executable)
// when present, else the embedded published v2.1.22 hashes
// for this platform. Empty means no trusted baseline exists.
func legacyTrustedHash(toolName string, prevHashes map[string]string) string {
	if h := prevHashes[toolName]; h != "" {
		return h
	}
	if byTool, ok := legacyBundledHashes[runtime.GOOS+"/"+runtime.GOARCH]; ok {
		return byTool[toolName]
	}
	return ""
}
func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func installBundledToolsFrom(exeDir, binDir string) {
	dir := filepath.Join(exeDir, "tools")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	versions, hashes := parseBundledManifest(dir)
	_, prevHashes := parseBundledManifest(filepath.Join(exeDir, "tools.old"))
	vRecord := readRecordFile(filepath.Join(binDir, bundledVersionsFile))
	hRecord := readRecordFile(filepath.Join(binDir, bundledHashesFile))
	vChanged, hChanged := false, false
	setVersion := func(tool, ver string) {
		if ver != "" && vRecord[tool] != ver {
			vRecord[tool] = ver
			vChanged = true
		}
	}
	setHash := func(tool, h string) {
		if h != "" && hRecord[tool] != h {
			hRecord[tool] = h
			hChanged = true
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		toolName := strings.TrimSuffix(name, ".exe")
		if !bundledToolNames[toolName] {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue // regular files only; symlinks/dirs are never installed
		}
		src := filepath.Join(dir, name)
		dest := filepath.Join(binDir, name)
		bundledVer := versions[toolName]
		bundledHash := hashes[toolName]
		if _, err := os.Stat(dest); err == nil {
			recordedVer := vRecord[toolName]
			recordedHash := hRecord[toolName]
			// Steady state: same bundled version recorded with its hash.
			// No file reads at all — startup/tools-list checks stay cheap.
			if bundledVer != "" && recordedVer == bundledVer && recordedHash != "" {
				continue
			}
			if recordedVer == "" && recordedHash == "" {
				continue // user-installed tool: never overwrite it
			}
			destHash, herr := fileSHA256Hex(dest)
			if herr != nil {
				continue
			}
			if recordedHash != "" {
				if destHash != recordedHash {
					// Installed by the bundle, then changed locally: the
					// local copy wins across every later package upgrade.
					logPreservedOnce("hash-preserve:"+toolName+":"+bundledVer+":"+recordedHash,
						"[kali-tools] bundled tool %s was modified locally; preserving your copy over bundled %s", toolName, bundledVer)
					continue
				}
				// Managed and untouched: safe to update to this bundle.
				if bundledHash != "" && destHash == bundledHash {
					setVersion(toolName, bundledVer) // bytes already current; sync the record
					continue
				}
			} else {
				// Legacy v2.1.21/v2.1.22 record: version recorded, no
				// hash baseline. Adoption requires trusted bytes —
				// never execution of the installed file: a locally
				// modified binary can print any version string.
				if bundledHash != "" && destHash == bundledHash {
					// Byte-identical to this bundle: adopt baseline.
					setHash(toolName, destHash)
					setVersion(toolName, bundledVer)
					continue
				}
				trusted := legacyTrustedHash(toolName, prevHashes)
				if trusted == "" || !strings.EqualFold(destHash, trusted) {
					logPreservedOnce("legacy-untrusted:"+toolName+":"+bundledVer+":"+recordedVer,
						"[kali-tools] local %s does not match any trusted bundled hash (recorded %s); preserving your copy over bundled %s", toolName, recordedVer, bundledVer)
					continue
				}
				// Untouched legacy bundle copy: managed. Fall through
				// to install the current bundle (the hash record is
				// re-baselined to the new bytes below).
			}
		}
		// A copy may happen now: verify the bundled bytes against
		// VERSIONS.txt first (steady-state checks never reach here).
		if bundledHash != "" {
			got, err := fileSHA256Hex(src)
			if err != nil || !strings.EqualFold(got, bundledHash) {
				log.Printf("[kali-tools] bundled tool %s failed VERSIONS.txt hash check, skipping", name)
				continue
			}
		}
		if _, srcHash := installBundledFile(src, dest); srcHash != "" {
			setHash(toolName, srcHash)
			setVersion(toolName, bundledVer)
		}
	}
	if vChanged {
		writeRecordFile(filepath.Join(binDir, bundledVersionsFile), vRecord)
	}
	if hChanged {
		writeRecordFile(filepath.Join(binDir, bundledHashesFile), hRecord)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		installBundledTemplates(filepath.Join(dir, "nuclei-templates.zip"), filepath.Join(home, "nuclei-templates"), binDir, hashes)
	}
	installBundledSQLMap(filepath.Join(dir, "sqlmap.zip"), binDir, hashes)
}

// installBundledFile copies src to dest atomically (temp file + rename in
// the destination directory) and returns whether a copy happened plus the
// SHA-256 of src's bytes. When dest already holds identical bytes it
// returns (false, hash) so the caller can still record the baseline. On
// any failure it returns (false, "") so no baseline is recorded for bytes
// that were not installed.
func installBundledFile(src, dest string) (bool, string) {
	data, err := os.ReadFile(src)
	if err != nil {
		log.Printf("[kali-tools] read bundled tool %s failed: %v", src, err)
		return false, ""
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if existing, err := os.ReadFile(dest); err == nil && bytes.Equal(existing, data) {
		return false, hash
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".bundled-*")
	if err != nil {
		log.Printf("[kali-tools] install bundled tool %s failed: %v", dest, err)
		return false, ""
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		log.Printf("[kali-tools] install bundled tool %s failed: %v", dest, err)
		return false, ""
	}
	_ = tmp.Chmod(0o755)
	if err := tmp.Close(); err != nil {
		log.Printf("[kali-tools] install bundled tool %s failed: %v", dest, err)
		return false, ""
	}
	if err := os.Rename(tmpName, dest); err != nil {
		log.Printf("[kali-tools] install bundled tool %s failed: %v", dest, err)
		return false, ""
	}
	log.Printf("[kali-tools] installed bundled tool %s -> %s", filepath.Base(dest), dest)
	return true, hash
}

// ── Managed bundled trees (nuclei-templates, sqlmap) ──────────────────────
//
// Both ship as upstream source archives in tools/ and are installed as
// trees whose every file is individually tracked, so package upgrades can
// update/add/remove managed files while preserving local modifications
// and custom files. Records live in binDir next to the tool records:
// .bundled-templates{,-manifest} and .bundled-sqlmap{,-manifest}.

const (
	bundledSQLMapFile         = ".bundled-sqlmap"
	bundledSQLMapManifestFile = ".bundled-sqlmap-manifest"
	sqlmapTreeDirName         = "sqlmap-lib"
	sqlmapWrapperName         = "sqlmap"
)

// managedTreeSpec parameterizes manageBundledTree for one bundled archive.
type managedTreeSpec struct {
	label        string // log noun: "nuclei-templates" / "sqlmap"
	zipKey       string // VERSIONS.txt key: "nuclei-templates" / "sqlmap"
	manifestFile string // per-file hash record in binDir
	recordFile   string // archive-hash record in binDir
}

func (s managedTreeSpec) archiveName() string { return s.zipKey + ".zip" }

var (
	specTemplates = managedTreeSpec{
		label:        "nuclei-templates",
		zipKey:       "nuclei-templates",
		manifestFile: bundledTemplatesManifestFile,
		recordFile:   bundledTemplatesFile,
	}
	specSQLMap = managedTreeSpec{
		label:        "sqlmap",
		zipKey:       "sqlmap",
		manifestFile: bundledSQLMapManifestFile,
		recordFile:   bundledSQLMapFile,
	}
)

// installBundledTemplates manages the bundled nuclei-templates tree at
// target (see manageBundledTree).
func installBundledTemplates(zipPath, target, binDir string, hashes map[string]string) {
	manageBundledTree(zipPath, target, binDir, hashes, specTemplates)
}

// installBundledSQLMap manages the bundled sqlmap tree at
// <binDir>/sqlmap-lib and ensures the catalog `sqlmap` binary resolves:
// upstream sqlmap is a Python source tree (no single binary), so the
// installer generates a small launcher <binDir>/sqlmap that runs the
// tree's sqlmap.py with python3 (sqlmap.bat on Windows). An existing
// launcher — e.g. a git-installed sqlmap helper wrapper — is never
// overwritten. Requires python3 on PATH at scan time, same as the
// existing git_script catalog installer.
func installBundledSQLMap(zipPath, binDir string, hashes map[string]string) {
	manageBundledTree(zipPath, filepath.Join(binDir, sqlmapTreeDirName), binDir, hashes, specSQLMap)
	ensureSQLMapWrapper(binDir)
}

// ensureSQLMapWrapper creates the sqlmap launcher next to the managed
// tree when the tree's entry point exists and no launcher is present yet.
// It never overwrites an existing file: that file is the user's (or an
// older git installer's) launcher and keeps working against its own tree.
func ensureSQLMapWrapper(binDir string) {
	entry := filepath.Join(binDir, sqlmapTreeDirName, "sqlmap.py")
	if info, err := os.Stat(entry); err != nil || !info.Mode().IsRegular() {
		return
	}
	if runtime.GOOS == "windows" {
		wrapper := filepath.Join(binDir, sqlmapWrapperName+".bat")
		if _, err := os.Stat(wrapper); err == nil {
			return
		}
		content := "@echo off\r\npython \"%~dp0sqlmap-lib\\sqlmap.py\" %*\r\n"
		if writeFileAtomic(wrapper, []byte(content), 0o644) {
			log.Printf("[kali-tools] installed sqlmap launcher -> %s", wrapper)
		}
		return
	}
	wrapper := filepath.Join(binDir, sqlmapWrapperName)
	if _, err := os.Stat(wrapper); err == nil {
		return
	}
	content := "#!/bin/sh\ndir=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\nexec python3 \"$dir/sqlmap-lib/sqlmap.py\" \"$@\"\n"
	if writeFileAtomic(wrapper, []byte(content), 0o755) {
		log.Printf("[kali-tools] installed sqlmap launcher -> %s", wrapper)
	}
}

func writeFileAtomic(path string, content []byte, perm os.FileMode) bool {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".bundled-*")
	if err != nil {
		log.Printf("[kali-tools] create %s failed: %v", path, err)
		return false
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		log.Printf("[kali-tools] write %s failed: %v", path, err)
		return false
	}
	_ = tmp.Chmod(perm)
	if err := tmp.Close(); err != nil {
		log.Printf("[kali-tools] write %s failed: %v", path, err)
		return false
	}
	if err := os.Rename(tmpName, path); err != nil {
		log.Printf("[kali-tools] install %s failed: %v", path, err)
		return false
	}
	return true
}

// manageBundledTree installs/upgrades one managed bundled archive tree at
// target. GitHub archives wrap everything in a single top-level folder,
// which is stripped; path-traversal and non-regular entries are rejected
// and total extracted size is capped.
//
//   - target missing: extract to a staging sibling, then rename into
//     place and record the per-file manifest plus the archive hash.
//   - target present with a manifest: steady state (recorded archive hash
//     still matches VERSIONS.txt) costs only two small record reads. On a
//     package upgrade the new archive is staged and verified first, then
//     applied per file: unmodified managed files update, managed files
//     removed upstream are deleted, locally modified files and custom
//     files are preserved.
//   - target present without a manifest (pre-bundle install, or a
//     v2.1.21/v2.1.22 templates extraction, which recorded nothing):
//     left entirely untouched. Deleting the directory lets the next
//     start adopt the bundled tree as managed.
func manageBundledTree(zipPath, target, binDir string, hashes map[string]string, spec managedTreeSpec) {
	if _, err := os.Stat(zipPath); err != nil {
		return
	}
	wantSha := hashes[spec.zipKey]
	manifest := readRecordFile(filepath.Join(binDir, spec.manifestFile))
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		if err == nil {
			logPreservedOnce(spec.zipKey+"-notdir:"+target,
				"[kali-tools] %s exists and is not a directory; leaving it alone", target)
			return
		}
		installFreshManagedTree(zipPath, target, binDir, wantSha, spec)
		return
	}
	if len(manifest) == 0 {
		logPreservedOnce(spec.zipKey+"-unmanaged:"+target,
			"[kali-tools] existing %s at %s has no bundle record; leaving it untouched (delete it to adopt the bundled %s)", spec.label, target, spec.label)
		return
	}
	zipSha := wantSha
	if zipSha == "" {
		h, err := fileSHA256Hex(zipPath)
		if err != nil {
			log.Printf("[kali-tools] hash bundled %s failed: %v", spec.archiveName(), err)
			return
		}
		zipSha = h
	}
	record := readRecordFile(filepath.Join(binDir, spec.recordFile))
	if record["zip_sha256"] == zipSha {
		return // steady state: managed tree already at this archive's version
	}
	updateManagedTree(zipPath, target, binDir, zipSha, manifest, spec)
}

// verifiedManagedZipSHA returns the archive's SHA-256, verifying it
// against wantSha when the manifest carries one.
func verifiedManagedZipSHA(zipPath, wantSha string, spec managedTreeSpec) (string, bool) {
	h, err := fileSHA256Hex(zipPath)
	if err != nil {
		log.Printf("[kali-tools] hash bundled %s failed: %v", spec.archiveName(), err)
		return "", false
	}
	if wantSha != "" && !strings.EqualFold(h, wantSha) {
		log.Printf("[kali-tools] bundled %s failed VERSIONS.txt hash check, skipping", spec.archiveName())
		return "", false
	}
	return h, true
}

func installFreshManagedTree(zipPath, target, binDir, wantSha string, spec managedTreeSpec) {
	zipSha, ok := verifiedManagedZipSHA(zipPath, wantSha, spec)
	if !ok {
		return
	}
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		log.Printf("[kali-tools] create %s parent %s failed: %v", spec.label, parent, err)
		return
	}
	staging, err := os.MkdirTemp(parent, ".bundled-tree-staging-*")
	if err != nil {
		log.Printf("[kali-tools] create %s staging dir failed: %v", spec.label, err)
		return
	}
	defer os.RemoveAll(staging)
	manifest, count, err := extractBundledArchiveTree(zipPath, staging)
	if err != nil {
		log.Printf("[kali-tools] extract bundled %s failed: %v", spec.label, err)
		return
	}
	if count == 0 {
		log.Printf("[kali-tools] bundled %s archive has no files, skipping", spec.archiveName())
		return
	}
	if err := os.Rename(staging, target); err != nil {
		log.Printf("[kali-tools] install bundled %s failed: %v", spec.label, err)
		return
	}
	writeRecordFile(filepath.Join(binDir, spec.manifestFile), manifest)
	writeRecordFile(filepath.Join(binDir, spec.recordFile), map[string]string{"zip_sha256": zipSha})
	log.Printf("[kali-tools] installed bundled %s (%d files) -> %s", spec.label, count, target)
}

// extractBundledArchiveTree extracts a bundled archive zip into destDir
// (which must already exist), stripping the archive's top-level folder.
// It returns a manifest of slash-separated relative paths to the SHA-256
// of each extracted file. Any entry error aborts the whole extraction so
// callers never apply a partially staged tree.
func extractBundledArchiveTree(zipPath, destDir string) (map[string]string, int, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, 0, err
	}
	defer zr.Close()
	manifest := map[string]string{}
	var total int64
	count := 0
	for _, f := range zr.File {
		slash := strings.Index(f.Name, "/")
		if slash < 0 {
			continue
		}
		rel := f.Name[slash+1:]
		if rel == "" {
			continue
		}
		dest, err := filepath.Localize(rel)
		if err != nil {
			continue // path-traversal entry
		}
		full := filepath.Join(destDir, dest)
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(full, 0o755)
			continue
		}
		if !f.FileInfo().Mode().IsRegular() {
			continue // symlinks/devices in the archive are never materialized
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return nil, 0, err
		}
		rc, err := f.Open()
		if err != nil {
			return nil, 0, fmt.Errorf("read %s: %w", f.Name, err)
		}
		out, err := os.OpenFile(full, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			rc.Close()
			return nil, 0, err
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(rc, (512<<20)+1))
		rc.Close()
		out.Close()
		if copyErr != nil {
			return nil, 0, fmt.Errorf("unzip %s: %w", f.Name, copyErr)
		}
		if n > 512<<20 {
			return nil, 0, fmt.Errorf("archived file %s exceeds size cap", rel)
		}
		total += n
		if total > 2<<30 {
			return nil, 0, fmt.Errorf("bundled archive exceeds total size cap")
		}
		manifest[filepath.ToSlash(dest)] = hex.EncodeToString(h.Sum(nil))
		count++
	}
	return manifest, count, nil
}

// updateManagedTree applies a new bundled archive to the managed tree at
// target. The archive is staged and hash-verified before anything is
// touched; application is then per file (see manageBundledTree). Files
// the bundle staged but the user replaced or created locally keep their
// local bytes and their old manifest baseline, so future upgrades keep
// preserving them too.
func updateManagedTree(zipPath, target, binDir, zipSha string, manifest map[string]string, spec managedTreeSpec) {
	if _, ok := verifiedManagedZipSHA(zipPath, zipSha, spec); !ok {
		return // existing managed tree stays exactly as it is
	}
	parent := filepath.Dir(target)
	staging, err := os.MkdirTemp(parent, ".bundled-tree-staging-*")
	if err != nil {
		log.Printf("[kali-tools] create %s staging dir failed: %v", spec.label, err)
		return
	}
	defer os.RemoveAll(staging)
	staged, count, err := extractBundledArchiveTree(zipPath, staging)
	if err != nil {
		log.Printf("[kali-tools] stage bundled %s update failed: %v", spec.label, err)
		return
	}
	var updated, added, removed, preserved int
	for rel, stagedHash := range staged {
		relOS := filepath.FromSlash(rel)
		destPath := filepath.Join(target, relOS)
		stagedPath := filepath.Join(staging, relOS)
		if baseHash, managed := manifest[rel]; managed {
			if cur, herr := fileSHA256Hex(destPath); herr == nil && cur != baseHash {
				preserved++
				logPreservedOnce(spec.zipKey+"-modified:"+rel,
					"[kali-tools] bundled %s file %s was modified locally; preserving your copy", spec.label, rel)
				continue
			}
			if err := copyFileAtomic(stagedPath, destPath); err != nil {
				log.Printf("[kali-tools] update bundled %s file %s failed: %v", spec.label, rel, err)
				continue
			}
			manifest[rel] = stagedHash
			updated++
			continue
		}
		if _, err := os.Stat(destPath); err == nil {
			preserved++
			logPreservedOnce(spec.zipKey+"-custom:"+target+":"+rel,
				"[kali-tools] existing %s file %s is not from the bundle; preserving your file", spec.label, rel)
			continue
		}
		if err := copyFileAtomic(stagedPath, destPath); err != nil {
			log.Printf("[kali-tools] add bundled %s file %s failed: %v", spec.label, rel, err)
			continue
		}
		manifest[rel] = stagedHash
		added++
	}
	for rel, baseHash := range manifest {
		if _, inStaged := staged[rel]; inStaged {
			continue
		}
		destPath := filepath.Join(target, filepath.FromSlash(rel))
		cur, herr := fileSHA256Hex(destPath)
		if herr != nil {
			delete(manifest, rel) // already gone locally
			continue
		}
		if cur != baseHash {
			preserved++
			logPreservedOnce(spec.zipKey+"-removed-modified:"+rel,
				"[kali-tools] upstream removed %s file %s but your copy was modified; keeping it", spec.label, rel)
			continue
		}
		if err := os.Remove(destPath); err == nil {
			removed++
			delete(manifest, rel)
			pruneEmptyTreeDirs(filepath.Dir(destPath), target)
		}
	}
	writeRecordFile(filepath.Join(binDir, spec.manifestFile), manifest)
	writeRecordFile(filepath.Join(binDir, spec.recordFile), map[string]string{"zip_sha256": zipSha})
	log.Printf("[kali-tools] updated bundled %s (%d bundled files, %d updated, %d added, %d removed, %d preserved) -> %s", spec.label, count, updated, added, removed, preserved, target)
}

// copyFileAtomic copies src to dest via a temp file in dest's directory
// plus rename, so dest is never observed half-written.
func copyFileAtomic(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".bundled-file-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	_ = tmp.Chmod(0o644)
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dest)
}

// pruneEmptyTreeDirs removes dir and its parents while they are empty,
// stopping at (and never removing) root.
func pruneEmptyTreeDirs(dir, root string) {
	root = filepath.Clean(root)
	for dir = filepath.Clean(dir); dir != root && strings.HasPrefix(dir, root+string(os.PathSeparator)); dir = filepath.Dir(dir) {
		if err := os.Remove(dir); err != nil {
			return
		}
	}
}

// seedKaliToolCatalog seeds the curated Kali & ProjectDiscovery CLI tool catalog
// into the PostgreSQL `tools` table as `kind="shell"` rows (system=false, so
// operators can edit, disable, or delete them in the UI) once per catalog
// fingerprint. Uses ON CONFLICT (key) DO NOTHING so existing custom tools are
// never clobbered, while newly added catalog entries still appear on upgrade.
func (s *Server) seedKaliToolCatalog() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	ensureKaliBinDir(s.dataDir)
	fingerprint := kaliCatalogFingerprint()
	if v, _, _ := s.m.pg.GetSetting(settingKaliCatalogVersion); v == fingerprint {
		return
	}
	defaultAgents := []string{"worker", "pentest", "auto"}
	seeded := 0
	for _, sp := range KaliToolCatalog() {
		if exist, _ := s.m.pg.GetTool(sp.Key); exist != nil {
			continue
		}
		execMeta, _ := json.Marshal(map[string]any{
			"binary":           sp.Binary,
			"category":         sp.Category,
			"install_method":   sp.InstallMethod,
			"github_repo":      sp.GitHubRepo,
			"git_entry":        sp.GitEntryScript,
			"git_interpreter":  sp.GitInterpreter,
			"apt_pkg":          sp.AptPkg,
			"pip_pkg":          sp.PipPkg,
			"post_install_cmd": sp.PostInstallCmd,
		})
		err := s.m.pg.CreateCustomTool(&db.Tool{
			Key:         sp.Key,
			Description: sp.Description,
			Schema:      json.RawMessage("{}"),
			Agents:      defaultAgents,
			Enabled:     true,
			Kind:        "shell",
			Exec:        execMeta,
			Deferred:    false,
		})
		if err != nil {
			log.Printf("[kali-tools] seed %s failed: %v", sp.Key, err)
			continue
		}
		seeded++
	}
	_ = s.m.pg.SetSetting(settingKaliCatalogVersion, fingerprint)
	if seeded > 0 {
		log.Printf("[kali-tools] Seeded %d Kali/ProjectDiscovery CLI tools into tools catalog", seeded)
	}
}

// resolveShellRowBinary determines the executable binary name for a `kind="shell"`
// tool row (checking `exec.binary`, then `LookupKaliSpec`, then falling back to `row.Key`).
func resolveShellRowBinary(row *db.Tool) string {
	if row == nil {
		return ""
	}
	if len(row.Exec) > 0 {
		var m struct {
			Binary string `json:"binary"`
		}
		if json.Unmarshal(row.Exec, &m) == nil && strings.TrimSpace(m.Binary) != "" {
			return strings.TrimSpace(m.Binary)
		}
	}
	if sp, ok := LookupKaliSpec(row.Key); ok && sp.Binary != "" {
		return sp.Binary
	}
	return row.Key
}

// formatShellHint formats one `kind="shell"` row for injection into Bash's tool
// description, annotating whether its binary is currently installed on PATH.
func formatShellHint(row *db.Tool) string {
	bin := resolveShellRowBinary(row)
	if _, err := exec.LookPath(bin); err == nil {
		return fmt.Sprintf("- %s [installed]: %s", row.Key, row.Description)
	}
	return fmt.Sprintf("- %s [not installed — provision in the trusted image]: %s", row.Key, row.Description)
}

// installerCommand is shared by legacy installation subprocesses behind the
// fail-closed installer boundary. Version status no longer starts a child.
// These commands run with the controller's OS privileges; filtering inherited
// variables limits credential disclosure but does NOT isolate its filesystem.
func installerCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = processenv.Inherited(os.Environ())
	// Start/Run fail without launching. Callers behind InstallOrUpdateKaliTool
	// already refuse; this blocks leftover helper use as well.
	cmd.Err = ErrInstallerIsolationUnavailable
	return cmd
}

// CheckKaliToolStatus checks PATH without executing the installed binary.
// A version command can read controller files even with a filtered environment;
// until it has a filesystem boundary, version requests fail closed.
func CheckKaliToolStatus(_ context.Context, sp KaliToolSpec, probeVersion bool) KaliToolStatus {
	st := KaliToolStatus{
		Key:           sp.Key,
		Binary:        sp.Binary,
		Category:      sp.Category,
		InstallMethod: sp.InstallMethod,
		GitHubRepo:    sp.GitHubRepo,
	}
	p, err := exec.LookPath(sp.Binary)
	if err != nil {
		st.Installed = false
		st.Message = "not found in PATH (provision in a trusted image; runtime installation requires filesystem isolation)"
		return st
	}
	st.Installed = true
	st.Path = p
	if probeVersion && len(sp.VersionArgs) > 0 {
		st.Message = "version probe unavailable until executable filesystem isolation is qualified"
	}
	return st
}

// ErrInstallerIsolationUnavailable prevents running installers with the
// controller's filesystem privileges. Filtering the environment is not a
// filesystem boundary; provisioning must happen in a separate trusted image
// until an independently reviewed launcher exists.
var ErrInstallerIsolationUnavailable = errors.New("runtime tool installation requires a filesystem-isolated installer; provision the tool outside the controller")

// requireInstallerFilesystemBoundary is deliberately fail-closed. Do not
// replace this with an environment variable: the child can read controller
// secret files even when every inherited credential variable is removed.
func requireInstallerFilesystemBoundary() error {
	return ErrInstallerIsolationUnavailable
}

// InstallOrUpdateKaliTool checks a catalog tool's status. Runtime install and
// update actions are rejected before touching binDir until an independently
// reviewed filesystem-isolated installer exists.
func InstallOrUpdateKaliTool(ctx context.Context, dataDir, name, action string) (KaliToolStatus, error) {
	sp, ok := LookupKaliSpec(name)
	if !ok {
		return KaliToolStatus{}, fmt.Errorf("unknown Kali tool %q (supported: %s)", name, strings.Join(kaliToolKeys(), ", "))
	}

	action = strings.ToLower(strings.TrimSpace(action))
	if action == "" {
		action = "install"
	}
	if action == "status" {
		return CheckKaliToolStatus(ctx, sp, true), nil
	}
	if action != "install" && action != "update" {
		return KaliToolStatus{}, fmt.Errorf("invalid action %q: must be status, install, or update", action)
	}
	if err := requireInstallerFilesystemBoundary(); err != nil {
		return KaliToolStatus{
			Key: sp.Key, Binary: sp.Binary, Category: sp.Category,
			InstallMethod: sp.InstallMethod, Message: err.Error(),
		}, err
	}
	binDir := ensureKaliBinDir(dataDir)
	toolsDir := filepath.Join(filepath.Dir(binDir), "tools")

	// If action == "install" and binary is already present on PATH, return immediately.
	if action == "install" {
		if st := CheckKaliToolStatus(ctx, sp, true); st.Installed {
			st.Message = "already installed"
			return st, nil
		}
	}

	var installErr error
	switch sp.InstallMethod {
	case "github_release":
		installErr = installFromGitHubRelease(ctx, sp, binDir)
		if installErr != nil && sp.AptPkg != "" {
			installErr = installViaApt(ctx, sp.AptPkg)
		}
	case "git_script":
		installErr = installFromGitRepo(ctx, sp, toolsDir, binDir)
		if installErr != nil && sp.PipPkg != "" {
			installErr = installViaPip(ctx, sp.PipPkg, sp.Binary, binDir)
		}
		if installErr != nil && sp.AptPkg != "" {
			installErr = installViaApt(ctx, sp.AptPkg)
		}
	case "pip":
		installErr = installViaPip(ctx, sp.PipPkg, sp.Binary, binDir)
		if installErr != nil && sp.AptPkg != "" {
			installErr = installViaApt(ctx, sp.AptPkg)
		}
	case "apt":
		installErr = installViaApt(ctx, sp.AptPkg)
		if installErr != nil && sp.GitHubRepo != "" && sp.GitEntryScript != "" {
			installErr = installFromGitRepo(ctx, sp, toolsDir, binDir)
		}
	default:
		installErr = fmt.Errorf("unsupported install_method %q", sp.InstallMethod)
	}

	if installErr != nil {
		st := CheckKaliToolStatus(ctx, sp, false)
		st.Message = "install failed: " + installErr.Error()
		return st, installErr
	}

	// Run post-install hook (e.g. `nuclei -ut -silent` for latest nuclei-templates).
	if strings.TrimSpace(sp.PostInstallCmd) != "" {
		pctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		_ = installerCommand(pctx, "sh", "-c", sp.PostInstallCmd).Run()
		cancel()
	}

	st := CheckKaliToolStatus(ctx, sp, true)
	if !st.Installed {
		return st, fmt.Errorf("installation finished for %s, but binary %q is still not found in PATH", sp.Key, sp.Binary)
	}
	if action == "update" {
		st.Message = "updated to latest upstream release"
	} else {
		st.Message = "installed latest upstream release"
	}
	return st, nil
}

// installFromGitHubRelease queries GitHub's `releases/latest` API for `sp.GitHubRepo`,
// picks the asset matching `runtime.GOOS` and `runtime.GOARCH`, downloads the
// archive (.zip or .tar.gz), and extracts `sp.Binary` into `binDir`.
func installFromGitHubRelease(ctx context.Context, sp KaliToolSpec, binDir string) error {
	if sp.GitHubRepo == "" {
		return fmt.Errorf("missing github_repo for %s", sp.Key)
	}
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", sp.GitHubRepo)
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(rctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "AntiFox-ToolInstaller/2.0")
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch release metadata (%s): %w", sp.GitHubRepo, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("github api %s HTTP %d: %s", sp.GitHubRepo, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var rel struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return fmt.Errorf("decode release metadata: %w", err)
	}

	assetName, assetURL := selectReleaseAsset(rel.Assets, runtime.GOOS, runtime.GOARCH)
	if assetURL == "" {
		return fmt.Errorf("no matching release asset found in %s (%s) for %s/%s", sp.GitHubRepo, rel.TagName, runtime.GOOS, runtime.GOARCH)
	}

	dlReq, err := http.NewRequestWithContext(rctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return err
	}
	dlReq.Header.Set("User-Agent", "AntiFox-ToolInstaller/2.0")
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil {
		return fmt.Errorf("download %s: %w", assetName, err)
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s HTTP %d", assetName, dlResp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(dlResp.Body, 250<<20)) // 250 MB ceiling
	if err != nil {
		return fmt.Errorf("read asset %s: %w", assetName, err)
	}

	dstPath := filepath.Join(binDir, sp.Binary)
	if runtime.GOOS == "windows" && !strings.HasSuffix(dstPath, ".exe") {
		dstPath += ".exe"
	}

	lowerName := strings.ToLower(assetName)
	switch {
	case strings.HasSuffix(lowerName, ".zip"):
		return extractBinaryFromZip(data, sp.Binary, dstPath)
	case strings.HasSuffix(lowerName, ".tar.gz") || strings.HasSuffix(lowerName, ".tgz"):
		return extractBinaryFromTarGz(data, sp.Binary, dstPath)
	default:
		// Raw binary asset
		return writeExecutableAtomic(dstPath, data)
	}
}

// selectReleaseAsset picks the best archive asset for the given goos/goarch.
func selectReleaseAsset(assets []struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}, goos, goarch string) (string, string) {
	osAliases := map[string][]string{
		"linux":   {"linux", "unknown-linux-musl", "unknown-linux-gnu"},
		"darwin":  {"darwin", "macos", "mac", "apple-darwin"},
		"windows": {"windows", "win64", "pc-windows"},
	}[goos]
	if len(osAliases) == 0 {
		osAliases = []string{goos}
	}

	archAliases := map[string][]string{
		"amd64": {"amd64", "x86_64", "x64", "64bit"},
		"arm64": {"arm64", "aarch64"},
	}[goarch]
	if len(archAliases) == 0 {
		archAliases = []string{goarch}
	}

	bestScore := -1
	var bestName, bestURL string
	for _, a := range assets {
		ln := strings.ToLower(a.Name)
		// Skip checksums, signatures, SBOMs, and source/deb/rpm packages when looking for portable archives.
		if strings.HasSuffix(ln, ".txt") || strings.HasSuffix(ln, ".sha256") ||
			strings.HasSuffix(ln, ".sig") || strings.HasSuffix(ln, ".sbom") ||
			strings.HasSuffix(ln, ".deb") || strings.HasSuffix(ln, ".rpm") ||
			strings.HasSuffix(ln, ".apk") || strings.Contains(ln, "checksums") {
			continue
		}
		osMatch := false
		for _, oa := range osAliases {
			if strings.Contains(ln, oa) {
				osMatch = true
				break
			}
		}
		archMatch := false
		for _, aa := range archAliases {
			if strings.Contains(ln, aa) {
				archMatch = true
				break
			}
		}
		if !osMatch || !archMatch {
			continue
		}
		score := 1
		if strings.HasSuffix(ln, ".zip") || strings.HasSuffix(ln, ".tar.gz") || strings.HasSuffix(ln, ".tgz") {
			score += 2
		}
		if strings.Contains(ln, "musl") {
			score += 1 // prefer statically-linked musl builds on Linux when available
		}
		if score > bestScore {
			bestScore = score
			bestName = a.Name
			bestURL = a.BrowserDownloadURL
		}
	}
	return bestName, bestURL
}

func extractBinaryFromZip(data []byte, wantBin, dstPath string) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	wantLower := strings.ToLower(wantBin)
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := strings.ToLower(filepath.Base(f.Name))
		if base == wantLower || base == wantLower+".exe" {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			binBytes, err := io.ReadAll(io.LimitReader(rc, 250<<20))
			rc.Close()
			if err != nil {
				return err
			}
			return writeExecutableAtomic(dstPath, binBytes)
		}
	}
	return fmt.Errorf("binary %q not found inside zip archive", wantBin)
}

func extractBinaryFromTarGz(data []byte, wantBin, dstPath string) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	wantLower := strings.ToLower(wantBin)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := strings.ToLower(filepath.Base(hdr.Name))
		if base == wantLower || base == wantLower+".exe" {
			binBytes, err := io.ReadAll(io.LimitReader(tr, 250<<20))
			if err != nil {
				return err
			}
			return writeExecutableAtomic(dstPath, binBytes)
		}
	}
	return fmt.Errorf("binary %q not found inside tar.gz archive", wantBin)
}

func writeExecutableAtomic(dstPath string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	tmp := dstPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}

// installFromGitRepo clones or updates (`git pull --ff-only`) the upstream
// repository under `<toolsDir>/<key>` and creates an executable wrapper in
// `<binDir>/<binary>` so script-based tools (sqlmap, jwt_tool, testssl.sh, nikto)
// are always up-to-date without requiring root privileges.
func installFromGitRepo(ctx context.Context, sp KaliToolSpec, toolsDir, binDir string) error {
	if _, err := exec.LookPath("git"); err != nil {
		return fmt.Errorf("git is not installed on PATH")
	}
	repoDir := filepath.Join(toolsDir, sp.Key)
	repoURL := "https://github.com/" + sp.GitHubRepo + ".git"
	gctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	if _, err := os.Stat(filepath.Join(repoDir, ".git")); err == nil {
		cmd := installerCommand(gctx, "git", "-C", repoDir, "pull", "--ff-only")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git pull %s: %v (%s)", sp.GitHubRepo, err, strings.TrimSpace(string(out)))
		}
	} else {
		_ = os.RemoveAll(repoDir)
		cmd := installerCommand(gctx, "git", "clone", "--depth", "1", repoURL, repoDir)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git clone %s: %v (%s)", sp.GitHubRepo, err, strings.TrimSpace(string(out)))
		}
	}

	// Install Python requirements if requirements.txt exists and interpreter is python3.
	reqFile := filepath.Join(repoDir, "requirements.txt")
	if sp.GitInterpreter == "python3" {
		if _, err := os.Stat(reqFile); err == nil {
			if py := detectPython(); py != "" {
				_ = installerCommand(gctx, py, "-m", "pip", "install", "--quiet", "--user", "-r", reqFile).Run()
				_ = installerCommand(gctx, py, "-m", "pip", "install", "--quiet", "--break-system-packages", "-r", reqFile).Run()
			}
		}
	}

	entry := filepath.Join(repoDir, sp.GitEntryScript)
	_ = os.Chmod(entry, 0o755)
	interp := strings.TrimSpace(sp.GitInterpreter)
	if interp == "" {
		interp = "sh"
	}
	wrapper := fmt.Sprintf("#!/bin/sh\nexec %s %q \"$@\"\n", interp, entry)
	return writeExecutableAtomic(filepath.Join(binDir, sp.Binary), []byte(wrapper))
}

// installViaPip installs/upgrades a Python CLI package via pip and links it into binDir.
func installViaPip(ctx context.Context, pkg, binary, binDir string) error {
	py := detectPython()
	if py == "" {
		return fmt.Errorf("python3 interpreter not found")
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	// Try --break-system-packages (Debian Bookworm / PEP 668 containers), then --user, then plain pip.
	attempts := [][]string{
		{"-m", "pip", "install", "--upgrade", "--break-system-packages", pkg},
		{"-m", "pip", "install", "--upgrade", "--user", pkg},
		{"-m", "pip", "install", "--upgrade", pkg},
	}
	var lastOut []byte
	var lastErr error
	for _, args := range attempts {
		out, err := installerCommand(pctx, py, args...).CombinedOutput()
		if err == nil {
			lastErr = nil
			break
		}
		lastOut = out
		lastErr = err
	}
	if lastErr != nil {
		return fmt.Errorf("pip install %s: %v (%s)", pkg, lastErr, strings.TrimSpace(string(lastOut)))
	}
	// If the binary is still not directly in binDir, create a python -m wrapper when possible.
	if _, err := exec.LookPath(binary); err != nil {
		wrapper := fmt.Sprintf("#!/bin/sh\nexec %q -m %s \"$@\"\n", py, pkg)
		_ = writeExecutableAtomic(filepath.Join(binDir, binary), []byte(wrapper))
	}
	return nil
}

// installViaApt installs or upgrades a Debian/Kali package via apt-get when running
// as root (or passwordless sudo) inside a container or VM.
func installViaApt(ctx context.Context, pkg string) error {
	if _, err := exec.LookPath("apt-get"); err != nil {
		return fmt.Errorf("apt-get not available in this environment; provision %s in the deployment image instead of installing it at runtime", pkg)
	}
	actx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	shCmd := fmt.Sprintf("apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends %s", pkg)
	if os.Geteuid() != 0 {
		if _, err := exec.LookPath("sudo"); err == nil {
			shCmd = "sudo -n sh -c '" + shCmd + "'"
		} else {
			return fmt.Errorf("apt-get requires root privileges (euid=%d)", os.Geteuid())
		}
	}
	out, err := installerCommand(actx, "sh", "-c", shCmd).CombinedOutput()
	if err != nil {
		return fmt.Errorf("apt-get install %s: %v (%s)", pkg, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func kaliToolKeys() []string {
	cat := KaliToolCatalog()
	keys := make([]string, len(cat))
	for i, sp := range cat {
		keys[i] = sp.Key
	}
	return keys
}

// toolEnsureKaliTool exposes catalog status; install/update requests fail closed.
func (s *Server) toolEnsureKaliTool() actool.CoreTool {
	return wrTool(
		"ensure_kali_tool",
		"Check status for a tool in the Kali & ProjectDiscovery CLI catalog ("+strings.Join(kaliToolKeys(), ", ")+"). Install/update are unavailable until a filesystem-isolated installer is qualified; provision binaries in the trusted image.",
		objSchema(map[string]any{
			"tool":   strParam("Tool name (e.g. `httpx`, `nuclei`, `subfinder`, `dnsx`, `naabu`, `katana`, `ffuf`, `sqlmap`, `dalfox`, `jwt_tool`, `testssl`, `arjun`), category (`recon`, `web_discovery`, `vuln_scan`, `exploitation`, `auth_crypto`, `networking`, `reverse_engineering`), or `all`."),
			"action": strParam("`status` (check if installed without executing a version probe; default). `install`/`update` currently fail closed; provision in the trusted image."),
		}, "tool"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Tool   string `json:"tool"`
				Action string `json:"action"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			target := strings.ToLower(strings.TrimSpace(req.Tool))
			action := strings.ToLower(strings.TrimSpace(req.Action))
			if action == "" {
				action = "status"
			}
			if target == "" {
				return actool.Errorf("tool is required (e.g. \"httpx\", \"nuclei\", \"recon\", or \"all\")"), nil
			}
			var pg *db.DB
			if s.m != nil {
				pg = s.m.pg
			}
			if action != "status" && !runtimeToolInstallAllowed(pg) {
				return actool.Errorf(refuseToolInstall(pg, target, action).Error()), nil
			}

			// Batch mode: "all" or category name
			var specs []KaliToolSpec
			for _, sp := range KaliToolCatalog() {
				if target == "all" || target == sp.Category {
					specs = append(specs, sp)
				}
			}
			if len(specs) > 0 {
				results := make([]KaliToolStatus, 0, len(specs))
				for _, sp := range specs {
					if action == "status" {
						results = append(results, CheckKaliToolStatus(ctx, sp, false))
						continue
					}
					st, err := InstallOrUpdateKaliTool(ctx, s.dataDir, sp.Key, action)
					auditToolInstall(pg, sp.Key, action, err)
					results = append(results, st)
				}
				return jsonResult(map[string]any{
					"action":  action,
					"target":  target,
					"results": results,
				})
			}

			st, err := InstallOrUpdateKaliTool(ctx, s.dataDir, target, action)
			auditToolInstall(pg, target, action, err)
			if err != nil {
				b, _ := json.Marshal(st)
				return actool.Errorf(fmt.Sprintf("%v\n%s", err, string(b))), nil
			}
			return jsonResult(st)
		},
	)
}

// GET /api/tools/kali — returns PATH-based install status; version requests
// never execute a binary while filesystem isolation is unavailable.
func (s *Server) pgListKaliTools(w http.ResponseWriter, r *http.Request) {
	ensureKaliBinDir(s.dataDir)
	probeVer := r.URL.Query().Get("version") == "true"
	cat := KaliToolCatalog()
	out := make([]KaliToolStatus, 0, len(cat))
	for _, sp := range cat {
		out = append(out, CheckKaliToolStatus(r.Context(), sp, probeVer))
	}
	writeJSON(w, 200, map[string]any{
		"bin_dir": filepath.Join(s.dataDir, "bin"),
		"tools":   out,
	})
}

// POST /api/tools/kali/install — installs or updates one or more Kali catalog tools.
func (s *Server) pgInstallKaliTool(w http.ResponseWriter, r *http.Request) {
	if !isAdmin(r) {
		writeErr(w, 403, "Only administrators can install or update host CLI tools")
		return
	}
	var req struct {
		Tool   string `json:"tool"`
		Action string `json:"action"` // install | update | status
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Tool))
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "install"
	}
	if target == "" {
		writeErr(w, 400, "tool is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	var specs []KaliToolSpec
	for _, sp := range KaliToolCatalog() {
		if target == "all" || target == sp.Category {
			specs = append(specs, sp)
		}
	}
	if len(specs) > 0 {
		results := make([]KaliToolStatus, 0, len(specs))
		for _, sp := range specs {
			st, _ := InstallOrUpdateKaliTool(ctx, s.dataDir, sp.Key, action)
			results = append(results, st)
		}
		writeJSON(w, 200, map[string]any{"results": results})
		return
	}

	st, err := InstallOrUpdateKaliTool(ctx, s.dataDir, target, action)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error(), "status": st})
		return
	}
	writeJSON(w, 200, st)
}

// antifoxToolCLIScript is materialized to `<dataDir>/bin/antifox-tool`.
// Its installer actions refuse to execute in the controller.
const antifoxToolCLIScript = `#!/usr/bin/env bash
set -euo pipefail

# Refuse before any directory writes, network calls, version probes or other
# subprocesses. Environment filtering alone cannot protect controller files.
case "${1:-status}" in
  install|update)
    echo "[antifox-tool] runtime installation requires a filesystem-isolated installer; provision in a trusted image" >&2
    exit 1
    ;;
esac

BIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS_DIR="$(dirname "$BIN_DIR")/tools"
mkdir -p "$BIN_DIR" "$TOOLS_DIR"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
esac

usage() {
  cat <<EOF
Usage: antifox-tool status
Install/update require a filesystem-isolated installer; provision tools in a trusted image.

Supported tools (always fetches latest upstream release/commit):
  Recon:         subfinder, dnsx, naabu, httpx, nmap, whatweb, wafw00f
  Web Discovery: katana, ffuf, gobuster, feroxbuster, arjun
  Vuln Scan:     nuclei, nikto, dalfox, testssl, sslscan
  Exploitation:  sqlmap, interactsh_client, jwt_tool, hydra
EOF
}

install_gh_release() {
  local repo="$1" bin="$2"
  echo "[antifox-tool] Fetching latest release for $repo ($OS/$ARCH)..."
  local url
  url="$(curl -fsSL "https://api.github.com/repos/${repo}/releases/latest" \
    | grep -Eo '"browser_download_url":\s*"[^"]+"' \
    | cut -d'"' -f4 \
    | grep -iE "${OS}|unknown-linux" \
    | grep -iE "${ARCH}|x86_64|aarch64|64bit" \
    | grep -viE '\.(txt|sha256|sig|sbom|deb|rpm|apk)$' \
    | head -n 1)"
  if [ -z "$url" ]; then
    echo "[antifox-tool] ERROR: No release asset found for $repo ($OS/$ARCH)" >&2
    return 1
  fi
  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' RETURN
  local archive="$tmpdir/$(basename "$url")"
  curl -fsSL "$url" -o "$archive"
  case "$archive" in
    *.zip)    unzip -q "$archive" -d "$tmpdir" ;;
    *.tar.gz|*.tgz) tar -xzf "$archive" -C "$tmpdir" ;;
    *)        cp "$archive" "$tmpdir/$bin" ;;
  esac
  local found
  found="$(find "$tmpdir" -type f -name "$bin" | head -n 1)"
  if [ -z "$found" ]; then
    echo "[antifox-tool] ERROR: Binary $bin not found in archive" >&2
    return 1
  fi
  install -m 0755 "$found" "$BIN_DIR/$bin"
  echo "[antifox-tool] Installed $bin -> $BIN_DIR/$bin"
}

install_git_tool() {
  local key="$1" repo="$2" entry="$3" interp="$4" bin="$5"
  local dest="$TOOLS_DIR/$key"
  if [ -d "$dest/.git" ]; then
    git -C "$dest" pull --ff-only
  else
    rm -rf "$dest"
    git clone --depth 1 "https://github.com/${repo}.git" "$dest"
  fi
  if [ "$interp" = "python3" ] && [ -f "$dest/requirements.txt" ]; then
    python3 -m pip install --quiet --break-system-packages -r "$dest/requirements.txt" 2>/dev/null || \
      python3 -m pip install --quiet --user -r "$dest/requirements.txt" 2>/dev/null || true
  fi
  cat > "$BIN_DIR/$bin" <<WRAP
#!/bin/sh
exec $interp "$dest/$entry" "\$@"
WRAP
  chmod 0755 "$BIN_DIR/$bin"
  echo "[antifox-tool] Installed $bin -> $BIN_DIR/$bin (from $repo)"
}

install_one() {
  local t="$1" mode="$2"
  local bin="$t"
  [ "$t" = "interactsh_client" ] && bin="interactsh-client"
  if [ "$mode" = "install" ] && command -v "$bin" >/dev/null 2>&1; then
    echo "[antifox-tool] $t ($bin) already installed at $(command -v "$bin")"
    return 0
  fi
  case "$t" in
    subfinder)         install_gh_release "projectdiscovery/subfinder" "subfinder" ;;
    dnsx)              install_gh_release "projectdiscovery/dnsx" "dnsx" ;;
    naabu)             install_gh_release "projectdiscovery/naabu" "naabu" ;;
    httpx)             install_gh_release "projectdiscovery/httpx" "httpx" ;;
    katana)            install_gh_release "projectdiscovery/katana" "katana" ;;
    nuclei)            install_gh_release "projectdiscovery/nuclei" "nuclei" && "$BIN_DIR/nuclei" -ut -silent || true ;;
    vulnx)             install_gh_release "projectdiscovery/cvemap" "vulnx" ;;
    interactsh_client) install_gh_release "projectdiscovery/interactsh" "interactsh-client" ;;
    ffuf)              install_gh_release "ffuf/ffuf" "ffuf" ;;
    gobuster)          install_gh_release "OJ/gobuster" "gobuster" ;;
    feroxbuster)       install_gh_release "epi052/feroxbuster" "feroxbuster" ;;
    dalfox)            install_gh_release "hahwul/dalfox" "dalfox" ;;
    sqlmap)            install_git_tool "sqlmap" "sqlmapproject/sqlmap" "sqlmap.py" "python3" "sqlmap" ;;
    jwt_tool)          install_git_tool "jwt_tool" "ticarpi/jwt_tool" "jwt_tool.py" "python3" "jwt_tool" ;;
    testssl)           install_git_tool "testssl" "drwetter/testssl.sh" "testssl.sh" "bash" "testssl" ;;
    nikto)             install_git_tool "nikto" "sullo/nikto" "program/nikto.pl" "perl" "nikto" ;;
    whatweb)           install_git_tool "whatweb" "urbanadventurer/WhatWeb" "whatweb" "ruby" "whatweb" ;;
    arjun|wafw00f)
      python3 -m pip install --upgrade --break-system-packages "$t" 2>/dev/null || \
        python3 -m pip install --upgrade --user "$t"
      ;;
    nmap|sslscan|hydra)
      apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$t"
      ;;
    *)
      echo "[antifox-tool] Unknown tool: $t" >&2
      return 1
      ;;
  esac
}

ALL_TOOLS=(subfinder dnsx naabu httpx nmap whatweb wafw00f katana ffuf gobuster feroxbuster arjun nuclei nikto dalfox testssl sslscan sqlmap interactsh_client jwt_tool hydra vulnx)

cmd="${1:-status}"
shift || true

case "$cmd" in
  status)
    for t in "${ALL_TOOLS[@]}"; do
      bin="$t"
      [ "$t" = "interactsh_client" ] && bin="interactsh-client"
      if p="$(command -v "$bin" 2>/dev/null)"; then
        printf "  [installed] %-20s -> %s\n" "$t" "$p"
      else
        printf "  [missing]   %-20s (provision in a trusted image)\n" "$t"
      fi
    done
    ;;
  install|update)
    if [ $# -eq 0 ]; then
      usage
      exit 1
    fi
    for arg in "$@"; do
      if [ "$arg" = "--all" ] || [ "$arg" = "all" ]; then
        for t in "${ALL_TOOLS[@]}"; do
          install_one "$t" "$cmd" || true
        done
      else
        install_one "$arg" "$cmd"
      fi
    done
    ;;
  *)
    usage
    exit 1
    ;;
esac
`
