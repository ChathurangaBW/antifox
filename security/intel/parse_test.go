package intel

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParsePlainTextIndicators(t *testing.T) {
	body := `# sample IOC list
198.51.100.7
2001:db8::1
evil[.]example[.]com
hxxps://malware.example/payload
44d88612fea8a8f36de82e1278abb02f
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
analyst@example.org
203.0.113.0/24
not-an-indicator
198.51.100.7
`
	got, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	want := []Indicator{
		{Kind: "ipv4", Value: "198.51.100.7"},
		{Kind: "ipv6", Value: "2001:db8::1"},
		{Kind: "domain", Value: "evil.example.com"},
		{Kind: "url", Value: "https://malware.example/payload"},
		{Kind: "md5", Value: "44d88612fea8a8f36de82e1278abb02f"},
		{Kind: "sha256", Value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"},
		{Kind: "email", Value: "analyst@example.org"},
		{Kind: "ipv4", Value: "203.0.113.0/24"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed:\n%+v\nwant:\n%+v", got, want)
	}
}

func TestParseSTIXBundle(t *testing.T) {
	body := `{
  "type": "bundle",
  "objects": [
    {"type": "indicator", "pattern": "[ipv4-addr:value = '198.51.100.9']"},
    {"type": "indicator", "pattern": "[domain-name:value = 'stix.example'] OR [url:value = 'http://stix.example/a']"},
    {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f']"},
    {"type": "domain-name", "value": "object.example"},
    {"type": "indicator", "pattern": "[process:name = 'powershell.exe']"},
    {"type": "identity", "name": "not an indicator"}
  ]
}`
	got, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	want := []Indicator{
		{Kind: "ipv4", Value: "198.51.100.9"},
		{Kind: "domain", Value: "stix.example"},
		{Kind: "url", Value: "http://stix.example/a"},
		{Kind: "sha256", Value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"},
		{Kind: "domain", Value: "object.example"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed:\n%+v\nwant:\n%+v", got, want)
	}
}

func TestParseMISPEvent(t *testing.T) {
	body := `{"Event":{"info":"fixture"},"Attribute":[
		{"type":"ip-dst","value":"192.0.2.10"},
		{"type":"domain","value":"misp.example"},
		{"type":"sha256","value":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"},
		{"type":"filename","value":"report.exe"},
		{"type":"ip-dst|port","value":"192.0.2.11|443"}
	]}`
	got, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	want := []Indicator{
		{Kind: "ipv4", Value: "192.0.2.10"},
		{Kind: "domain", Value: "misp.example"},
		{Kind: "sha256", Value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"},
		{Kind: "ipv4", Value: "192.0.2.11"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed:\n%+v\nwant:\n%+v", got, want)
	}
}

func TestParseRejectsUnboundedOrEmptyFeeds(t *testing.T) {
	if _, err := Parse(nil); err == nil {
		t.Fatal("empty feed accepted")
	}
	var huge strings.Builder
	for i := 0; i <= MaxIndicators; i++ {
		fmt.Fprintf(&huge, "192.0.2.%d\n", i%250+1)
	}
	// Distinct values are needed to exceed the cap; generate unique last octets
	// with a second octet for the remainder.
	huge.Reset()
	for i := 0; i <= MaxIndicators; i++ {
		fmt.Fprintf(&huge, "10.%d.%d.1\n", i/250, i%250)
	}
	if _, err := Parse([]byte(huge.String())); err == nil {
		t.Fatal("oversized indicator set accepted")
	}
	if _, err := Parse([]byte(strings.Repeat("a", MaxValueLen+1))); err != nil {
		t.Fatal(err)
	}
}
