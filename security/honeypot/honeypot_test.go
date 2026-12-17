package honeypot

import (
	"strings"
	"testing"
)

func TestAssessScoresDecoySignals(t *testing.T) {
	clean, err := Assess(Evidence{Host: "app.example", OpenPorts: []int{443},
		Banners: map[string]string{"443": "nginx/1.27"}, Products: []string{"nginx"}})
	if err != nil || clean.Score != 0 || clean.Level != "low" {
		t.Fatalf("clean: %+v %v", clean, err)
	}
	known, err := Assess(Evidence{Products: []string{"Cowrie SSH Honeypot"}})
	if err != nil || known.Score != 35 || known.Level != "medium" ||
		!strings.Contains(strings.Join(known.Signals, " "), "cowrie") {
		t.Fatalf("known product: %+v %v", known, err)
	}
	combined, err := Assess(Evidence{
		OpenPorts:                  []int{22, 80, 443, 3306},
		Banners:                    map[string]string{"22": "cowrie", "80": "cowrie", "443": "cowrie", "3306": "cowrie"},
		DefaultCredentialsAccepted: 3,
		RespondedIdentically:       5,
	})
	if err != nil || combined.Score != 100 || combined.Level != "high" {
		t.Fatalf("combined: %+v %v", combined, err)
	}
	mixed, err := Assess(Evidence{Banners: map[string]string{
		"22": "OpenSSH Ubuntu Linux", "445": "Microsoft Windows SMB", "80": "Router admin panel",
	}})
	if err != nil || mixed.Score != 15 || mixed.Level != "low" {
		t.Fatalf("os mix: %+v %v", mixed, err)
	}
}

func TestAssessRejectsInvalidEvidence(t *testing.T) {
	cases := []Evidence{
		{OpenPorts: []int{0}},
		{OpenPorts: []int{70000}},
		{OpenPorts: []int{80, 80}},
		{Banners: map[string]string{"http": "banner"}},
		{Banners: map[string]string{"80": strings.Repeat("x", MaxBanner+1)}},
		{DefaultCredentialsAccepted: -1},
		{RespondedIdentically: -1},
		{OpenPorts: make([]int, MaxPorts+1)},
	}
	for i, evidence := range cases {
		if _, err := Assess(evidence); err == nil {
			t.Fatalf("case %d accepted invalid evidence", i)
		}
	}
}
