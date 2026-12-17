// Package honeypot scores asset evidence for signs that a host is a decoy.
// It is advisory only: an assessment never blocks, contacts or exploits a host.
package honeypot

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxPorts bounds the evidence lists.
	MaxPorts = 2048
	// MaxBanner bounds one banner string.
	MaxBanner = 4096
	// MaxSignals bounds the returned explanations.
	MaxSignals = 20
)

// Evidence is bounded, operator-supplied observation data.
type Evidence struct {
	Host                       string            `json:"host,omitempty"`
	OpenPorts                  []int             `json:"open_ports,omitempty"`
	Banners                    map[string]string `json:"banners,omitempty"`
	Products                   []string          `json:"products,omitempty"`
	DefaultCredentialsAccepted int               `json:"default_credentials_accepted,omitempty"`
	RespondedIdentically       int               `json:"responded_identically,omitempty"`
}

// Assessment is an advisory score with bounded explanations.
type Assessment struct {
	Score   int      `json:"score"`
	Level   string   `json:"level"`
	Signals []string `json:"signals"`
}

var honeypotProducts = []string{
	"cowrie", "dionaea", "kippo", "glastopf", "honeyd", "conpot",
	"elasticpot", "heralding", "amun", "nepenthes", "sockjs-honeypot",
}

// Assess validates evidence and returns a 0-100 decoy likelihood.
func Assess(e Evidence) (Assessment, error) {
	if len(e.OpenPorts) > MaxPorts || len(e.Banners) > MaxPorts || len(e.Products) > MaxPorts {
		return Assessment{}, errors.New("evidence exceeds list limit")
	}
	seenPorts := map[int]bool{}
	for _, port := range e.OpenPorts {
		if port <= 0 || port > 65535 {
			return Assessment{}, fmt.Errorf("invalid port %d", port)
		}
		if seenPorts[port] {
			return Assessment{}, fmt.Errorf("duplicate port %d", port)
		}
		seenPorts[port] = true
	}
	for port, banner := range e.Banners {
		if len(banner) > MaxBanner {
			return Assessment{}, fmt.Errorf("banner %s exceeds size limit", port)
		}
		number, err := strconv.Atoi(port)
		if err != nil || number <= 0 || number > 65535 {
			return Assessment{}, fmt.Errorf("invalid banner port %q", port)
		}
	}
	if e.DefaultCredentialsAccepted < 0 || e.RespondedIdentically < 0 {
		return Assessment{}, errors.New("negative evidence count")
	}
	score := 0
	signals := []string{}
	add := func(points int, signal string) {
		score += points
		if len(signals) < MaxSignals {
			signals = append(signals, signal)
		}
	}
	if len(e.OpenPorts) >= 100 {
		add(20, fmt.Sprintf("very broad port exposure (%d ports)", len(e.OpenPorts)))
	}
	text := strings.ToLower(strings.Join(e.Products, " "))
	bannerText := strings.ToLower(strings.Join(sortedBanners(e.Banners), " "))
	for _, product := range honeypotProducts {
		if strings.Contains(text, product) || strings.Contains(bannerText, product) {
			add(35, "known honeypot product: "+product)
		}
	}
	distinct := map[string]bool{}
	for _, banner := range e.Banners {
		if trimmed := strings.TrimSpace(banner); trimmed != "" {
			distinct[trimmed] = true
		}
	}
	if len(e.Banners) > 1 && len(distinct) == 1 {
		add(25, "identical banner on multiple ports")
	}
	switch {
	case e.DefaultCredentialsAccepted >= 3:
		add(40, "default credentials accepted on several services")
	case e.DefaultCredentialsAccepted == 1:
		add(20, "default credentials accepted")
	}
	if e.RespondedIdentically >= 3 {
		add(15, fmt.Sprintf("identical responses across %d probes", e.RespondedIdentically))
	}
	hasWindows := strings.Contains(bannerText, "windows") || strings.Contains(bannerText, "microsoft")
	hasLinux := strings.Contains(bannerText, "linux") || strings.Contains(bannerText, "ubuntu") || strings.Contains(bannerText, "debian")
	hasDevice := strings.Contains(bannerText, "router") || strings.Contains(bannerText, "printer") || strings.Contains(bannerText, "camera")
	if (hasWindows && hasLinux) || (hasWindows && hasDevice) || (hasLinux && hasDevice) {
		add(15, "implausible operating-system mix")
	}
	if score > 100 {
		score = 100
	}
	level := "low"
	if score >= 60 {
		level = "high"
	} else if score >= 30 {
		level = "medium"
	}
	return Assessment{Score: score, Level: level, Signals: signals}, nil
}

func sortedBanners(banners map[string]string) []string {
	ports := make([]string, 0, len(banners))
	for port := range banners {
		ports = append(ports, port)
	}
	sort.Strings(ports)
	out := make([]string, 0, len(ports))
	for _, port := range ports {
		out = append(out, banners[port])
	}
	return out
}
