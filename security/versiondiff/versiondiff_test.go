package versiondiff

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
)

func fixture(version string, contracts ...Contract) *Snapshot {
	return &Snapshot{Version: version, Contracts: contracts}
}

func TestParseValidAndStrict(t *testing.T) {
	raw := []byte(`{"version":"dc8acd3","contracts":[
		{"method":"GET","path":"/api/settings","status":200,"schema":"object{ok:bool}"},
		{"method":"POST","path":"/api/rules","status":201,"schema":"object{id:number}"}]}`)
	snapshot, err := Parse(raw)
	if err != nil || len(snapshot.Contracts) != 2 || snapshot.Version != "dc8acd3" {
		t.Fatalf("parse: %+v %v", snapshot, err)
	}
	invalid := map[string]string{
		"empty":           ``,
		"unknown field":   `{"version":"v","contracts":[{"method":"GET","path":"/a","status":200,"schema":"x","extra":1}]}`,
		"duplicate route": `{"version":"v","contracts":[{"method":"GET","path":"/a","status":200,"schema":"x"},{"method":"GET","path":"/a","status":201,"schema":"x"}]}`,
		"bad status":      `{"version":"v","contracts":[{"method":"GET","path":"/a","status":99,"schema":"x"}]}`,
		"missing version": `{"contracts":[{"method":"GET","path":"/a","status":200,"schema":"x"}]}`,
		"no contracts":    `{"version":"v","contracts":[]}`,
		"relative path":   `{"version":"v","contracts":[{"method":"GET","path":"a","status":200,"schema":"x"}]}`,
		"trailing":        `{"version":"v","contracts":[{"method":"GET","path":"/a","status":200,"schema":"x"}]}{}`,
		"duplicate key":   `{"version":"v","version":"w","contracts":[{"method":"GET","path":"/a","status":200,"schema":"x"}]}`,
	}
	for name, body := range invalid {
		if _, err := Parse([]byte(body)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, err := Parse([]byte(strings.Repeat("x", MaxSize+1))); err == nil {
		t.Fatal("oversized snapshot accepted")
	}
}

func TestCompareClassifiesChanges(t *testing.T) {
	baseline := fixture("dc8acd3",
		Contract{Method: "GET", Path: "/same", Status: 200, Schema: "object{a:bool}"},
		Contract{Method: "GET", Path: "/status", Status: 200, Schema: "object{a:bool}"},
		Contract{Method: "GET", Path: "/removed", Status: 200, Schema: "object{a:bool}"},
		Contract{Method: "GET", Path: "/schema", Status: 200, Schema: "object{a:bool}"},
	)
	current := fixture("current",
		Contract{Method: "GET", Path: "/same", Status: 200, Schema: "object{a:bool}"},
		Contract{Method: "GET", Path: "/status", Status: 500, Schema: "object{a:bool}"},
		Contract{Method: "GET", Path: "/schema", Status: 200, Schema: "object{a:bool,b:string}"},
		Contract{Method: "POST", Path: "/added", Status: 201, Schema: "object{id:number}"},
	)
	report := Compare(baseline, current)
	if report.Regressions != 2 || len(report.Changes) != 4 {
		t.Fatalf("report: %+v", report)
	}
	kinds := map[string]string{}
	for _, change := range report.Changes {
		kinds[change.Path] = change.Kind
	}
	if kinds["/status"] != "status" || kinds["/removed"] != "removed" ||
		kinds["/schema"] != "schema" || kinds["/added"] != "added" {
		t.Fatalf("kinds: %v", kinds)
	}
	if identical := Compare(baseline, baseline); len(identical.Changes) != 0 || identical.Regressions != 0 {
		t.Fatalf("identical: %+v", identical)
	}
	if _, err := report.Marshal(); err != nil {
		t.Fatal(err)
	}
}

func TestSignVerifyAndKeys(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	report := []byte(`{"baseline_version":"a","current_version":"b","changes":[],"regressions":0}`)
	signature, err := Sign(report, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(report, signature, &key.PublicKey); err != nil {
		t.Fatal(err)
	}
	if err := Verify(append(append([]byte{}, report...), ' '), signature, &key.PublicKey); err == nil {
		t.Fatal("altered report verified")
	}
	if err := Verify(report, signature, &other.PublicKey); err == nil {
		t.Fatal("wrong key verified")
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	if err != nil || !parsed.Equal(key) {
		t.Fatalf("private key round trip: %v", err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})); err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if parsedPub, err := ParsePublicKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})); err != nil || !parsedPub.Equal(&key.PublicKey) {
		fmt.Println(parsedPub, err)
		t.Fatalf("public key round trip: %v", err)
	}
	if _, err := ParsePrivateKeyPEM([]byte("nope")); err == nil {
		t.Fatal("invalid private key accepted")
	}
	if _, err := ParsePublicKeyPEM([]byte("nope")); err == nil {
		t.Fatal("invalid public key accepted")
	}
}

func TestSignAndVerifyRejectInvalidRequests(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(nil, key); err == nil {
		t.Fatal("empty report signed")
	}
	if _, err := Sign([]byte("report"), nil); err == nil {
		t.Fatal("nil key signed")
	}
	if _, err := Sign(make([]byte, MaxSize+1), key); err == nil {
		t.Fatal("oversized report signed")
	}
	signature, err := Sign([]byte("report"), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(nil, signature, &key.PublicKey); err == nil {
		t.Fatal("empty report verified")
	}
	if err := Verify([]byte("report"), nil, &key.PublicKey); err == nil {
		t.Fatal("missing signature verified")
	}
	if err := Verify([]byte("report"), signature, nil); err == nil {
		t.Fatal("nil key verified")
	}
	if err := Verify([]byte("report"), []byte("not-a-signature"), &key.PublicKey); err == nil {
		t.Fatal("malformed signature verified")
	}
}
