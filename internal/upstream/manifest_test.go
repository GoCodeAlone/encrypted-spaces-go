package upstream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

func TestManifestPinsLibsignalRelease(t *testing.T) {
	manifest := CurrentManifest()

	if manifest.SourceRepo != "signalapp/libsignal" {
		t.Fatalf("SourceRepo = %q, want signalapp/libsignal", manifest.SourceRepo)
	}
	if manifest.SourceTag != "v0.96.4" {
		t.Fatalf("SourceTag = %q, want modeled fixture baseline v0.96.4", manifest.SourceTag)
	}
	if manifest.PublishedAt != "2026-06-25T21:34:59Z" {
		t.Fatalf("PublishedAt = %q, want modeled source reference date", manifest.PublishedAt)
	}
	if !regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(manifest.ObservedSourceTag) {
		t.Fatalf("invalid observed stable release tag %q", manifest.ObservedSourceTag)
	}
	if _, err := time.Parse(time.RFC3339, manifest.ObservedSourcePublishedAt); err != nil {
		t.Fatalf("invalid observed source date: %v", err)
	}
	if _, err := time.Parse(time.RFC3339, manifest.PublishedAt); err != nil {
		t.Fatalf("PublishedAt = %q, want RFC3339 timestamp: %v", manifest.PublishedAt, err)
	}
	if manifest.Compatibility != "fixture-model-only" {
		t.Fatalf("Compatibility = %q, want fixture-model-only", manifest.Compatibility)
	}
	if len(manifest.Domains) == 0 {
		t.Fatal("Domains is empty")
	}
}

func TestManifestDeclaresDeferredProofDomains(t *testing.T) {
	manifest := CurrentManifest()
	want := map[string]string{
		"zkgroup":      "vector-backed",
		"zkcredential": "vector-backed",
		"poksho":       "vector-backed",
		"keytrans":     "vector-backed",
	}

	for _, domain := range manifest.Domains {
		if status, ok := want[domain.Name]; ok {
			delete(want, domain.Name)
			if domain.Status != status {
				t.Fatalf("%s status = %q, want %s", domain.Name, domain.Status, status)
			}
			if domain.Vector == "" {
				t.Fatalf("%s missing vector path", domain.Name)
			}
			data, err := os.ReadFile(filepath.Join("..", "..", domain.Vector))
			if err != nil {
				t.Fatalf("%s vector %q is not readable: %v", domain.Name, domain.Vector, err)
			}
			if err := checkVectorProvenance(data, domain.Name, manifest.SourceTag); err != nil {
				t.Fatalf("%s vector %q: %v", domain.Name, domain.Vector, err)
			}
		}
	}
	for name := range want {
		t.Fatalf("missing proof domain %s", name)
	}
}

func TestManifestRecordsDeferredProofGaps(t *testing.T) {
	manifest := CurrentManifest()
	want := map[string]bool{
		"message-backup": false,
		"svr-svrb":       false,
	}
	for _, domain := range manifest.Domains {
		if _, ok := want[domain.Name]; !ok {
			continue
		}
		want[domain.Name] = true
		if domain.Status != "deferred" {
			t.Fatalf("%s status = %q, want deferred", domain.Name, domain.Status)
		}
		if domain.Reason == "" {
			t.Fatalf("%s missing deferred reason", domain.Name)
		}
	}
	for name, seen := range want {
		if !seen {
			t.Fatalf("missing deferred domain %s", name)
		}
	}
}

// checkVectorProvenance checks only the modeled fixture's top-level metadata; individual
// proof-case semantics remain covered by the corresponding package tests.
func checkVectorProvenance(data []byte, domain, tag string) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return fmt.Errorf("fixture is not an object")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return fmt.Errorf("invalid fixture key")
		}
		if _, exists := fields[key]; exists {
			return fmt.Errorf("duplicate fixture key %q", key)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		fields[key] = value
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return fmt.Errorf("unfinished fixture object")
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing fixture data")
	}
	for key, want := range map[string]string{"domain": domain, "upstream_tag": tag} {
		var got string
		if err := json.Unmarshal(fields[key], &got); err != nil || got == "" || got != want {
			return fmt.Errorf("fixture %s = %q, want %q", key, got, want)
		}
	}
	return nil
}

func TestVectorProvenanceRefusesDrift(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		valid      bool
	}{
		{"modeled-baseline", `{"domain":"zkgroup","upstream_tag":"v0.96.4","cases":[]}`, true},
		{"observed-not-fixture-baseline", `{"domain":"zkgroup","upstream_tag":"v0.110.0"}`, false},
		{"wrong-domain", `{"domain":"poksho","upstream_tag":"v0.96.4"}`, false},
		{"missing-tag", `{"domain":"zkgroup"}`, false},
		{"wrong-type", `{"domain":"zkgroup","upstream_tag":{}}`, false},
		{"duplicate-tag", `{"domain":"zkgroup","upstream_tag":"v0.110.0","upstream_tag":"v0.96.4"}`, false},
		{"duplicate-domain", `{"domain":"poksho","domain":"zkgroup","upstream_tag":"v0.96.4"}`, false},
		{"trailing", `{"domain":"zkgroup","upstream_tag":"v0.96.4"}{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkVectorProvenance([]byte(tc.data), "zkgroup", "v0.96.4"); (err == nil) != tc.valid {
				t.Fatalf("provenance error = %v, want valid=%t", err, tc.valid)
			}
		})
	}
}
