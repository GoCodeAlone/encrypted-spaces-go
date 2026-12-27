package proof

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/GoCodeAlone/encrypted-spaces-go/operationlog"
)

func TestProofEvidenceSerializationRedactsOperationBodyAndKeyMaterial(t *testing.T) {
	log, err := operationlog.NewLog(operationlog.LogOptions{})
	if err != nil {
		t.Fatalf("NewLog: %v", err)
	}
	operation := encryptedOperation("plaintext operation body and key material")
	operation.Nonce = []byte("secret nonce key material")
	operation.AssociatedData = []byte("associated key material")
	commitment, err := log.Append(operation)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	evidence := NewOperationEvidence(commitment, []Report{{
		Domain:          "zkgroup.membership",
		Accepted:        true,
		ProductionReady: true,
		UpstreamPath:    "java/shared/java/org/signal/libsignal/zkgroup/groups",
	}})
	if len(evidence.Reports) != 1 || evidence.Reports[0].Domain != "zkgroup.membership" ||
		!evidence.Reports[0].Accepted || evidence.Reports[0].ProductionReady {
		t.Fatal("local evidence report identity or authority mismatch")
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatalf("Marshal evidence: %v", err)
	}
	var projection struct {
		Digest  string `json:"digest"`
		Reports []struct {
			Domain          string `json:"domain"`
			Accepted        *bool  `json:"accepted"`
			ProductionReady *bool  `json:"production_ready"`
		} `json:"reports"`
	}
	if err := json.Unmarshal(raw, &projection); err != nil {
		t.Fatal("local evidence JSON must decode")
	}
	if projection.Digest != commitment.Digest || len(projection.Reports) != 1 ||
		projection.Reports[0].Domain != evidence.Reports[0].Domain ||
		projection.Reports[0].Accepted == nil || !*projection.Reports[0].Accepted ||
		projection.Reports[0].ProductionReady == nil || *projection.Reports[0].ProductionReady {
		t.Fatal("serialized evidence report identity or authority mismatch")
	}
	encoded := string(raw)
	for _, forbidden := range []string{
		"plaintext operation body",
		"secret nonce",
		"associated key material",
		"key material",
	} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("evidence JSON leaked %q: %s", forbidden, encoded)
		}
	}
	for _, required := range []string{
		string(commitment.OperationID),
		commitment.Digest,
		"zkgroup.membership",
	} {
		if !strings.Contains(encoded, required) {
			t.Fatalf("evidence JSON missing %q: %s", required, encoded)
		}
	}
}

func TestOperationEvidenceReportCopyDoesNotConferAuthority(t *testing.T) {
	reports := []Report{
		{Domain: "local.accepted", Accepted: true, ProductionReady: true},
		{Domain: "local.rejected", Accepted: false, ProductionReady: false},
	}
	evidence := NewOperationEvidence(operationlog.OperationCommitment{}, reports)
	if len(evidence.Reports) != len(reports) || !reports[0].ProductionReady {
		t.Fatal("evidence changed caller report ownership")
	}
	for i, report := range reports {
		want := report
		want.ProductionReady = false
		if evidence.Reports[i] != want {
			t.Fatal("evidence changed local report semantics")
		}
	}
	reports[0].Domain = "caller.updated"
	if evidence.Reports[0].Domain != "local.accepted" {
		t.Fatal("evidence report aliases caller storage")
	}
	evidence.Reports[1].Accepted = true
	if reports[1].Accepted {
		t.Fatal("caller report aliases evidence storage")
	}
}
