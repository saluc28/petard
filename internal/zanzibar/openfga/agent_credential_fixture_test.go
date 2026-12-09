package openfga

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/server"

	"github.com/saluc28/petard/internal/zanzibar"
)

// agentCredentialDir is the agent-credential OpenFGA fixture: an agent platform
// whose open delegation endpoint and self-serve maintainer endpoint let a session
// that may only audit the deploy tool reach the production credential stored on it.
var agentCredentialDir = filepath.Join("..", "..", "..", "fixtures", "agent-credential", "openfga")

// agentCredentialStore reads the store file of the fixture and the write model beside it.
func agentCredentialStore(t *testing.T) (*File, *zanzibar.WriteModel) {
	t.Helper()
	files, err := Find([]string{filepath.Join(agentCredentialDir, "store.fga.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("the store file reads as %d inputs, want 1", len(files))
	}
	wm, err := zanzibar.LoadWriteModel(filepath.Join(agentCredentialDir, "writes.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return files[0], wm
}

// agentCredentialModel is the text of the fixture's model, as a server takes it.
func agentCredentialModel(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(agentCredentialDir, "model.fga"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// newAgentCredentialStore is a store of s holding the fixture's model and the tuples.
func newAgentCredentialStore(ctx context.Context, t *testing.T, s *server.Server, tuples []zanzibar.Relationship) oracleModel {
	t.Helper()
	store, err := s.CreateStore(ctx, &openfgav1.CreateStoreRequest{Name: "petard-agent-credential"})
	if err != nil {
		t.Fatal(err)
	}
	model := oracleModel{server: s, store: store.GetId()}
	model.write(ctx, t, agentCredentialModel(t))
	keys := make([]*openfgav1.TupleKey, 0, len(tuples))
	for _, tuple := range tuples {
		keys = append(keys, tupleKeyOf(t, tuple))
	}
	model.writeTuples(ctx, t, keys)
	return model
}

// The fixture reports three kinds of escalation: a delegation that does not narrow
// (PTD-ZAN-006), a weaker permission gating a stronger write (PTD-ZAN-007), and
// joining the maintainer set a credential grants read to (PTD-ZAN-005). The named
// assistant, a workload identity that may only audit the deploy tool, raises read
// on the production credential stored on it: it delegates its own session a caller
// of the tool and writes itself a maintainer, a chain of two writes. A coalition
// starting from nothing spawns a session first, a chain of three. OpenFGA carries
// no expiration, so the stale-authority aspect does not apply; the SpiceDB twin is
// where it would.
func TestAgentCredentialFixture(t *testing.T) {
	store, wm := agentCredentialStore(t)

	seen := map[string]bool{}
	for _, m := range zanzibar.Run(sampleOf(store), wm) {
		if m.Verdict != zanzibar.Finding {
			t.Errorf("%s: %s, want a finding", m.Subject, m.Verdict)
		}
		seen[m.PatternID] = true
	}
	for _, want := range []string{"PTD-ZAN-005", "PTD-ZAN-006", "PTD-ZAN-007"} {
		if !seen[want] {
			t.Errorf("the fixture does not report %s; got %v", want, seen)
		}
	}

	// With no write model nothing is reported: the model carries no condition, so
	// there is not even a self-asserted-exemption candidate.
	if got := zanzibar.Run(sampleOf(store), nil); len(got) != 0 {
		t.Errorf("with no write model it reports %d matches, want none", len(got))
	}

	assistant := zanzibar.Object{Type: "user", ID: "11111111-1111-1111-1111-111111111111"}
	credential := zanzibar.Object{Type: "credential", ID: "prod-api-key"}
	classified, err := zanzibar.Classify(store.Schema.Model, wm, store.Schema, store.Relationships, []zanzibar.Object{assistant}, zanzibar.Options{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	var read *zanzibar.ClassifiedEscalation
	for i := range classified {
		if classified[i].Object == credential && classified[i].Permission == "read" {
			read = &classified[i]
		}
	}
	if read == nil {
		t.Fatalf("the assistant does not raise read on %s; got %+v", credential, classified)
	}
	if read.Category != zanzibar.CategoryAssumableIdentity {
		t.Errorf("category = %s, want %s", read.Category, zanzibar.CategoryAssumableIdentity)
	}
	if len(read.Writes) != 2 {
		t.Errorf("the witness is %d writes, want a chain of 2", len(read.Writes))
	}
	if read.DefeatsExpiry {
		t.Error("DefeatsExpiry is set, but OpenFGA carries no expiration")
	}
}

// The checks the store file asserts are the answers OpenFGA gives on the file as it
// stands: the assistant may audit the deploy tool and not call or configure it and
// cannot read the credential, and the release session can.
func TestAgentCredentialFixtureChecksHoldOnCheck(t *testing.T) {
	ctx := t.Context()
	s := newFixtureServer(t)
	store, _ := agentCredentialStore(t)
	model := newAgentCredentialStore(ctx, t, s, store.Relationships)
	if len(store.Assertions) == 0 {
		t.Fatal("the store file asserts no check")
	}
	for _, check := range store.Assertions {
		allowed, err := model.check(ctx, t, check)
		if err != nil {
			t.Errorf("%s: %v", check, err)
			continue
		}
		if allowed != (check.Level == zanzibar.Yes) {
			t.Errorf("%s: OpenFGA says %v, the file says %s", check, allowed, check.Level)
		}
	}
}

// Every escalation the engine finds for the assistant is one OpenFGA's own Check
// shows: from the tuples of the store the permission is not allowed, and after the
// writes of the witness, made in order, it is allowed for the assistant or for a
// session the witness spawned.
func TestAgentCredentialFixtureWitnessHoldsOnCheck(t *testing.T) {
	ctx := t.Context()
	s := newFixtureServer(t)
	store, wm := agentCredentialStore(t)
	schema := store.Schema
	assistant := zanzibar.Object{Type: "user", ID: "11111111-1111-1111-1111-111111111111"}

	classified, err := zanzibar.Classify(schema.Model, wm, schema, store.Relationships, []zanzibar.Object{assistant}, zanzibar.Options{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if len(classified) == 0 {
		t.Fatal("the assistant raises nothing to replay")
	}
	for _, esc := range classified {
		replayAgentCredentialWitness(ctx, t, s, store.Relationships, assistant, esc)
	}
}

// replayAgentCredentialWitness makes the writes of an escalation on a new store and
// asks Check for the permission before and after.
func replayAgentCredentialWitness(ctx context.Context, t *testing.T, s *server.Server, start []zanzibar.Relationship, attacker zanzibar.Object, esc zanzibar.ClassifiedEscalation) {
	t.Helper()
	model := newAgentCredentialStore(ctx, t, s, start)
	asks := func(o zanzibar.Object) zanzibar.Assertion {
		return zanzibar.Assertion{Resource: esc.Object, Name: esc.Permission, Subject: zanzibar.Subject{Object: o}}
	}

	if allowed, _ := model.check(ctx, t, asks(attacker)); allowed {
		t.Errorf("%s: Check allows it before the writes: %v", asks(attacker), esc.Writes)
		return
	}

	coalition := []zanzibar.Object{attacker}
	for _, step := range esc.Writes {
		if step.Created != (zanzibar.Object{}) {
			coalition = append(coalition, step.Created)
		}
		if step.Relationship.Resource == (zanzibar.Object{}) {
			continue
		}
		key := tupleKeyOf(t, step.Relationship)
		request := &openfgav1.WriteRequest{StoreId: model.store, AuthorizationModelId: model.id}
		if step.Delete {
			request.Deletes = &openfgav1.WriteRequestDeletes{TupleKeys: []*openfgav1.TupleKeyWithoutCondition{
				{User: key.GetUser(), Relation: key.GetRelation(), Object: key.GetObject()},
			}}
		} else {
			request.Writes = &openfgav1.WriteRequestWrites{TupleKeys: []*openfgav1.TupleKey{key}}
		}
		if _, err := s.Write(ctx, request); err != nil {
			t.Errorf("%s: OpenFGA refuses a write of the witness, %s: %v", asks(attacker), step.Relationship, err)
			return
		}
	}

	for _, member := range coalition {
		if allowed, _ := model.check(ctx, t, asks(member)); allowed {
			return
		}
	}
	t.Errorf("%s: Check does not allow it for %v after the writes %v", asks(attacker), coalition, esc.Writes)
}
