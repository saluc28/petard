package spicedb

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/saluc28/petard/internal/zanzibar"
)

// fixtureProof is the proof of one escalation of the SpiceDB fixture.
type fixtureProof struct {
	heading string
	proof   *zanzibar.Proof
}

// fixtureProofs are the proofs of every escalation the fixture holds, with the schema
// they were found in. Every escalation of the fixture has one.
func fixtureProofs(t *testing.T) (*Schema, []fixtureProof) {
	t.Helper()
	f := findOne(t, fixtureValidation)
	wm, err := zanzibar.LoadWriteModel(fixtureWrites)
	if err != nil {
		t.Fatal(err)
	}
	var out []fixtureProof
	for _, m := range zanzibar.Run(f.Sample(time.Now()), wm) {
		if m.Raise == nil {
			continue
		}
		heading := m.PatternID + " " + m.Subject
		if m.Raise.Proof == nil {
			t.Fatalf("%s has no proof: %s", heading, m.Raise.NoProof)
		}
		out = append(out, fixtureProof{heading: heading, proof: m.Raise.Proof})
	}
	if len(out) == 0 {
		t.Fatal("the fixture has no escalation")
	}
	return f.Schema, out
}

// writeProof writes the files of a proof under dir and returns their paths.
func writeProof(t *testing.T, s *Schema, dir, name string, p *zanzibar.Proof) []string {
	t.Helper()
	files, err := s.ProofFiles(dir, name, []string{"A proof."}, p)
	if err != nil {
		t.Fatalf("ProofFiles(%s): %v", name, err)
	}
	paths := make([]string, 0, len(files))
	for _, f := range files {
		full := filepath.Join(dir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, f.Content, 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, full)
	}
	return paths
}

// The files of a proof read back as the proof they were written from: each holds the
// relationships of its state, and asserts each check of the state at the level the
// engine expects, which the engine gives again over what the file holds.
func TestProofFilesReadBackAsTheProof(t *testing.T) {
	schema, proofs := fixtureProofs(t)
	dir := t.TempDir()
	for i, fp := range proofs {
		paths := writeProof(t, schema, dir, "p"+string(rune('a'+i)), fp.proof)
		if len(paths) != len(fp.proof.States) {
			t.Fatalf("%s: %d files for %d states", fp.heading, len(paths), len(fp.proof.States))
		}
		for j, path := range paths {
			state := fp.proof.States[j]
			read := findOne(t, path)
			if got, want := relationshipTexts(t, read.Relationships), relationshipTexts(t, state.Relationships); !slices.Equal(got, want) {
				t.Errorf("%s, %s: reads back %v, want %v", fp.heading, path, got, want)
			}
			var asked []string
			for _, c := range state.Checks {
				asked = append(asked, c.String()+" "+c.Level.String())
			}
			var got []string
			checker := zanzibar.NewChecker(read.Schema.Model, read.Relationships, read.Schema, time.Now())
			for _, a := range read.Assertions {
				got = append(got, a.String()+" "+a.Level.String())
				answer, err := checker.Check(a.Resource, a.Name, a.Subject, a.Context)
				if err != nil {
					t.Fatal(err)
				}
				if answer.Level != a.Level {
					t.Errorf("%s, %s: asserts %s %v and the engine gives %v over the file", fp.heading, path, a, a.Level, answer.Level)
				}
			}
			slices.Sort(asked)
			slices.Sort(got)
			if !slices.Equal(got, asked) {
				t.Errorf("%s, %s: asserts %v, want %v", fp.heading, path, got, asked)
			}
		}
	}
}

// relationshipTexts are relationships as SpiceDB writes them, caveat and expiration
// included, so two lists compare on everything a relationship holds.
func relationshipTexts(t *testing.T, rels []zanzibar.Relationship) []string {
	t.Helper()
	out := make([]string, 0, len(rels))
	for _, r := range rels {
		text, err := relationshipText(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, text)
	}
	slices.Sort(out)
	return out
}

// The proofs against SpiceDB itself: zed validate passes on every proof of the fixture,
// and fails on each once its last state holds the store before the writes, so a proof
// that passes says what the writes do and not what the store already held.
func TestOracleProofs(t *testing.T) {
	zed := os.Getenv(zedEnv)
	if zed == "" {
		t.Skipf("%s is not set: the oracle needs the zed binary", zedEnv)
	}
	schema, proofs := fixtureProofs(t)
	dir := t.TempDir()
	for i, fp := range proofs {
		name := "p" + string(rune('a'+i))
		if out, err := exec.Command(zed, append([]string{"validate"}, writeProof(t, schema, dir, name, fp.proof)...)...).CombinedOutput(); err != nil {
			t.Errorf("%s: zed validate fails: %v\n%s", fp.heading, err, tail(out))
		}

		undone := *fp.proof
		undone.States = slices.Clone(fp.proof.States)
		last := len(undone.States) - 1
		undone.States[last].Relationships = undone.States[0].Relationships
		if out, err := exec.Command(zed, append([]string{"validate"}, writeProof(t, schema, dir, name+"-undone", &undone)...)...).CombinedOutput(); err == nil {
			t.Errorf("%s: zed validate passes without the writes\n%s", fp.heading, tail(out))
		}
	}
}

// A ban its holder may touch again, where the relation takes it with a caveat, is a deny
// lifted by a rewrite: SpiceDB writes the touched relationship in place of the one there
// (internal/datastore/memdb/readwrite.go:98-119 at v1.57.1). A caveat the writer fills
// is written with a context that makes it false, and view rises to yes; one whose
// parameter the application fills is written with no context, and view rises to
// caveated. The finding has a proof, a file for each state, the last holding the ban as
// the touch writes it, and when zed is named, zed validate passes on it and fails once
// its last state holds the store before the rewrite.
func TestATouchThatRewritesABanHasAProof(t *testing.T) {
	schema, err := Compile("touch.zed", nil, 1, `caveat flag_ok(flag bool) {
	flag
}

definition user {}

definition document {
	relation viewer: user
	relation banned: user | user with flag_ok
	permission view = viewer - banned
}`)
	if err != nil {
		t.Fatal(err)
	}
	relationships, err := ParseRelationships("touch.yaml", 1, "document:readme#viewer@user:mallory\ndocument:readme#banned@user:mallory")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		filler  zanzibar.Filler
		after   zanzibar.Level
		written string
	}{
		{name: "the writer fills the caveat", filler: zanzibar.FillerWriter, after: zanzibar.Yes, written: `document:readme#banned@user:mallory[flag_ok:{"flag":false}]`},
		{name: "the application fills the caveat", filler: zanzibar.FillerApplication, after: zanzibar.Conditional, written: `document:readme#banned@user:mallory[flag_ok]`},
	}
	zed := os.Getenv(zedEnv)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wm := &zanzibar.WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*zanzibar.WriteRule{{
				Resource: "document", Relation: "banned", Operations: []zanzibar.Operation{zanzibar.Touch},
				Gate: zanzibar.Gate{Anyone: true}, Subject: zanzibar.SubjectSpec{Self: true},
				Caveats: []zanzibar.CaveatWrite{{Name: "flag_ok", Parameters: map[string]zanzibar.Filler{"flag": tt.filler}}},
			}}}
			sample := zanzibar.Sample{Model: schema.Model, Relationships: relationships, Caveats: schema, Now: time.Now()}

			var proof *zanzibar.Proof
			for _, m := range zanzibar.Run(sample, wm) {
				if m.Raise == nil || m.PatternID != "PTD-ZAN-002" || m.Raise.Kind != "a deny lifted by a rewrite" {
					continue
				}
				if m.Raise.After != tt.after {
					t.Errorf("%s rises to %s, want %s", m.Subject, m.Raise.After, tt.after)
				}
				if m.Raise.Proof == nil {
					t.Fatalf("%s has no proof: %s", m.Subject, m.Raise.NoProof)
				}
				proof = m.Raise.Proof
			}
			if proof == nil {
				t.Fatal("no deny lifted by a rewrite")
			}
			dir := t.TempDir()
			paths := writeProof(t, schema, dir, "rewrite", proof)
			if len(paths) != len(proof.States) {
				t.Fatalf("%d files for %d states", len(paths), len(proof.States))
			}
			last := findOne(t, paths[len(paths)-1])
			if got := relationshipTexts(t, last.Relationships); !slices.Contains(got, tt.written) {
				t.Errorf("the last state holds %v, want %s", got, tt.written)
			}

			if zed == "" {
				return
			}
			if out, err := exec.Command(zed, append([]string{"validate"}, paths...)...).CombinedOutput(); err != nil {
				t.Errorf("zed validate fails: %v\n%s", err, tail(out))
			}
			undone := *proof
			undone.States = slices.Clone(proof.States)
			undone.States[len(undone.States)-1].Relationships = undone.States[0].Relationships
			if out, err := exec.Command(zed, append([]string{"validate"}, writeProof(t, schema, dir, "rewrite-undone", &undone)...)...).CombinedOutput(); err == nil {
				t.Errorf("zed validate passes without the rewrite\n%s", tail(out))
			}
		})
	}
}

// A loop that SpiceDB fails a check on stands between the attacker and view: the
// document is its own parent, and view reads the parent in the base of an exclusion,
// which SpiceDB answers only once every way has, so the check follows the loop to its
// depth limit and fails even once the attacker is a viewer. Deleting the loop is the
// second write, and the finding is read from the first, the viewer write, with a proof
// that zed validate passes, when zed is named, and that fails once its last state holds
// the store before the writes.
func TestALoopDeletedForARaiseHasAProof(t *testing.T) {
	schema, err := Compile("loop.zed", nil, 1, `definition user {}

definition doc {
	relation parent: doc
	relation viewer: user
	relation banned: user
	permission view = (viewer + parent->view) - banned
}`)
	if err != nil {
		t.Fatal(err)
	}
	relationships, err := ParseRelationships("loop.yaml", 1, "doc:d#parent@doc:d\ndoc:d#banned@user:bob")
	if err != nil {
		t.Fatal(err)
	}
	wm := &zanzibar.WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*zanzibar.WriteRule{
		{Resource: "doc", Relation: "viewer", Operations: []zanzibar.Operation{zanzibar.Create}, Gate: zanzibar.Gate{Anyone: true}, Subject: zanzibar.SubjectSpec{Self: true}},
		{Resource: "doc", Relation: "parent", Operations: []zanzibar.Operation{zanzibar.Create, zanzibar.Delete}, Gate: zanzibar.Gate{Anyone: true}, Subject: zanzibar.SubjectSpec{Any: true}},
	}}
	sample := zanzibar.Sample{Model: schema.Model, Relationships: relationships, Caveats: schema, Now: time.Now()}
	var proof *zanzibar.Proof
	var viewer string
	for _, m := range zanzibar.Run(sample, wm) {
		if m.Raise == nil || !slices.ContainsFunc(m.Raise.Witness, func(s zanzibar.WitnessStep) bool {
			return s.Verb == "delete" && s.Tuple == "doc:d#parent@doc:d"
		}) {
			continue
		}
		for _, s := range m.Raise.Witness {
			if s.Decisive {
				viewer = s.Tuple
			}
		}
		if !strings.HasPrefix(viewer, "doc:d#viewer@") {
			t.Errorf("%s %s is read from %q, want the viewer write", m.PatternID, m.Subject, viewer)
		}
		if m.Raise.Proof == nil {
			t.Fatalf("%s %s has no proof: %s", m.PatternID, m.Subject, m.Raise.NoProof)
		}
		proof = m.Raise.Proof
	}
	if proof == nil {
		t.Fatal("no raise deletes the loop")
	}
	dir := t.TempDir()
	paths := writeProof(t, schema, dir, "unloop", proof)
	last := findOne(t, paths[len(paths)-1])
	if got := relationshipTexts(t, last.Relationships); slices.Contains(got, "doc:d#parent@doc:d") || !slices.Contains(got, viewer) {
		t.Errorf("the last state holds %v, want %s written and the loop deleted", got, viewer)
	}

	zed := os.Getenv(zedEnv)
	if zed == "" {
		return
	}
	if out, err := exec.Command(zed, append([]string{"validate"}, paths...)...).CombinedOutput(); err != nil {
		t.Errorf("zed validate fails: %v\n%s", err, tail(out))
	}
	// SpiceDB fails the check before the writes, so the proof states nothing there and
	// starts after them; the store before the writes is put back by hand.
	undone := *proof
	undone.States = slices.Clone(proof.States)
	undone.States[len(undone.States)-1].Relationships = relationships
	if out, err := exec.Command(zed, append([]string{"validate"}, writeProof(t, schema, dir, "unloop-undone", &undone)...)...).CombinedOutput(); err == nil {
		t.Errorf("zed validate passes without the writes\n%s", tail(out))
	}
}

// A touch is not taken to rewrite a relation an all arrow walks. SpiceDB asks every
// relationship such an arrow walks and adds its caveat to the answer
// (internal/graph/check.go:914-938 at v1.57.1), so a relationship written again with a
// caveat that does not hold fails the arrow, where one that is not there is not walked.
// No rewrite lifts anything here, and when zed is named it holds the two stores apart:
// view is denied with the relationship rewritten and granted with it deleted.
func TestATouchDoesNotRewriteARelationAnAllArrowWalks(t *testing.T) {
	const schemaText = `caveat flag_ok(flag bool) {
  flag
}

definition user {}

definition folder {
  relation viewer: user
  permission view = viewer
}

definition document {
  relation parent: folder | folder with flag_ok
  permission view = parent.all(view)
}`
	schema, err := Compile("all.zed", nil, 1, schemaText)
	if err != nil {
		t.Fatal(err)
	}
	relationships, err := ParseRelationships("all.yaml", 1, "document:d#parent@folder:f1\ndocument:d#parent@folder:f2\nfolder:f2#viewer@user:mallory")
	if err != nil {
		t.Fatal(err)
	}
	wm := &zanzibar.WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*zanzibar.WriteRule{{
		Resource: "document", Relation: "parent", Operations: []zanzibar.Operation{zanzibar.Touch},
		Gate: zanzibar.Gate{Anyone: true}, Subject: zanzibar.SubjectSpec{Any: true},
	}}}
	sample := zanzibar.Sample{Model: schema.Model, Relationships: relationships, Caveats: schema, Now: time.Now()}
	for _, m := range zanzibar.Run(sample, wm) {
		if m.Raise != nil {
			t.Errorf("%s: a touch of a relation an all arrow walks lifts nothing", m.Subject)
		}
	}

	zed := os.Getenv(zedEnv)
	if zed == "" {
		return
	}
	dir := t.TempDir()
	for name, store := range map[string]string{
		"rewritten": "document:d#parent@folder:f1[flag_ok:{\"flag\":false}]\n  document:d#parent@folder:f2\n  folder:f2#viewer@user:mallory\nassertions:\n  assertFalse:\n",
		"deleted":   "document:d#parent@folder:f2\n  folder:f2#viewer@user:mallory\nassertions:\n  assertTrue:\n",
	} {
		file := filepath.Join(dir, name+".yaml")
		content := "schema: |-\n  " + strings.ReplaceAll(schemaText, "\n", "\n  ") + "\nrelationships: |-\n  " + store + "    - document:d#view@user:mallory\n"
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(zed, "validate", file).CombinedOutput(); err != nil {
			t.Errorf("%s: zed validate fails: %v\n%s", name, err, tail(out))
		}
	}
}

// A touch rewrites a ban whatever the type of the parameter its writer fills: the engine
// finds a context of that type that SpiceDB reads and that makes the caveat false, and
// when zed is named, zed validate passes on the proof. Each caveat here is false only for
// the last value the engine tries for its type, so that value is one SpiceDB reads.
func TestATouchRewritesABanWithACaveatOfEachType(t *testing.T) {
	tests := []struct {
		typ, expr string
	}{
		{typ: "bool", expr: "value"},
		{typ: "int", expr: "value < 1000000"},
		{typ: "uint", expr: "value < 1000000"},
		{typ: "double", expr: "value < 1000000.0"},
		{typ: "string", expr: `value == ""`},
		{typ: "bytes", expr: `value == b""`},
		{typ: "duration", expr: `value < duration("876000h")`},
		{typ: "timestamp", expr: `value < timestamp("2999-12-31T23:59:59Z")`},
		{typ: "ipaddress", expr: `!value.in_cidr("192.168.0.0/16")`},
		{typ: "list<string>", expr: `!("x" in value)`},
		{typ: "map<bool>", expr: "size(value) > 0"},
		{typ: "any", expr: `value != ""`},
	}
	zed := os.Getenv(zedEnv)
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			schema, err := Compile("typed.zed", nil, 1, fmt.Sprintf(`caveat in_force(value %s) {
	%s
}

definition user {}

definition document {
	relation viewer: user
	relation banned: user | user with in_force
	permission view = viewer - banned
}`, tt.typ, tt.expr))
			if err != nil {
				t.Fatal(err)
			}
			relationships, err := ParseRelationships("typed.yaml", 1, "document:readme#viewer@user:mallory\ndocument:readme#banned@user:mallory")
			if err != nil {
				t.Fatal(err)
			}
			wm := &zanzibar.WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*zanzibar.WriteRule{{
				Resource: "document", Relation: "banned", Operations: []zanzibar.Operation{zanzibar.Touch},
				Gate: zanzibar.Gate{Anyone: true}, Subject: zanzibar.SubjectSpec{Self: true},
			}}}
			sample := zanzibar.Sample{Model: schema.Model, Relationships: relationships, Caveats: schema, Now: time.Now()}

			var proof *zanzibar.Proof
			for _, m := range zanzibar.Run(sample, wm) {
				if m.Raise != nil && m.Raise.Kind == "a deny lifted by a rewrite" {
					proof = m.Raise.Proof
				}
			}
			if proof == nil {
				t.Fatal("no deny lifted by a rewrite with a proof")
			}
			if zed == "" {
				return
			}
			paths := writeProof(t, schema, t.TempDir(), "typed", proof)
			if out, err := exec.Command(zed, append([]string{"validate"}, paths...)...).CombinedOutput(); err != nil {
				t.Errorf("zed validate fails: %v\n%s", err, tail(out))
			}
		})
	}
}

// What SpiceDB asks of a relationship before it stores one is what a proof asks of the
// relationships it writes.
func TestAdmit(t *testing.T) {
	schema, err := Compile("admit.zed", nil, 1, `use expiration

caveat open(allowed bool) {
	allowed
}

definition user {}

definition group {
	relation member: user
}

definition document {
	relation viewer: user | user:* | group#member | user with open
	relation editor: user with expiration
	relation owner: user with open
	permission view = viewer + editor + owner
}`)
	if err != nil {
		t.Fatal(err)
	}
	tomorrow := time.Now().Add(24 * time.Hour)
	tuple := func(subject string, caveat *zanzibar.CaveatUse, expires *time.Time, relation string) zanzibar.Relationship {
		r := zanzibar.Relationship{Resource: zanzibar.Object{Type: "document", ID: "readme"}, Relation: relation, Caveat: caveat, Expires: expires}
		typ, rest, _ := strings.Cut(subject, ":")
		id, userset, _ := strings.Cut(rest, "#")
		r.Subject = zanzibar.Subject{Object: zanzibar.Object{Type: typ, ID: id}, Relation: userset}
		return r
	}
	tests := []struct {
		name     string
		r        zanzibar.Relationship
		expected string
	}{
		{name: "a plain subject", r: tuple("user:alice", nil, nil, "viewer")},
		{name: "a wildcard", r: tuple("user:*", nil, nil, "viewer")},
		{name: "a userset", r: tuple("group:eng#member", nil, nil, "viewer")},
		{name: "a caveat with its context", r: tuple("user:alice", &zanzibar.CaveatUse{Name: "open", Context: map[string]any{"allowed": true}}, nil, "viewer")},
		{name: "a caveat without a context", r: tuple("user:alice", &zanzibar.CaveatUse{Name: "open"}, nil, "viewer")},
		{name: "an expiration", r: tuple("user:alice", nil, &tomorrow, "editor")},
		{name: "a permission", r: tuple("user:alice", nil, nil, "view"), expected: "is not a relation"},
		{name: "a type the relation does not allow", r: tuple("group:eng", nil, nil, "viewer"), expected: "does not allow this subject without a caveat"},
		{name: "no expiration where one is required", r: tuple("user:alice", nil, nil, "editor"), expected: "does not allow this subject without a caveat"},
		{name: "no caveat where one is required", r: tuple("user:alice", nil, nil, "owner"), expected: "does not allow this subject without a caveat"},
		{name: "a caveat the relation does not allow", r: tuple("user:alice", &zanzibar.CaveatUse{Name: "open"}, nil, "editor"), expected: "with caveat open"},
		{name: "a context of the wrong type", r: tuple("user:alice", &zanzibar.CaveatUse{Name: "open", Context: map[string]any{"allowed": "yes"}}, nil, "viewer"), expected: "allowed"},
		{name: "a context naming no parameter", r: tuple("user:alice", &zanzibar.CaveatUse{Name: "open", Context: map[string]any{"other": true}}, nil, "viewer"), expected: "other"},
		{name: "a resource identifier SpiceDB cannot store", r: zanzibar.Relationship{Resource: zanzibar.Object{Type: "document", ID: "read me"}, Relation: "viewer", Subject: zanzibar.Subject{Object: zanzibar.Object{Type: "user", ID: "alice"}}}, expected: "resource id"},
		{name: "a subject identifier a validation file cannot hold", r: tuple("user:al ice", nil, nil, "viewer"), expected: "cannot hold it"},
		{name: "an undefined subject type", r: tuple("team:eng", nil, nil, "viewer"), expected: "the subject is not defined"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := schema.Admit(tt.r)
			switch {
			case tt.expected == "" && err != nil:
				t.Errorf("Admit(%s) = %v, want nil", tt.r, err)
			case tt.expected != "" && (err == nil || !strings.Contains(err.Error(), tt.expected)):
				t.Errorf("Admit(%s) = %v, want an error saying %q", tt.r, err, tt.expected)
			case err != nil && !errors.Is(err, ErrProof):
				t.Errorf("Admit(%s) = %v, want it to wrap %v", tt.r, err, ErrProof)
			}
		})
	}
}

// An empty line of a comment loses the space the generator leaves after //, and nothing
// else on any line changes.
func TestTrimComments(t *testing.T) {
	text := "// a comment\n// \ndefinition user {} \n\t// \ncaveat c(x int) {\n\tx > 1 \n}"
	want := "// a comment\n//\ndefinition user {} \n\t//\ncaveat c(x int) {\n\tx > 1 \n}"
	if got := trimComments(text); got != want {
		t.Errorf("trimComments = %q, want %q", got, want)
	}
}
