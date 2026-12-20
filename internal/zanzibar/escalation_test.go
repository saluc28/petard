package zanzibar

import (
	"slices"
	"testing"
	"time"
)

// findEscalation returns the escalation on an object and permission whose
// decisive write is the given relationship, or reports that none matched.
func findEscalation(escs []Escalation, object Object, permission string, decisive Relationship) (Escalation, bool) {
	for _, e := range escs {
		if e.Object != object || e.Permission != permission {
			continue
		}
		step, ok := e.Decisive()
		if ok && step.Relationship.String() == decisive.String() && !step.Delete {
			return e, true
		}
	}
	return Escalation{}, false
}

// A coalition that writes itself a viewer raises its view of a document it did
// not own, and the witness is that one write.
func TestEscalationsSelfWrite(t *testing.T) {
	model := documents(t)
	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
		{Resource: "document", Relation: "viewer", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}},
	}}
	roadmap := object("document:roadmap")
	mallory := object("user:mallory")
	start := []Relationship{rel("document:roadmap", "owner", "user:olivia")}

	escs, err := Escalations(model, wm, nil, start, []Object{mallory}, Options{Now: time.Unix(0, 0)})
	if err != nil {
		t.Fatalf("Escalations: %v", err)
	}

	esc, ok := findEscalation(escs, roadmap, "view", rel("document:roadmap", "viewer", "user:mallory"))
	if !ok {
		t.Fatalf("no escalation on document:roadmap#view by writing viewer@mallory; got %+v", escs)
	}
	if esc.Before != No || esc.After != Yes {
		t.Errorf("view goes from %s to %s, want no to yes", esc.Before, esc.After)
	}
	if len(esc.Writes) != 1 {
		t.Fatalf("witness has %d writes, want 1: %+v", len(esc.Writes), esc.Writes)
	}
	step := esc.Writes[0]
	if step.Rule == nil || step.Rule.Relation != "viewer" || step.Delete {
		t.Errorf("the decisive write = %+v, want an add of viewer by the viewer rule", step)
	}
}

// A gate that only opens after a first write gives a two-write witness, and the
// decisive write is the second. Writing a viewer is open to anyone and raises
// view in one write; writing an editor is gated on holding view, so edit rises
// only after the viewer is written, and its witness is those two writes.
func TestEscalationsGateChain(t *testing.T) {
	model := documents(t)
	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
		{Resource: "document", Relation: "viewer", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}},
		{Resource: "document", Relation: "editor", Operations: []Operation{Create}, Gate: Gate{Holds: "view"}, Subject: SubjectSpec{Self: true}},
	}}
	roadmap := object("document:roadmap")
	mallory := object("user:mallory")
	start := []Relationship{rel("document:roadmap", "owner", "user:olivia")}

	escs, err := Escalations(model, wm, nil, start, []Object{mallory}, Options{Now: time.Unix(0, 0)})
	if err != nil {
		t.Fatalf("Escalations: %v", err)
	}

	// view rises on the viewer write, which anyone may make, so its witness is
	// that one write.
	if esc, ok := findEscalation(escs, roadmap, "view", rel("document:roadmap", "viewer", "user:mallory")); !ok {
		t.Errorf("no escalation on view by writing viewer@mallory; got %+v", escs)
	} else if len(esc.Writes) != 1 {
		t.Errorf("view witness has %d writes, want 1", len(esc.Writes))
	}

	// edit rises on the editor write, whose gate holds only once view is held, so
	// that witness is the viewer write and then the editor.
	esc, ok := findEscalation(escs, roadmap, "edit", rel("document:roadmap", "editor", "user:mallory"))
	if !ok {
		t.Fatalf("no escalation on edit by writing editor@mallory; got %+v", escs)
	}
	if len(esc.Writes) != 2 {
		t.Errorf("edit-through-editor witness has %d writes, want 2: %+v", len(esc.Writes), esc.Writes)
	}
}

// A write gated on a permission held on the tuple's subject, not on the
// resource, is the shape of granting a group a right by editing the group: the
// tuple lands on the resource with the group's members as the subject, and the
// right to edit the group authorizes it. A coalition that may edit a group it
// belongs to writes the group a right it never held and rises to it. Without the
// right to edit the group the subject gate does not hold, the write is no move,
// and nothing rises.
func TestEscalationsSubjectGate(t *testing.T) {
	grp := &Type{
		Name: "grp",
		Relations: []*Relation{
			{Name: "member", Allowed: []Allowed{{Type: "user"}}},
			{Name: "can_edit", Allowed: []Allowed{{Type: "user"}, {Type: "grp", Relation: "member"}}},
		},
	}
	thing := &Type{
		Name: "thing",
		Relations: []*Relation{
			{Name: "admin", Allowed: []Allowed{{Type: "user"}, {Type: "grp", Relation: "member"}}},
		},
		Permissions: []*Permission{{Name: "use", Expr: Computed{Name: "admin"}}},
	}
	model, err := NewModel([]*Type{{Name: "user"}, grp, thing}, nil)
	if err != nil {
		t.Fatal(err)
	}

	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
		{Resource: "thing", Relation: "admin", Operations: []Operation{Create}, Gate: Gate{HoldsOnSubject: "can_edit"}, Subject: SubjectSpec{Types: []string{"grp#member"}}},
	}}

	attacker := object("user:attacker")
	target := object("thing:t1")
	decisive := rel("thing:t1", "admin", "grp:g1#member")

	// Held: the attacker belongs to g1 and may edit it, so it writes g1 the admin
	// of a thing it did not hold, and rises to use through its membership.
	held := []Relationship{
		rel("grp:g1", "member", "user:attacker"),
		rel("grp:g1", "can_edit", "user:attacker"),
		rel("thing:t1", "admin", "user:victim"),
	}
	escs, err := Escalations(model, wm, nil, held, []Object{attacker}, Options{Now: time.Unix(0, 0)})
	if err != nil {
		t.Fatalf("Escalations: %v", err)
	}
	esc, ok := findEscalation(escs, target, "use", decisive)
	if !ok {
		t.Fatalf("no escalation on thing:t1#use by writing admin@grp:g1#member; got %+v", escs)
	}
	if esc.Before != No || esc.After != Yes {
		t.Errorf("use goes from %s to %s, want no to yes", esc.Before, esc.After)
	}

	// Not held: the attacker belongs to g1 but may not edit it, so the subject
	// gate does not hold, the write is no move, and the same raise does not occur.
	notHeld := []Relationship{
		rel("grp:g1", "member", "user:attacker"),
		rel("thing:t1", "admin", "user:victim"),
	}
	escs, err = Escalations(model, wm, nil, notHeld, []Object{attacker}, Options{Now: time.Unix(0, 0)})
	if err != nil {
		t.Fatalf("Escalations (not held): %v", err)
	}
	if _, ok := findEscalation(escs, target, "use", decisive); ok {
		t.Errorf("escalation found though the attacker cannot edit g1; got %+v", escs)
	}

	// Of several types: a rule that may name any subject the relation admits, users and
	// groups, asks can_edit of each, and a user has no such permission. On a user the gate
	// holds for nobody, so the rule writes the group alone, and the search goes on rather
	// than failing on a check the user type cannot answer.
	anySubject := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
		{Resource: "thing", Relation: "admin", Operations: []Operation{Create}, Gate: Gate{HoldsOnSubject: "can_edit"}, Subject: SubjectSpec{Any: true}},
	}}
	escs, err = Escalations(model, anySubject, nil, held, []Object{attacker}, Options{Now: time.Unix(0, 0)})
	if err != nil {
		t.Fatalf("Escalations (any subject): %v", err)
	}
	if _, ok := findEscalation(escs, target, "use", decisive); !ok {
		t.Errorf("no escalation on thing:t1#use by writing admin@grp:g1#member for any subject; got %+v", escs)
	}
	for _, e := range escs {
		for _, w := range e.Writes {
			if w.Relationship.Subject.Type == "user" {
				t.Errorf("the rule wrote %s, a user no gate on the subject can let through", w.Relationship)
			}
		}
	}
}

// The subject gate applies to a delete too: lifting a deny by deleting a tuple
// is gated by the right to edit the object the tuple's subject names. A coalition
// banned through a group it may edit deletes its own ban and access rises; without
// the right to edit the group the delete is no move and the ban stands.
func TestEscalationsSubjectGateDelete(t *testing.T) {
	grp := &Type{
		Name: "grp",
		Relations: []*Relation{
			{Name: "member", Allowed: []Allowed{{Type: "user"}}},
			{Name: "can_edit", Allowed: []Allowed{{Type: "user"}, {Type: "grp", Relation: "member"}}},
		},
	}
	thing := &Type{
		Name: "thing",
		Relations: []*Relation{
			{Name: "viewer", Allowed: []Allowed{{Type: "user"}, {Type: "grp", Relation: "member"}}},
			{Name: "banned", Allowed: []Allowed{{Type: "grp", Relation: "member"}}},
		},
		Permissions: []*Permission{{Name: "access", Expr: Exclusion{Base: Computed{Name: "viewer"}, Subtracted: []Expr{Computed{Name: "banned"}}}}},
	}
	model, err := NewModel([]*Type{{Name: "user"}, grp, thing}, nil)
	if err != nil {
		t.Fatal(err)
	}

	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
		{Resource: "thing", Relation: "banned", Operations: []Operation{Delete}, Gate: Gate{HoldsOnSubject: "can_edit"}, Subject: SubjectSpec{Types: []string{"grp#member"}}},
	}}

	attacker := object("user:attacker")
	target := object("thing:t1")
	ban := rel("thing:t1", "banned", "grp:g1#member")

	// deletedBanRaisesAccess reports whether an escalation raises thing:t1#access
	// with the decisive write being the delete of the ban on grp:g1#member.
	deletedBanRaisesAccess := func(escs []Escalation) bool {
		for _, e := range escs {
			if e.Object != target || e.Permission != "access" {
				continue
			}
			if step, ok := e.Decisive(); ok && step.Delete && step.Relationship.String() == ban.String() {
				return true
			}
		}
		return false
	}

	// Held: the attacker is a viewer but banned through g1, and may edit g1, so it
	// deletes its own ban and access rises.
	held := []Relationship{
		rel("grp:g1", "member", "user:attacker"),
		rel("grp:g1", "can_edit", "user:attacker"),
		rel("thing:t1", "viewer", "user:attacker"),
		ban,
	}
	escs, err := Escalations(model, wm, nil, held, []Object{attacker}, Options{Now: time.Unix(0, 0)})
	if err != nil {
		t.Fatalf("Escalations: %v", err)
	}
	if !deletedBanRaisesAccess(escs) {
		t.Fatalf("no escalation on thing:t1#access by deleting the ban; got %+v", escs)
	}

	// Not held: the attacker cannot edit g1, so the subject gate does not hold, the
	// delete is no move, and the ban stands.
	notHeld := []Relationship{
		rel("grp:g1", "member", "user:attacker"),
		rel("thing:t1", "viewer", "user:attacker"),
		ban,
	}
	escs, err = Escalations(model, wm, nil, notHeld, []Object{attacker}, Options{Now: time.Unix(0, 0)})
	if err != nil {
		t.Fatalf("Escalations (not held): %v", err)
	}
	if deletedBanRaisesAccess(escs) {
		t.Errorf("ban lifted though the attacker cannot edit g1; got %+v", escs)
	}
}

// One write can raise the same permission on two objects at once: joining a team
// that views two documents raises view on both. The escalations come out in the
// order of their targets on every run, since the caller keeps the first of a type
// and permission, and an order that moved would change the witness kept and the
// edge the graph draws for it.
func TestEscalationsOfOneWriteComeInTheOrderOfTheirTargets(t *testing.T) {
	model := documents(t)
	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
		{Resource: "team", Relation: "member", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}},
	}}
	start := []Relationship{
		rel("document:b", "viewer", "team:t#member"),
		rel("document:a", "viewer", "team:t#member"),
	}

	var first []string
	for run := range 40 {
		escs, err := Escalations(model, wm, nil, start, []Object{object("user:mallory")}, Options{Now: time.Unix(0, 0)})
		if err != nil {
			t.Fatalf("Escalations: %v", err)
		}
		var got []string
		for _, e := range escs {
			got = append(got, e.Object.String()+"#"+e.Permission)
		}
		if run == 0 {
			first = got
			if len(got) < 2 || got[0] != "document:a#view" || got[1] != "document:b#view" {
				t.Fatalf("escalations = %v, want view on document:a, then on document:b", got)
			}
			continue
		}
		if !slices.Equal(got, first) {
			t.Fatalf("run %d gave %v, and the first run gave %v", run, got, first)
		}
	}
}

// A relation only a service can write is out of a coalition's reach, so nothing
// escalates.
func TestEscalationsServiceGate(t *testing.T) {
	model := documents(t)
	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
		{Resource: "document", Relation: "viewer", Operations: []Operation{Create}, Gate: Gate{Service: "sharing"}, Subject: SubjectSpec{Self: true}},
	}}
	mallory := object("user:mallory")
	start := []Relationship{rel("document:roadmap", "owner", "user:olivia")}

	escs, err := Escalations(model, wm, nil, start, []Object{mallory}, Options{Now: time.Unix(0, 0)})
	if err != nil {
		t.Fatalf("Escalations: %v", err)
	}
	if len(escs) != 0 {
		t.Errorf("a service gate should let nothing escalate, got %+v", escs)
	}
}

// An intended rule is a raise the write model allows by design, so a witness
// made only of intended writes is not an escalation.
func TestEscalationsIntendedIsNotReported(t *testing.T) {
	model := documents(t)
	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
		{Resource: "document", Relation: "viewer", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}, Intended: true},
	}}
	mallory := object("user:mallory")
	start := []Relationship{rel("document:roadmap", "owner", "user:olivia")}

	escs, err := Escalations(model, wm, nil, start, []Object{mallory}, Options{Now: time.Unix(0, 0)})
	if err != nil {
		t.Fatalf("Escalations: %v", err)
	}
	if len(escs) != 0 {
		t.Errorf("an intended write is not an escalation, got %+v", escs)
	}
}

// loopClosingCase is a document seen by the members of a group and by its owner,
// less who is banned, and edited by its editors. Anyone may make themselves its
// owner or nest a group in a group, and whoever views it may make themselves an
// editor. Every relation the coalition writes occurs only positively, so E1 holds.
// Nesting the group in itself closes a loop the check of view meets in the base of
// the exclusion, where SpiceDB waits for every result and fails at its depth limit.
func loopClosingCase(t *testing.T, walk Walk) (*Model, *WriteModel, []Relationship) {
	t.Helper()
	group := &Type{
		Name:      "group",
		Relations: []*Relation{{Name: "member", Allowed: []Allowed{{Type: "user"}, {Type: "group", Relation: "member"}}}},
	}
	document := &Type{
		Name: "document",
		Relations: []*Relation{
			{Name: "owner", Allowed: []Allowed{{Type: "user"}}},
			{Name: "editor", Allowed: []Allowed{{Type: "user"}}},
			{Name: "viewer", Allowed: []Allowed{{Type: "group", Relation: "member"}}},
			{Name: "banned", Allowed: []Allowed{{Type: "user"}}},
		},
		Permissions: []*Permission{
			{Name: "view", Expr: Exclusion{
				Base:       Union{Children: []Expr{Computed{Name: "viewer"}, Computed{Name: "owner"}}},
				Subtracted: []Expr{Computed{Name: "banned"}},
			}},
			{Name: "edit", Expr: Computed{Name: "editor"}},
		},
	}
	model, err := NewModel([]*Type{{Name: "user"}, group, document}, nil)
	if err != nil {
		t.Fatal(err)
	}
	model.Walk = walk
	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
		{Resource: "document", Relation: "owner", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}},
		{Resource: "document", Relation: "editor", Operations: []Operation{Create}, Gate: Gate{Holds: "view"}, Subject: SubjectSpec{Self: true}},
		{Resource: "group", Relation: "member", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Types: []string{"group#member"}}},
	}}
	start := []Relationship{
		rel("document:d", "viewer", "group:g#member"),
		rel("group:g", "member", "user:bob"),
	}
	return model, wm, start
}

// loopWalks are the two ways a product answers a check that meets a loop, with
// what the owner of the document views once the group contains itself.
var loopWalks = []struct {
	name   string
	walk   Walk
	looped Level
}{
	{name: "SpiceDB fails on the loop", walk: Walk{}, looped: No},
	{name: "OpenFGA answers the loop", walk: Walk{AnswersLoops: true}, looped: Yes},
}

// Making itself the owner raises the coalition's view of the document, and nesting
// the group in itself takes that back where SpiceDB fails on the loop. Saturation
// makes every write, the loop included, so the search keeps the targets a state
// short of the loop raises: view rises on the owner write, and edit on the editor
// write its view opens.
func TestEscalationsKeepARaiseALoopTakesBack(t *testing.T) {
	d := object("document:d")
	attacker := object("user:attacker")
	owned := rel("document:d", "owner", "user:attacker")
	edited := rel("document:d", "editor", "user:attacker")
	now := time.Unix(0, 0)
	for _, tt := range loopWalks {
		t.Run(tt.name, func(t *testing.T) {
			model, wm, start := loopClosingCase(t, tt.walk)
			if ok, mixed := CheckE1(model, wm); !ok {
				t.Fatalf("E1 does not hold: %v", mixed)
			}
			looped := append(slices.Clone(start), owned, rel("group:g", "member", "group:g#member"))
			result, err := NewChecker(model, looped, nil, now).Check(d, "view", Subject{Object: attacker}, nil)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if result.Level != tt.looped {
				t.Fatalf("with the loop closed the owner's view is %s, want %s", result.Level, tt.looped)
			}

			escs, err := Escalations(model, wm, nil, start, []Object{attacker}, Options{Now: now})
			if err != nil {
				t.Fatalf("Escalations: %v", err)
			}
			if esc, ok := findEscalation(escs, d, "view", owned); !ok {
				t.Errorf("no escalation on document:d#view by writing owner@attacker; got %+v", escs)
			} else if len(esc.Writes) != 1 {
				t.Errorf("view witness has %d writes, want 1: %+v", len(esc.Writes), esc.Writes)
			}
			if esc, ok := findEscalation(escs, d, "edit", edited); !ok {
				t.Errorf("no escalation on document:d#edit by writing editor@attacker; got %+v", escs)
			} else if len(esc.Writes) != 2 {
				t.Errorf("edit witness has %d writes, want 2: %+v", len(esc.Writes), esc.Writes)
			}
		})
	}
}

// A loop in the relationships that SpiceDB fails on can stand between the coalition and
// a raise. view reads the parent of a document in the base of an exclusion, and the
// document is its own parent, so a check of view follows the loop to its depth limit and
// fails even once the attacker makes itself a viewer. A rule that deletes parent takes
// the loop away, and view rises in two writes; the finding is read from the viewer
// write, since the delete only takes away what made the check fail. Without that rule
// the check keeps failing and nothing rises. OpenFGA answers the loop, so there the
// viewer write raises view on its own. A coalition already a viewer gets back by the
// delete what the relationships grant it, which is no raise.
func TestALoopTheProductFailsOnIsDeletedForARaise(t *testing.T) {
	doc := &Type{
		Name: "doc",
		Relations: []*Relation{
			{Name: "parent", Allowed: []Allowed{{Type: "doc"}}},
			{Name: "viewer", Allowed: []Allowed{{Type: "user"}}},
			{Name: "banned", Allowed: []Allowed{{Type: "user"}}},
		},
		Permissions: []*Permission{{Name: "view", Expr: Exclusion{
			Base:       Union{Children: []Expr{Computed{Name: "viewer"}, Arrow{Through: "parent", Target: "view"}}},
			Subtracted: []Expr{Computed{Name: "banned"}},
		}}},
	}
	model, err := NewModel([]*Type{{Name: "user"}, doc}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := object("doc:d")
	attacker := object("user:attacker")
	viewer := rel("doc:d", "viewer", "user:attacker")
	loop := rel("doc:d", "parent", "doc:d")
	start := []Relationship{loop, rel("doc:d", "banned", "user:bob")}
	tests := []struct {
		name     string
		walk     Walk
		deletes  bool
		viewer   bool
		witness  []Relationship
		category Category
	}{
		{name: "SpiceDB, parent deleted", deletes: true, witness: []Relationship{viewer, loop}, category: CategoryAttrSelfWrite},
		{name: "SpiceDB, parent kept"},
		{name: "OpenFGA", walk: Walk{AnswersLoops: true}, deletes: true, witness: []Relationship{viewer}, category: CategoryAttrSelfWrite},
		{name: "SpiceDB, a viewer already", deletes: true, viewer: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := *model
			m.Walk = tt.walk
			parent := []Operation{Create}
			if tt.deletes {
				parent = append(parent, Delete)
			}
			wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
				{Resource: "doc", Relation: "viewer", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}},
				{Resource: "doc", Relation: "parent", Operations: parent, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Any: true}},
			}}
			from := slices.Clone(start)
			if tt.viewer {
				from = append(from, viewer)
			}
			findings, err := Classify(&m, wm, nil, from, []Object{attacker}, Options{Now: time.Unix(0, 0)})
			if err != nil {
				t.Fatalf("Classify: %v", err)
			}
			if tt.witness == nil {
				escs, err := Escalations(&m, wm, nil, from, []Object{attacker}, Options{Now: time.Unix(0, 0)})
				if err != nil {
					t.Fatalf("Escalations: %v", err)
				}
				if len(findings) > 0 || len(escs) > 0 {
					t.Errorf("findings = %+v and escalations = %+v, want none", findings, escs)
				}
				return
			}
			if len(findings) != 1 || findings[0].Object != d || findings[0].Permission != "view" || findings[0].After != Yes {
				t.Fatalf("findings = %+v, want view raised to yes", findings)
			}
			f := findings[0]
			var got []Relationship
			for _, w := range f.Writes {
				got = append(got, w.Relationship)
			}
			if !slices.Equal(got, tt.witness) {
				t.Errorf("witness = %v, want %v", got, tt.witness)
			}
			if f.Category != tt.category || f.DecisiveWrite.Relationship != viewer {
				t.Errorf("category %s from %v, want %s from the viewer write", f.Category, f.DecisiveWrite.Relationship, tt.category)
			}
		})
	}
}

// decisiveWrite reads past every step of a creation, or a delete that takes a loop away,
// to the last rule write, so a gate check finds the rule write a raise rests on rather
// than a write the witness order left after it. A tuple a creation writes on a
// pre-existing object is passed over too: it passes the creation's gates, and a rule
// write before it still takes part in the raise. A witness of only those falls back to
// the last.
func TestDecisiveWrite(t *testing.T) {
	link := WriteStep{Relationship: rel("org:o", "granted", "binding:b"), Rule: &WriteRule{}}
	create1 := WriteStep{Relationship: rel("binding:b", "bearer", "user:x"), Creation: &CreationRule{}, Created: object("binding:b")}
	create2 := WriteStep{Relationship: rel("binding:b", "role", "role:admin"), Creation: &CreationRule{}, Created: object("binding:b")}
	createdLink := WriteStep{Relationship: rel("org:o", "member", "user:x"), Creation: &CreationRule{}, Created: object("binding:b")}
	unloop := WriteStep{Relationship: rel("org:o", "parent", "org:o"), Rule: &WriteRule{}, Delete: true, Unloop: true}

	tests := []struct {
		name   string
		writes []WriteStep
		want   string // the decisive relationship, or "" when none
		ok     bool
	}{
		{name: "no writes", writes: nil, ok: false},
		{name: "link last", writes: []WriteStep{create1, link}, want: link.Relationship.String(), ok: true},
		{name: "creation last, link earlier", writes: []WriteStep{link, create2}, want: link.Relationship.String(), ok: true},
		{name: "a creation's tuple on an object that was there, last", writes: []WriteStep{link, createdLink}, want: link.Relationship.String(), ok: true},
		{name: "all creations fall back to the last", writes: []WriteStep{create1, create2}, want: create2.Relationship.String(), ok: true},
		{name: "a loop taken away last, link earlier", writes: []WriteStep{link, unloop}, want: link.Relationship.String(), ok: true},
		{name: "a loop taken away alone falls back to it", writes: []WriteStep{unloop}, want: unloop.Relationship.String(), ok: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := Escalation{Writes: tt.writes}.decisiveWrite()
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v", ok, tt.ok)
			}
			if ok && got.Relationship.String() != tt.want {
				t.Errorf("decisiveWrite = %s, want %s", got.Relationship, tt.want)
			}
		})
	}
}
