package zanzibar

import (
	"slices"
	"testing"
	"time"
)

// polaritySchema is a schema with a relation in each position: editor only
// positive, banned only negative, owner in both (positive in view, negative in
// audit), parent positive through an any arrow and mixed through an all arrow.
func polaritySchema(t *testing.T) *Model {
	t.Helper()
	document := &Type{
		Name: "document",
		Relations: []*Relation{
			{Name: "owner", Allowed: []Allowed{{Type: "user"}}},
			{Name: "editor", Allowed: []Allowed{{Type: "user"}}},
			{Name: "banned", Allowed: []Allowed{{Type: "user"}}},
		},
		Permissions: []*Permission{
			{Name: "edit", Expr: Union{Children: []Expr{Computed{Name: "owner"}, Computed{Name: "editor"}}}},
			{Name: "view", Expr: Exclusion{Base: Computed{Name: "edit"}, Subtracted: []Expr{Computed{Name: "banned"}}}},
			{Name: "audit", Expr: Exclusion{Base: Computed{Name: "view"}, Subtracted: []Expr{Computed{Name: "owner"}}}},
		},
	}
	folder := &Type{
		Name: "folder",
		Relations: []*Relation{
			{Name: "parent", Allowed: []Allowed{{Type: "folder"}}},
			{Name: "viewer", Allowed: []Allowed{{Type: "user"}}},
		},
		Permissions: []*Permission{
			{Name: "view", Expr: Union{Children: []Expr{Computed{Name: "viewer"}, Arrow{Through: "parent", Target: "view"}}}},
			{Name: "strict", Expr: Arrow{Through: "parent", Target: "view", All: true}},
		},
	}
	m, err := NewModel([]*Type{{Name: "user"}, document, folder}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPolarities(t *testing.T) {
	p := analyzePolarities(polaritySchema(t), nil)

	tests := []struct {
		typ, relation           string
		pos, neg, mixedAll, mix bool
	}{
		{"document", "editor", true, false, false, false},
		{"document", "banned", false, true, false, false},
		{"document", "owner", true, true, false, true},
		{"folder", "viewer", true, false, false, false},
		{"folder", "parent", true, false, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.typ+"#"+tt.relation, func(t *testing.T) {
			o := p.at(relKey{Type: tt.typ, Relation: tt.relation})
			if o.pos != tt.pos || o.neg != tt.neg || o.mixedAll != tt.mixedAll {
				t.Errorf("occurrence = %+v, want pos=%v neg=%v mixedAll=%v", o, tt.pos, tt.neg, tt.mixedAll)
			}
			if o.mixed() != tt.mix {
				t.Errorf("mixed = %v, want %v", o.mixed(), tt.mix)
			}
		})
	}
}

// A gate on the resource, a subject constraint and a gate on the subject each name what
// has to hold for a write, so each counts as a positive occurrence, and document#banned,
// otherwise negative only, becomes mixed once one of them reads it.
func TestPolaritiesGateCounts(t *testing.T) {
	m := polaritySchema(t)
	shelf := &Type{Name: "shelf", Relations: []*Relation{{Name: "item", Allowed: []Allowed{{Type: "document"}}}}}
	withShelf, err := NewModel(append(slices.Clone(m.Types), shelf), nil)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		rule *WriteRule
	}{
		{name: "a gate on the resource", rule: &WriteRule{Resource: "document", Relation: "editor", Operations: []Operation{Create}, Gate: Gate{Holds: "banned"}, Subject: SubjectSpec{Self: true}}},
		{name: "a subject constraint", rule: &WriteRule{Resource: "document", Relation: "editor", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Holds: "banned"}}},
		{name: "a gate on the subject", rule: &WriteRule{Resource: "shelf", Relation: "item", Operations: []Operation{Create}, Gate: Gate{HoldsOnSubject: "banned"}, Subject: SubjectSpec{Types: []string{"document"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{tt.rule}}
			o := analyzePolarities(withShelf, wm).at(relKey{Type: "document", Relation: "banned"})
			if !o.pos || !o.neg || !o.mixed() {
				t.Errorf("banned read by %s = %+v, want positive, negative and mixed", tt.name, o)
			}
		})
	}
}

func TestCheckE1(t *testing.T) {
	m := polaritySchema(t)
	write := func(resource, relation string, ops ...Operation) *WriteRule {
		return &WriteRule{Resource: resource, Relation: relation, Operations: ops, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}}
	}

	tests := []struct {
		name      string
		writes    []*WriteRule
		wantOK    bool
		wantMixed []string
	}{
		{
			name:   "only positive and negative relations are writable",
			writes: []*WriteRule{write("document", "editor", Create), write("document", "banned", Delete)},
			wantOK: true,
		},
		{
			name:      "a mixed relation is writable",
			writes:    []*WriteRule{write("document", "owner", Create)},
			wantOK:    false,
			wantMixed: []string{"document#owner (occurs in both polarities)"},
		},
		{
			name:      "the walked relation of an all arrow is writable",
			writes:    []*WriteRule{write("folder", "parent", Create)},
			wantOK:    false,
			wantMixed: []string{"folder#parent (walked by an all arrow)"},
		},
		{
			name:   "a mixed relation with no write rule does not break E1",
			writes: []*WriteRule{write("document", "editor", Touch)},
			wantOK: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: tt.writes}
			ok, mixed := CheckE1(m, wm)
			if ok != tt.wantOK {
				t.Errorf("CheckE1 ok = %v, want %v (mixed: %v)", ok, tt.wantOK, mixed)
			}
			var got []string
			for _, mr := range mixed {
				got = append(got, mr.String())
			}
			slices.Sort(got)
			slices.Sort(tt.wantMixed)
			if !slices.Equal(got, tt.wantMixed) {
				t.Errorf("mixed = %v, want %v", got, tt.wantMixed)
			}
		})
	}
}

// What a permission reads with Stored occurs at the polarity of the permission,
// and a name that is both a relation and a permission is walked as the
// permission, so its computed arms and the usersets of its relation are both
// followed. A relation and a permission of one name are walked apart: having
// walked one must not stop the other. team#lead reaches the ban only through the
// userset of group#member, the relation behind a permission of that name.
func TestPolaritiesOfASharedName(t *testing.T) {
	p := analyzePolarities(sharedNames(t), nil)

	tests := []struct {
		typ, relation string
		pos, neg      bool
	}{
		{"document", "viewer", true, false},
		{"document", "owner", true, false},
		{"document", "parent", true, false},
		{"document", "banned", false, true},
		{"folder", "viewer", true, false},
		{"group", "member", true, true},
		{"group", "admin", true, true},
		{"team", "lead", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.typ+"#"+tt.relation, func(t *testing.T) {
			o := p.at(relKey{Type: tt.typ, Relation: tt.relation})
			if o.pos != tt.pos || o.neg != tt.neg {
				t.Errorf("occurrence = %+v, want pos=%v neg=%v", o, tt.pos, tt.neg)
			}
		})
	}
}

// positivePermissions ties a write to the access it opens, and Stored is how a
// permission reads the relation of its own name.
func TestPositivePermissionsOfASharedName(t *testing.T) {
	got := positivePermissions(sharedNames(t), "document", "viewer")
	if !slices.Contains(got, "viewer") {
		t.Errorf("positivePermissions(document, viewer) = %v, want viewer among them", got)
	}
}

// SubtractedOnly is what a front end reads to tell an input from an access: a
// relation read only to subtract it holds nothing worth raising. One that is also
// read positively, or not read at all, is not among them.
func TestSubtractedOnly(t *testing.T) {
	document := &Type{
		Name: "document",
		Relations: []*Relation{
			{Name: "viewer", Allowed: []Allowed{{Type: "user"}}},
			{Name: "banned", Allowed: []Allowed{{Type: "user"}, {Type: "team", Relation: "lead"}}},
			{Name: "flagged", Allowed: []Allowed{{Type: "user"}}},
			{Name: "unread", Allowed: []Allowed{{Type: "user"}}},
		},
		Permissions: []*Permission{
			{Name: "view", Expr: Exclusion{Base: Computed{Name: "viewer"}, Subtracted: []Expr{Computed{Name: "banned"}, Computed{Name: "flagged"}}}},
			{Name: "audit", Expr: Computed{Name: "flagged"}},
		},
	}
	team := &Type{Name: "team", Relations: []*Relation{{Name: "lead", Allowed: []Allowed{{Type: "user"}}}}}
	m, err := NewModel([]*Type{{Name: "user"}, team, document}, nil)
	if err != nil {
		t.Fatal(err)
	}

	got := SubtractedOnly(m)
	want := map[RelationRef]bool{
		{Type: "document", Relation: "banned"}: true,
		{Type: "team", Relation: "lead"}:       true,
	}
	if len(got) != len(want) {
		t.Errorf("SubtractedOnly = %v, want %v", got, want)
	}
	for ref := range want {
		if !got[ref] {
			t.Errorf("SubtractedOnly misses %s#%s", ref.Type, ref.Relation)
		}
	}
}

// A relation no permission reads still matters where a write needs it to hold: only a
// manager of a document may be made its viewer, a subject constraint, or only a manager of
// a group may share a document with the group's members, a gate on the subject, and anyone
// may make themselves a manager. The coalition writes manager first, so view rises in two
// writes.
func TestARelationOnlyAWriteReadsIsWritten(t *testing.T) {
	group := &Type{
		Name: "group",
		Relations: []*Relation{
			{Name: "member", Allowed: []Allowed{{Type: "user"}}},
			{Name: "manager", Allowed: []Allowed{{Type: "user"}}},
		},
	}
	doc := &Type{
		Name: "doc",
		Relations: []*Relation{
			{Name: "manager", Allowed: []Allowed{{Type: "user"}}},
			{Name: "viewer", Allowed: []Allowed{{Type: "user"}, {Type: "group", Relation: "member"}}},
		},
		Permissions: []*Permission{{Name: "view", Expr: Computed{Name: "viewer"}}},
	}
	model, err := NewModel([]*Type{{Name: "user"}, group, doc}, nil)
	if err != nil {
		t.Fatal(err)
	}
	self := SubjectSpec{Self: true}
	tests := []struct {
		name  string
		rules []*WriteRule
	}{
		{name: "a subject constraint", rules: []*WriteRule{
			{Resource: "doc", Relation: "manager", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: self},
			{Resource: "doc", Relation: "viewer", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Holds: "manager"}},
		}},
		{name: "a gate on the subject", rules: []*WriteRule{
			{Resource: "group", Relation: "manager", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: self},
			{Resource: "doc", Relation: "viewer", Operations: []Operation{Create}, Gate: Gate{HoldsOnSubject: "manager"}, Subject: SubjectSpec{Types: []string{"group#member"}}},
		}},
	}
	start := []Relationship{rel("group:g", "member", "user:attacker"), rel("doc:d", "viewer", "user:alice")}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: tt.rules}
			escalations, err := Escalations(model, wm, nil, start, []Object{object("user:attacker")}, Options{Now: time.Unix(0, 0)})
			if err != nil {
				t.Fatalf("Escalations: %v", err)
			}
			if len(escalations) != 1 || escalations[0].Permission != "view" || len(escalations[0].Writes) != 2 {
				t.Errorf("escalations = %+v, want view raised in two writes", escalations)
			}
		})
	}
}
