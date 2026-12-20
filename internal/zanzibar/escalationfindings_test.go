package zanzibar

import (
	"slices"
	"testing"
	"time"
)

// stepText renders one write of a witness for the evidence view. Each kind of
// step reads differently: a rule write and a delete name the gate they pass, a
// creation names the object it makes, and every step of a creation names who
// may make the creation, the permissions its `on` entries ask or, made in no
// object, its own gate.
func TestStepTextDescribesEachKindOfWrite(t *testing.T) {
	tests := []struct {
		name string
		step WriteStep
		want string
	}{
		{
			name: "a rule write names the tuple, the gate and the endpoint",
			step: WriteStep{
				Relationship: rel("document:roadmap", "viewer", "user:*"),
				Rule:         &WriteRule{Gate: Gate{Anyone: true}, Via: "POST /viewers"},
			},
			want: "write document:roadmap#viewer@user:* (anyone, through POST /viewers)",
		},
		{
			name: "a gated write names who holds the gate",
			step: WriteStep{
				Relationship: rel("document:roadmap", "editor", "user:mallory"),
				Rule:         &WriteRule{Gate: Gate{Holds: "view"}},
			},
			want: "write document:roadmap#editor@user:mallory (whoever holds view)",
		},
		{
			name: "a delete says delete",
			step: WriteStep{
				Relationship: rel("document:roadmap", "banned", "user:mallory"),
				Delete:       true,
				Rule:         &WriteRule{Gate: Gate{Anyone: true}},
			},
			want: "delete document:roadmap#banned@user:mallory (anyone)",
		},
		{
			name: "a creation names the object it brings into being",
			step: WriteStep{
				Creation: &CreationRule{Gate: Gate{Anyone: true}, Via: "POST /folders"},
				Created:  object("folder:created-0"),
			},
			want: "create folder:created-0 (anyone, through POST /folders)",
		},
		{
			name: "a tuple a creation writes rides on the creation's gate",
			step: WriteStep{
				Relationship: rel("folder:created-0", "viewer", "user:mallory"),
				Creation:     &CreationRule{Gate: Gate{Anyone: true}, Via: "POST /folders"},
				Created:      object("folder:created-0"),
			},
			want: "write folder:created-0#viewer@user:mallory (anyone, through POST /folders)",
		},
		{
			name: "a tuple a creation writes on the object it is made in names the permission asked there",
			step: madeInDoc,
			want: "write doc:d#viewer@user:mallory (whoever holds comment on doc, through POST /folders)",
		},
		{
			name: "a tuple a creation writes on the object it makes names it too",
			step: WriteStep{
				Relationship: rel("folder:created-0", "member", "user:mallory"),
				Creation:     madeInDoc.Creation,
				Created:      object("folder:created-0"),
				On:           madeInDoc.On,
			},
			want: "write folder:created-0#member@user:mallory (whoever holds comment on doc, through POST /folders)",
		},
		{
			name: "a creation made in several objects names each permission it asks",
			step: WriteStep{
				Creation: &CreationRule{Creates: "folder", Gate: Gate{Anyone: true}, Via: "POST /folders", On: []OnSpec{
					{Type: "doc", Gate: Gate{Holds: "comment"}},
					{Type: "role", Gate: Gate{Anyone: true}},
					{Type: "team", Gate: Gate{Holds: "edit"}},
				}},
				Created: object("folder:created-0"),
			},
			want: "create folder:created-0 (whoever holds comment on doc and edit on team, through POST /folders)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stepText(tt.step); got != tt.want {
				t.Errorf("stepText() = %q, want %q", got, tt.want)
			}
		})
	}
}

// madeInDoc is a tuple a creation writes on the document it is made in, which only a
// commenter of that document may make, whatever the creation's own gate says.
var madeInDoc = WriteStep{
	Relationship: rel("doc:d", "viewer", "user:mallory"),
	Creation: &CreationRule{
		Creates: "folder",
		Gate:    Gate{Anyone: true},
		On:      []OnSpec{{Type: "doc", Gate: Gate{Holds: "comment"}}},
		Via:     "POST /folders",
	},
	Created: object("folder:created-0"),
	On:      map[string]Object{"doc": object("doc:d")},
}

// The decisive write heads a group of findings as who may make it and what it writes,
// and a tuple a creation writes is told as the creation, behind the permissions it asks.
func TestDecisiveTextNamesWhoMayMakeTheWrite(t *testing.T) {
	tests := []struct {
		name string
		step WriteStep
		want string
	}{
		{
			name: "a rule write",
			step: WriteStep{Relationship: rel("doc:d", "viewer", "user:mallory"), Rule: &WriteRule{Gate: Gate{Anyone: true}, Via: "POST /viewers"}},
			want: "anyone may write doc#viewer, through POST /viewers",
		},
		{
			name: "a delete",
			step: WriteStep{Relationship: rel("doc:d", "banned", "user:mallory"), Delete: true, Rule: &WriteRule{Gate: Gate{Holds: "edit"}}},
			want: "whoever holds edit may delete doc#banned",
		},
		{
			name: "a tuple a creation writes on the object it is made in",
			step: madeInDoc,
			want: "whoever holds comment on doc may create folder writing doc#viewer, through POST /folders",
		},
		{
			name: "a birth",
			step: WriteStep{Creation: &CreationRule{Creates: "agent", Gate: Gate{Anyone: true}, Via: "POST /agents"}, Created: object("agent:created-0")},
			want: "anyone may create agent, through POST /agents",
		},
		{
			name: "a birth in an object",
			step: WriteStep{
				Creation: &CreationRule{Creates: "agent", Gate: Gate{Anyone: true}, On: []OnSpec{{Type: "project", Gate: Gate{Holds: "manage"}}}},
				Created:  object("agent:created-0"),
				On:       map[string]Object{"project": object("project:p")},
			},
			want: "whoever holds manage on project may create agent",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decisiveText(tt.step); got != tt.want {
				t.Errorf("decisiveText() = %q, want %q", got, tt.want)
			}
		})
	}
}

// Raise.Witness carries the same writes as the -v path, in the same order, so
// petard why and the path lines show one witness and not two. The decisive write
// is marked once, and a step that writes a relation carries where that relation
// is declared.
func TestRaiseWitnessMatchesThePathAndCarriesProvenance(t *testing.T) {
	document := &Type{
		Name: "document",
		Relations: []*Relation{
			{Name: "viewer", Allowed: []Allowed{{Type: "user"}}, Position: Position{File: "schema.zed", Line: 3, Column: 3}},
			{Name: "editor", Allowed: []Allowed{{Type: "user"}}, Position: Position{File: "schema.zed", Line: 4, Column: 3}},
		},
		Permissions: []*Permission{
			{Name: "edit", Expr: Computed{Name: "editor"}},
			{Name: "view", Expr: Union{Children: []Expr{Computed{Name: "viewer"}, Computed{Name: "edit"}}}},
		},
	}
	model, err := NewModel([]*Type{{Name: "user"}, document}, nil)
	if err != nil {
		t.Fatal(err)
	}
	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: []*WriteRule{
		{Resource: "document", Relation: "viewer", Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}, Via: "POST /viewers"},
		{Resource: "document", Relation: "editor", Operations: []Operation{Create}, Gate: Gate{Holds: "view"}, Subject: SubjectSpec{Self: true}, Via: "POST /editors"},
	}}

	var escalation Match
	for _, m := range Run(Sample{Model: model, Now: time.Unix(0, 0)}, wm) {
		if m.Raise != nil {
			escalation = m
			break
		}
	}
	if escalation.Raise == nil {
		t.Fatal("no escalation found to read a witness from")
	}

	var path []string
	for _, d := range escalation.Details {
		if d.Verbose {
			path = append(path, d.Text)
		}
	}
	witness := escalation.Raise.Witness
	if len(witness) != len(path) {
		t.Fatalf("witness has %d steps, the path has %d lines", len(witness), len(path))
	}

	decisive, provenance := 0, false
	for i, s := range witness {
		if got := stepLine(s); got != path[i] {
			t.Errorf("witness step %d = %q, path line = %q", i, got, path[i])
		}
		if s.Decisive {
			decisive++
		}
		if s.At == (Position{File: "schema.zed", Line: 4, Column: 3}) {
			provenance = true
		}
	}
	if decisive != 1 {
		t.Errorf("decisive writes marked = %d, want 1", decisive)
	}
	if !provenance {
		t.Errorf("no step carries where the editor relation is declared:\n%+v", witness)
	}
}

// stepLine rebuilds a witness step's description the way the -v path prints it,
// so the test can hold the structured witness and the path text to the same
// words independently of the code that makes both.
func stepLine(s WitnessStep) string {
	line := s.Verb + " " + s.Tuple
	if s.Who == "" {
		return line
	}
	who := s.Who
	if s.Via != "" {
		who += ", through " + s.Via
	}
	return line + " (" + who + ")"
}

// A raise is told once, under the rule of the witness kept. With that rule gone, a raise
// with another way up comes back under the rule of that way, and one with none is gone.
func TestARaiseWithAnotherWayUpComesBackUnderThatRule(t *testing.T) {
	selfWrite := func(relation string) *WriteRule {
		return &WriteRule{Resource: "document", Relation: relation, Operations: []Operation{Create}, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}}
	}
	sample := Sample{
		Model:         documents(t),
		Relationships: []Relationship{rel("document:roadmap", "owner", "user:olivia")},
		Now:           time.Unix(0, 0),
	}
	causes := func(rules ...*WriteRule) map[string]string {
		out := map[string]string{}
		for _, m := range Run(sample, &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: rules}) {
			if m.PatternID == "PTD-ZAN-008" {
				out[m.Raise.Permission] = m.Raise.Cause
			}
		}
		return out
	}

	both := causes(selfWrite("viewer"), selfWrite("editor"))
	if got := both["view"]; got != "anyone may write document#viewer" {
		t.Errorf("view is told under %q", got)
	}
	if got := both["edit"]; got != "anyone may write document#editor" {
		t.Errorf("edit is told under %q", got)
	}

	onlyEditor := causes(selfWrite("editor"))
	if got := onlyEditor["view"]; got != "anyone may write document#editor" {
		t.Errorf("with the viewer rule gone, view is told under %q", got)
	}
	if onlyViewer := causes(selfWrite("viewer")); onlyViewer["edit"] != "" {
		t.Errorf("with the editor rule gone, edit is still told under %q", onlyViewer["edit"])
	}
}

// A raise a creation makes alone, filing a document in the folder it makes, is a
// finding, told under the creation, the rule to change to close it.
func TestARaiseMadeOnlyByACreationIsReported(t *testing.T) {
	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Creates: []*CreationRule{{
		Creates: "folder",
		Gate:    Gate{Anyone: true},
		On:      []OnSpec{{Type: "doc", Gate: Gate{Anyone: true}}},
		Writes: []CreationWrite{
			{Resource: CreatedPlaceholder, Relation: "member", Subject: CreatorPlaceholder},
			{Resource: "doc", Relation: "parent", Subject: CreatedPlaceholder},
		},
		Via: "POST /folders",
	}}}
	sample := Sample{
		Model:         filedDocs(t),
		Relationships: []Relationship{rel("doc:d", "owner", "user:olivia")},
		Now:           time.Unix(0, 0),
	}
	var causes []string
	for _, m := range Run(sample, wm) {
		if m.PatternID == "PTD-ZAN-004" && m.Raise != nil && m.Raise.Permission == "view" {
			causes = append(causes, m.Raise.Cause)
		}
	}
	want := []string{"anyone may create folder writing doc#parent, through POST /folders"}
	if !slices.Equal(causes, want) {
		t.Errorf("PTD-ZAN-004 on doc#view told under %q, want %q", causes, want)
	}
}

// A raise a birth makes alone, an agent every agent's grant reaches, is a finding, told
// under the creation and headed by the grant it joins.
func TestARaiseABirthMakesIsReported(t *testing.T) {
	wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Creates: []*CreationRule{{
		Creates: "agent",
		Gate:    Gate{Anyone: true},
		Via:     "POST /agents",
	}}}
	sample := Sample{
		Model:         everyAgent(t),
		Relationships: []Relationship{rel("doc:d", "owner", "user:olivia"), rel("doc:d", "viewer", "agent:*")},
		Now:           time.Unix(0, 0),
	}
	var got []string
	for _, m := range Run(sample, wm) {
		if m.Raise != nil && m.Raise.Type == "doc" && m.Raise.Permission == "view" {
			got = append(got, m.PatternID+" | "+m.Raise.Kind+" | "+m.Raise.Cause)
		}
	}
	want := []string{"PTD-ZAN-005 | a grant to every agent the coalition can create | anyone may create agent, through POST /agents"}
	if !slices.Equal(got, want) {
		t.Errorf("doc#view told as %q, want %q", got, want)
	}
}

// An assumable identity is a group the coalition joins: by a write into it, or, for every
// object of a type, by making one, and the heading says which.
func TestCategoryPhraseSaysHowAGroupIsJoined(t *testing.T) {
	tests := []struct {
		name string
		step WriteStep
		want string
	}{
		{
			name: "a join",
			step: WriteStep{Relationship: rel("team:t", "member", "user:mallory"), Rule: &WriteRule{Gate: Gate{Anyone: true}}},
			want: "a group the coalition can join",
		},
		{
			name: "a birth",
			step: WriteStep{Creation: &CreationRule{Creates: "agent", Gate: Gate{Anyone: true}}, Created: object("agent:created-0")},
			want: "a grant to every agent the coalition can create",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := categoryPhrase(CategoryAssumableIdentity, tt.step); got != tt.want {
				t.Errorf("categoryPhrase() = %q, want %q", got, tt.want)
			}
		})
	}
}

// A deny an exclusion keeps is lifted by a delete, by a rewrite, or by a link to one more
// object an all arrow under the exclusion walks, and the heading says which.
func TestCategoryPhraseSaysHowADenyIsLifted(t *testing.T) {
	tests := []struct {
		name string
		step WriteStep
		want string
	}{
		{name: "a delete", step: WriteStep{Relationship: rel("doc:d", "banned", "user:mallory"), Delete: true}, want: "a deny lifted by a delete"},
		{name: "a rewrite", step: WriteStep{Relationship: rel("doc:d", "banned", "user:mallory"), Rewrite: true}, want: "a deny lifted by a rewrite"},
		{name: "a link", step: WriteStep{Relationship: rel("doc:d", "parent", "folder:g")}, want: "a deny lifted by a link"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := categoryPhrase(CategoryFailOpenOnAbsence, tt.step); got != tt.want {
				t.Errorf("categoryPhrase() = %q, want %q", got, tt.want)
			}
		})
	}
}
