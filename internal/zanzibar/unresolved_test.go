package zanzibar

import (
	"slices"
	"testing"
)

// namesModel is a schema with a namespaced type, a document whose viewers can be users,
// everyone, the members of a team or users held to a caveat, and a team its admins
// manage: enough for every kind of name a write model uses to resolve, or not.
func namesModel(t *testing.T) *Model {
	t.Helper()
	team := &Type{
		Name: "team",
		Relations: []*Relation{
			{Name: "member", Allowed: []Allowed{{Type: "user"}}},
			{Name: "admin", Allowed: []Allowed{{Type: "user"}}},
		},
		Permissions: []*Permission{{Name: "manage", Expr: Computed{Name: "admin"}}},
	}
	doc := &Type{
		Name: "doc",
		Relations: []*Relation{
			{Name: "owner", Allowed: []Allowed{{Type: "user"}}},
			{Name: "viewer", Allowed: []Allowed{{Type: "user"}, {Type: "user", Wildcard: true}, {Type: "team", Relation: "member"}, {Type: "user", Caveat: "cav"}}},
			{Name: "banned", Allowed: []Allowed{{Type: "user"}}},
		},
		Permissions: []*Permission{
			{Name: "view", Expr: Union{Children: []Expr{Computed{Name: "owner"}, Computed{Name: "viewer"}}}},
			{Name: "edit", Expr: Computed{Name: "owner"}},
		},
	}
	caveats := []*Caveat{{Name: "cav", Parameters: []Parameter{{Name: "ip", Type: "ipaddress"}, {Name: "cidr", Type: "string"}}}}
	m, err := NewModel([]*Type{{Name: "user"}, {Name: "acme/tenant"}, team, doc}, caveats)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// Every name a write model uses has to be one the schema declares, or the rule that uses
// it writes nothing, or fails every search that asks it, and the run says nothing of it.
// Each name the schema lacks is told with the rule that uses it, and with the name the
// rule most likely meant or the names there are to choose from.
func TestUnresolvedTellsEachNameTheSchemaLacks(t *testing.T) {
	add := []Operation{Create}
	tests := []struct {
		name    string
		writes  []*WriteRule
		creates []*CreationRule
		want    []string
	}{
		{
			name: "every name resolves",
			writes: []*WriteRule{
				{Resource: "doc", Relation: "viewer", Operations: add, Gate: Gate{Holds: "edit"}, Subject: SubjectSpec{Types: []string{"user", "team#member"}}, Wildcard: true, Caveats: []CaveatWrite{{Name: "cav", Parameters: map[string]Filler{"ip": FillerApplication}}}},
				{Resource: "doc", Relation: "viewer", Operations: add, Gate: Gate{HoldsOnSubject: "manage"}, Subject: SubjectSpec{Any: true}},
			},
			creates: []*CreationRule{{Creates: "team", Gate: Gate{Anyone: true}, On: []OnSpec{{Type: "doc", Gate: Gate{Holds: "edit"}}}, Writes: []CreationWrite{
				{Resource: CreatedPlaceholder, Relation: "admin", Subject: CreatorPlaceholder},
				{Resource: "doc", Relation: "owner", Subject: CreatorPlaceholder},
			}}},
		},
		{
			name:   "a type under another namespace",
			writes: []*WriteRule{{Resource: "tenant", Relation: "grant", Operations: add, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}}},
			want:   []string{`the rule for tenant#grant: the schema has no type "tenant"; did you mean acme/tenant?`},
		},
		{
			name:   "a type the schema lacks",
			writes: []*WriteRule{{Resource: "folder", Relation: "parent", Operations: add, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}}},
			want:   []string{`the rule for folder#parent: the schema has no type "folder"; its types are acme/tenant, doc, team, user`},
		},
		{
			name: "a relation the type lacks, and a permission written as one",
			writes: []*WriteRule{
				{Resource: "doc", Relation: "viewr", Operations: add, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}},
				{Resource: "doc", Relation: "view", Operations: add, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}},
			},
			want: []string{
				`the rule for doc#viewr: doc has no relation "viewr"; its relations are banned, owner, viewer`,
				`the rule for doc#view: view is a permission of doc, and a write changes only a relation`,
			},
		},
		{
			name: "a gate, a subject form, a wildcard and a subject constraint the relation does not take",
			writes: []*WriteRule{
				{Resource: "doc", Relation: "owner", Operations: add, Gate: Gate{Holds: "Edit"}, Subject: SubjectSpec{Types: []string{"team#member"}}, Wildcard: true},
				{Resource: "doc", Relation: "viewer", Operations: add, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Holds: "approve"}},
			},
			want: []string{
				`the rule for doc#owner: its gate asks "Edit", which doc does not declare; did you mean edit?`,
				`the rule for doc#owner: doc#owner admits no subject "team#member"; it admits user`,
				`the rule for doc#owner: it sets wildcard, and doc#owner admits no wildcard`,
				`the rule for doc#viewer: its subject has to hold "approve", which doc does not declare; it declares banned, edit, owner, view, viewer`,
			},
		},
		{
			name: "a gate on the subject no subject declares",
			writes: []*WriteRule{
				{Resource: "doc", Relation: "banned", Operations: []Operation{Delete}, Gate: Gate{HoldsOnSubject: "manage"}, Subject: SubjectSpec{Any: true}},
			},
			want: []string{`the rule for doc#banned: its gate asks "manage" of the subject, and none of user declares it`},
		},
		{
			name: "a gate on the subject of a rule that can name no subject",
			writes: []*WriteRule{
				{Resource: "doc", Relation: "owner", Operations: add, Gate: Gate{HoldsOnSubject: "manage"}, Subject: SubjectSpec{Types: []string{"usr"}}},
			},
			want: []string{`the rule for doc#owner: doc#owner admits no subject "usr"; it admits user`},
		},
		{
			name: "a caveat the relation does not admit, and a parameter the caveat does not have",
			writes: []*WriteRule{
				{Resource: "doc", Relation: "viewer", Operations: add, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}, Caveats: []CaveatWrite{{Name: "geo"}}},
				{Resource: "doc", Relation: "owner", Operations: add, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}, Caveats: []CaveatWrite{{Name: "cav"}}},
				{Resource: "doc", Relation: "viewer", Operations: add, Gate: Gate{Anyone: true}, Subject: SubjectSpec{Self: true}, Caveats: []CaveatWrite{{Name: "cav", Parameters: map[string]Filler{"port": FillerWriter, "ip": FillerApplication}}}},
			},
			want: []string{
				`the rule for doc#viewer: doc#viewer admits no caveat "geo"; it admits cav`,
				`the rule for doc#owner: doc#owner admits no caveat "cav"; it admits none`,
				`the rule for doc#viewer: caveat cav has no parameter "port"; its parameters are ip, cidr`,
			},
		},
		{
			name: "a creation of a type the schema lacks, in objects it lacks or does not gate",
			creates: []*CreationRule{
				{Creates: "agent", Gate: Gate{Anyone: true}, On: []OnSpec{{Type: "folder", Gate: Gate{Anyone: true}}, {Type: "doc", Gate: Gate{Holds: "manage"}}}},
			},
			want: []string{
				`the creation of agent: the schema has no type "agent"; its types are acme/tenant, doc, team, user`,
				`the creation of agent: it is made in folder, and the schema has no type "folder"; its types are acme/tenant, doc, team, user`,
				`the creation of agent: its gate on doc asks "manage", which doc does not declare; it declares banned, edit, owner, view, viewer`,
			},
		},
		{
			name: "a creation that writes on and names objects not its own, a relation it lacks and a subject it does not admit",
			creates: []*CreationRule{
				{Creates: "team", Gate: Gate{Anyone: true}, On: []OnSpec{{Type: "doc", Gate: Gate{Anyone: true}}}, Writes: []CreationWrite{
					{Resource: "user", Relation: "member", Subject: CreatorPlaceholder},
					{Resource: CreatedPlaceholder, Relation: "member", Subject: "user"},
					{Resource: CreatedPlaceholder, Relation: "membr", Subject: CreatorPlaceholder},
					{Resource: "doc", Relation: "viewer", Subject: CreatedPlaceholder},
				}},
			},
			want: []string{
				`the creation of team: it writes on "user", which is not {created}, {creator} or a type of its on`,
				`the creation of team: it writes "user" as a subject, which is not {created}, {creator} or a type of its on`,
				`the creation of team: team has no relation "membr"; its relations are admin, member`,
				`the creation of team: doc#viewer admits no subject team; it admits user, user:*, team#member`,
			},
		},
	}
	model := namesModel(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wm := &WriteModel{SchemaVersion: 1, Kind: "relationship-writes", Writes: tt.writes, Creates: tt.creates}
			if got := wm.Unresolved(model); !slices.Equal(got, tt.want) {
				t.Errorf("Unresolved() =\n  %q\nwant\n  %q", got, tt.want)
			}
		})
	}
}
