package zanzibar

import (
	"maps"
	"slices"
	"testing"
	"time"
)

// The tuples on a loop are the ones a check can walk round: a folder its own parent, two
// groups each a member of the other, and not a chain of parents that ends, a user, or a
// relation no arrow walks that names a folder.
func TestLoopTuples(t *testing.T) {
	folder := &Type{
		Name: "folder",
		Relations: []*Relation{
			{Name: "parent", Allowed: []Allowed{{Type: "folder"}}},
			{Name: "link", Allowed: []Allowed{{Type: "folder"}}},
			{Name: "viewer", Allowed: []Allowed{{Type: "user"}, {Type: "group", Relation: "member"}}},
		},
		Permissions: []*Permission{{Name: "view", Expr: Union{Children: []Expr{Computed{Name: "viewer"}, Arrow{Through: "parent", Target: "view"}}}}},
	}
	group := &Type{
		Name:      "group",
		Relations: []*Relation{{Name: "member", Allowed: []Allowed{{Type: "user"}, {Type: "group", Relation: "member"}}}},
	}
	model, err := NewModel([]*Type{{Name: "user"}, folder, group}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tuples := []Relationship{
		rel("folder:a", "parent", "folder:a"),
		rel("folder:b", "parent", "folder:c"),
		rel("folder:c", "parent", "folder:d"),
		rel("folder:d", "link", "folder:b"),
		rel("group:g", "member", "group:h#member"),
		rel("group:h", "member", "group:g#member"),
		rel("group:h", "member", "user:ann"),
		rel("folder:b", "viewer", "group:g#member"),
	}
	e := newEngine(model, &WriteModel{}, nil, tuples, nil, Options{Now: time.Unix(0, 0)})
	got := slices.Sorted(maps.Keys(e.loopTuples(tuples)))
	want := []string{
		tupleKey(rel("folder:a", "parent", "folder:a")),
		tupleKey(rel("group:g", "member", "group:h#member")),
		tupleKey(rel("group:h", "member", "group:g#member")),
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("loop tuples = %v, want %v", got, want)
	}
}
