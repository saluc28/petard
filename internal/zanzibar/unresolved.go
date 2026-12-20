package zanzibar

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Unresolved is every name a write model uses that a model does not declare, each told
// with the rule that uses it: a type, a relation, a permission a gate or a subject
// constraint asks, a subject form, a wildcard or a caveat the relation does not admit, a
// parameter the caveat does not have, and an object a creation writes on that is none of
// its own. The engine reads a rule against the model alone, so a rule that names what
// the model lacks writes nothing, and a gate that asks a permission the model lacks
// fails every search that asks it: a run would report less than the write model says,
// or nothing, with no word of why. It is empty when every name resolves.
func (m *WriteModel) Unresolved(model *Model) []string {
	var out []string
	for _, w := range m.Writes {
		out = append(out, unresolvedWrite(model, w)...)
	}
	for _, c := range m.Creates {
		out = append(out, unresolvedCreation(model, c)...)
	}
	return out
}

// unresolvedWrite is what a write rule names that the model does not declare. A rule on
// a relation the model lacks is told for that alone, since nothing else of it can be read.
func unresolvedWrite(model *Model, w *WriteRule) []string {
	where := w.Resource + "#" + w.Relation
	rule := "the rule for " + where + ": "
	t := model.Type(w.Resource)
	if t == nil {
		return []string{rule + noType(model, w.Resource)}
	}
	relation := t.Relation(w.Relation)
	if relation == nil {
		return []string{rule + noRelation(t, w.Relation)}
	}
	var out []string
	if p := w.Gate.Holds; p != "" && !t.Declares(p) {
		out = append(out, rule+fmt.Sprintf("its gate asks %q, %s", p, undeclared(t, p)))
	}
	if p := w.Subject.Holds; p != "" && !t.Declares(p) {
		out = append(out, rule+fmt.Sprintf("its subject has to hold %q, %s", p, undeclared(t, p)))
	}
	for _, form := range w.Subject.Types {
		if !slices.ContainsFunc(relation.Allowed, func(a Allowed) bool { return allowedName(a) == form }) {
			out = append(out, rule+fmt.Sprintf("%s admits no subject %q; it admits %s", where, form, admitted(relation)))
		}
	}
	if w.Wildcard && !slices.ContainsFunc(relation.Allowed, func(a Allowed) bool { return a.Wildcard }) {
		out = append(out, rule+fmt.Sprintf("it sets wildcard, and %s admits no wildcard", where))
	}
	// A rule that can name no subject object never asks this gate. When a subject form
	// it names is what the relation does not admit, that form is reported above.
	if p := w.Gate.HoldsOnSubject; p != "" {
		types := gatedSubjectTypes(relation, w)
		declared := slices.ContainsFunc(types, func(name string) bool {
			st := model.Type(name)
			return st != nil && st.Declares(p)
		})
		if len(types) > 0 && !declared {
			out = append(out, rule+fmt.Sprintf("its gate asks %q of the subject, and none of %s declares it", p, strings.Join(types, ", ")))
		}
	}
	for _, cw := range w.Caveats {
		for _, problem := range unresolvedCaveat(model, relation, where, cw) {
			out = append(out, rule+problem)
		}
	}
	return out
}

// unresolvedCaveat is what a caveat a rule writes names that the relation does not admit
// or the caveat does not have, its parameters in the order of their names.
func unresolvedCaveat(model *Model, relation *Relation, where string, cw CaveatWrite) []string {
	if !slices.ContainsFunc(relation.Allowed, func(a Allowed) bool { return a.Caveat == cw.Name }) {
		return []string{fmt.Sprintf("%s admits no caveat %q; it admits %s", where, cw.Name, admittedCaveats(relation))}
	}
	caveat := model.Caveat(cw.Name)
	if caveat == nil {
		return nil
	}
	var out []string
	for _, name := range slices.Sorted(maps.Keys(cw.Parameters)) {
		if !slices.ContainsFunc(caveat.Parameters, func(p Parameter) bool { return p.Name == name }) {
			out = append(out, fmt.Sprintf("caveat %s has no parameter %q; its parameters are %s", cw.Name, name, parameterNames(caveat)))
		}
	}
	return out
}

// gatedSubjectTypes are the types of the objects a rule's tuples can name as subjects,
// the ones a gate held on the subject is asked of: every form the relation admits for a
// rule that deletes or touches, which lowers tuples already written, and the forms its
// subject admits for one that only adds. A wildcard names no object and is never asked.
func gatedSubjectTypes(relation *Relation, w *WriteRule) []string {
	everyForm := deletes(w.Operations) || slices.Contains(w.Operations, Touch) || w.Subject.Any
	objectsOnly := w.Subject.Self || w.Subject.Holds != ""
	var types []string
	for _, a := range relation.Allowed {
		if a.Wildcard || slices.Contains(types, a.Type) {
			continue
		}
		named := everyForm || (objectsOnly && a.Relation == "") || slices.Contains(w.Subject.Types, allowedName(a))
		if named {
			types = append(types, a.Type)
		}
	}
	return types
}

// unresolvedCreation is what a creation rule names that the model does not declare: the
// type it makes, the objects it is made in and their gates, and the tuples it writes.
func unresolvedCreation(model *Model, c *CreationRule) []string {
	rule := "the creation of " + c.Creates + ": "
	var out []string
	if model.Type(c.Creates) == nil {
		out = append(out, rule+noType(model, c.Creates))
	}
	for _, on := range c.On {
		t := model.Type(on.Type)
		if t == nil {
			out = append(out, rule+fmt.Sprintf("it is made in %s, and %s", on.Type, noType(model, on.Type)))
			continue
		}
		if p := on.Gate.Holds; p != "" && !t.Declares(p) {
			out = append(out, rule+fmt.Sprintf("its gate on %s asks %q, %s", on.Type, p, undeclared(t, p)))
		}
	}
	for _, w := range c.Writes {
		resource, ok := creationObjectType(c, w.Resource)
		if !ok {
			out = append(out, rule+fmt.Sprintf("it writes on %q, which is not %s, %s or a type of its on", w.Resource, CreatedPlaceholder, CreatorPlaceholder))
			continue
		}
		subject, ok := creationObjectType(c, w.Subject)
		if !ok {
			out = append(out, rule+fmt.Sprintf("it writes %q as a subject, which is not %s, %s or a type of its on", w.Subject, CreatedPlaceholder, CreatorPlaceholder))
			continue
		}
		// The creator is a subject of the coalition, of whatever type it is, so a tuple
		// on it is read against no type here; a missing type is told above.
		t := model.Type(resource)
		if t == nil {
			continue
		}
		relation := t.Relation(w.Relation)
		if relation == nil {
			out = append(out, rule+noRelation(t, w.Relation))
			continue
		}
		if subject != "" && !slices.ContainsFunc(relation.Allowed, func(a Allowed) bool { return a.Type == subject && a.Relation == "" && !a.Wildcard }) {
			out = append(out, rule+fmt.Sprintf("%s#%s admits no subject %s; it admits %s", resource, w.Relation, subject, admitted(relation)))
		}
	}
	return out
}

// creationObjectType is the type of the object a creation writes names: the type it
// makes for the created object, the type itself for an object it is made in, and empty
// for the creator, whose type is that of the coalition subject that makes it. It is false
// for a name that is none of these, which the creation fills with nothing.
func creationObjectType(c *CreationRule, ref string) (string, bool) {
	switch ref {
	case CreatedPlaceholder:
		return c.Creates, true
	case CreatorPlaceholder:
		return "", true
	}
	if slices.ContainsFunc(c.On, func(on OnSpec) bool { return on.Type == ref }) {
		return ref, true
	}
	return "", false
}

// noType says the model has no type of a name, with the one it most likely meant, or
// every type it has.
func noType(model *Model, name string) string {
	types := make([]string, 0, len(model.Types))
	for _, t := range model.Types {
		types = append(types, t.Name)
	}
	slices.Sort(types)
	return fmt.Sprintf("the schema has no type %q; %s", name, hint(name, types, "its types are"))
}

// noRelation says a type has no relation of a name a write would change. A permission
// of that name is said as such, since a write changes only what is stored.
func noRelation(t *Type, name string) string {
	if t.Permission(name) != nil {
		return fmt.Sprintf("%s is a permission of %s, and a write changes only a relation", name, t.Name)
	}
	names := make([]string, 0, len(t.Relations))
	for _, r := range t.Relations {
		names = append(names, r.Name)
	}
	slices.Sort(names)
	return fmt.Sprintf("%s has no relation %q; %s", t.Name, name, hint(name, names, "its relations are"))
}

// undeclared says a type declares no relation or permission of a name a check would ask,
// with the one it most likely meant, or every name it declares.
func undeclared(t *Type, name string) string {
	names := make([]string, 0, len(t.Relations)+len(t.Permissions))
	for _, r := range t.Relations {
		names = append(names, r.Name)
	}
	for _, p := range t.Permissions {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	return fmt.Sprintf("which %s does not declare; %s", t.Name, hint(name, names, "it declares"))
}

// hint is the name a mistyped name most likely meant, asked as a question, or, when no
// one name stands out, the names there are, after the words that introduce them.
func hint(name string, names []string, intro string) string {
	if guess := closest(name, names); guess != "" {
		return "did you mean " + guess + "?"
	}
	return intro + " " + strings.Join(names, ", ")
}

// closest is the one name a mistyped name most likely meant: the same name under another
// namespace, as acme/tenant for tenant, or in another case. It is empty unless exactly
// one name matches.
func closest(name string, names []string) string {
	want := strings.ToLower(name[strings.LastIndex(name, "/")+1:])
	var found []string
	for _, n := range names {
		if strings.ToLower(n[strings.LastIndex(n, "/")+1:]) == want {
			found = append(found, n)
		}
	}
	if len(found) == 1 {
		return found[0]
	}
	return ""
}

// admitted are the subject forms a relation admits, as a write rule names them.
func admitted(relation *Relation) string {
	forms := make([]string, 0, len(relation.Allowed))
	for _, a := range relation.Allowed {
		if name := allowedName(a); !slices.Contains(forms, name) {
			forms = append(forms, name)
		}
	}
	return strings.Join(forms, ", ")
}

// admittedCaveats are the caveats a relation admits, or none.
func admittedCaveats(relation *Relation) string {
	var names []string
	for _, a := range relation.Allowed {
		if a.Caveat != "" && !slices.Contains(names, a.Caveat) {
			names = append(names, a.Caveat)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// parameterNames are the parameters of a caveat, in the order it declares them.
func parameterNames(c *Caveat) string {
	names := make([]string, 0, len(c.Parameters))
	for _, p := range c.Parameters {
		names = append(names, p.Name)
	}
	return strings.Join(names, ", ")
}
