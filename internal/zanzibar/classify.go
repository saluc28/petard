package zanzibar

import "slices"

// Category is the kind of a finding, the abstract property the decisive write
// violates. The escalation engine labels a witness with one; it is not a
// separate detector (section 7.1 of the definitions).
type Category string

const (
	// CategoryFailOpenOnAbsence is a deny lifted by deleting the tuple that
	// denies, a relation under an exclusion, or by linking to an all arrow under one
	// an object that does not hold its target.
	CategoryFailOpenOnAbsence Category = "FAIL-OPEN-ON-ABSENCE"

	// CategorySelfAssertedExemption is a conditional grant made unconditional by
	// fixing a caveat parameter the check was meant to bring. The closure does
	// not write caveat context, so SelfAssertedExemptions finds it instead, and
	// the classifier never returns this one.
	CategorySelfAssertedExemption Category = "SELF-ASSERTED-EXEMPTION"

	// CategoryGlobalSwitch is a grant to every object of a type, written as a
	// wildcard subject.
	CategoryGlobalSwitch Category = "GLOBAL-SWITCH"

	// CategoryTransitiveGrant links an object to one the coalition holds a
	// permission on, one it made or one it already reaches, through the relation an
	// arrow walks.
	CategoryTransitiveGrant Category = "TRANSITIVE-GRANT"

	// CategoryAssumableIdentity writes the coalition into a group the object already
	// grants to: a userset, or another object it reads.
	CategoryAssumableIdentity Category = "ASSUMABLE-IDENTITY"

	// CategoryDelegationNotNarrowed is one coalition subject writing for another
	// a grant it does not hold itself.
	CategoryDelegationNotNarrowed Category = "DELEGATION-NOT-NARROWED"

	// CategorySplitGrant writes the coalition into the object, behind a gate that
	// is a permission the coalition held.
	CategorySplitGrant Category = "SPLIT-GRANT"

	// CategoryAttrSelfWrite writes the coalition into the object, behind a gate
	// that needs no permission on it.
	CategoryAttrSelfWrite Category = "ATTR-SELF-WRITE"
)

// ClassifiedEscalation is an escalation with the category its decisive write
// falls into, and the write that classification read the category from.
type ClassifiedEscalation struct {
	Escalation
	Category Category

	// DecisiveWrite is the write the category was read from. It is the last
	// write of the witness in the usual case, but when that write only builds
	// objects the coalition made, it is the write in the witness that links the
	// pre-existing object instead, the write the category describes: a write on
	// an object the coalition did not make, by a rule or by a creation. Where
	// there is none, it is the birth that ends the witness. A report names this
	// write, so its heading and its "written by" line agree even when the witness
	// order left a setup write at the end.
	DecisiveWrite WriteStep

	// DefeatsExpiry marks a raise whose decisive write sets a relationship the
	// schema lets carry an expiration, where the write model leaves that
	// expiration for the coalition to set or to omit. The grant looks time
	// bounded but the coalition renews it or writes it without a bound, so the
	// bound does not hold. It is an aspect of the raise, true alongside any
	// category, not a category of its own.
	DefeatsExpiry bool
}

// Classify finds the escalations a coalition can reach and labels each by its
// decisive write. A target reachable by writes of different kinds yields one
// finding per category, each with its shortest witness. The caveat category is
// not returned here: a caveat context write is not one of the closure's moves,
// and SelfAssertedExemptions reports it from the write model instead.
func Classify(model *Model, wm *WriteModel, caveats CaveatEvaluator, start []Relationship, coalition []Object, opts Options) ([]ClassifiedEscalation, error) {
	return classifyScoped(model, wm, caveats, start, coalition, nil, opts)
}

// classifyScoped is Classify with an optional reach scope, the set of
// permissions a write or a birth under the model could raise. The findings path
// and the graph pass it, so a pre-existing target neither can reach is not
// weighed, which on a type with many permissions is most of them; a nil scope
// weighs every target, the behavior Classify keeps for its callers. The
// escalations found are the same either way: a target outside the scope cannot
// rise, so it yields no finding, which escalationsScoped and the SafeGates
// scoping rest on alike.
func classifyScoped(model *Model, wm *WriteModel, caveats CaveatEvaluator, start []Relationship, coalition []Object, scope map[permRef]bool, opts Options) ([]ClassifiedEscalation, error) {
	escs, err := escalationsScoped(model, wm, caveats, start, coalition, scope, opts)
	if err != nil {
		return nil, err
	}
	e := newEngine(model, wm, caveats, start, coalition, opts)

	best := map[string]ClassifiedEscalation{}
	var order []string
	for _, esc := range escs {
		category, decisive, ok, err := e.classify(esc)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		key := esc.Object.String() + "#" + esc.Permission + "#" + string(category)
		existing, seen := best[key]
		if !seen || len(esc.Writes) < len(existing.Writes) {
			if !seen {
				order = append(order, key)
			}
			best[key] = ClassifiedEscalation{Escalation: esc, Category: category, DecisiveWrite: decisive, DefeatsExpiry: defeatsExpiry(model, decisive)}
		}
	}

	out := make([]ClassifiedEscalation, 0, len(order))
	for _, key := range order {
		out = append(out, best[key])
	}
	return out, nil
}

// classify labels an escalation by the first row of the section 7.1 table its
// decisive write matches, and returns that write. The decisive write is the last
// of the witness, except where that write only builds objects the coalition
// made, the birth of one or a write on one, which matches no row: the category
// is read instead from the write in the witness that links the pre-existing
// object, and that write is returned so a report names it. The link is a write
// on an object the coalition did not make, by a rule or by a creation, a tuple
// a creation writes being read as a rule write of it would be (classifyStep).
// Where no write labels the raise and a birth ends the witness, the birth is the
// decisive write and the raise an assumable identity: the object it brings in
// holds the permission through a wildcard of its type. A delete that takes a
// loop away matches no row either, and is passed over the same way. The rows
// are checked in order, so the first match wins and the categories need not be
// mutually exclusive.
func (e *engine) classify(esc Escalation) (Category, WriteStep, bool, error) {
	step, ok := esc.Decisive()
	if !ok {
		return "", WriteStep{}, false, nil
	}
	created := createdObjects(esc.moves)
	if !step.onlyBuildsCreated(created) && !step.Unloop {
		cat, ok, err := e.classifyStep(esc, step, len(esc.Writes)-1)
		return cat, step, ok, err
	}
	// The last write only builds objects the coalition made and is none of the
	// eight kinds, or it is a delete that takes away a loop that held a check
	// down, which only gives back what the relationships grant. A raise on a
	// pre-existing object then rests on another write, one on an object the
	// coalition did not make, when the witness holds one, and the order can leave
	// a setup write at the end. Scan back from the last so the write nearest the
	// raise is labeled.
	for i := len(esc.Writes) - 1; i >= 0; i-- {
		w := esc.Writes[i]
		if w.onlyBuildsCreated(created) || w.Unloop {
			continue
		}
		cat, ok, err := e.classifyStep(esc, w, i)
		if err != nil {
			return "", WriteStep{}, false, err
		}
		if ok {
			return cat, w, true, nil
		}
	}
	// No write labels the raise and a birth ends the witness, so the birth made it. No
	// stored tuple names the object a birth brings in, so it holds the permission
	// through a wildcard of its type the starting state stores, on the object under
	// attack, on a group that object grants to or on an object it reads across an
	// arrow. Every object of the type is an identity the object under attack
	// trusts, and the coalition assumes it by making one.
	if step.isBirth() {
		return CategoryAssumableIdentity, step, true, nil
	}
	return "", WriteStep{}, false, nil
}

// classifyStep reads the category one write of a witness falls into, at its
// position i so the writer's holdings, for a delegation, are read on the state
// just before it. A tuple a creation writes is read as its creator's write, the
// subject the creator placeholder stands for, behind the gate it passed.
func (e *engine) classifyStep(esc Escalation, step WriteStep, i int) (Category, bool, error) {
	if step.Creation != nil {
		creator, ok := e.creator()
		if !ok {
			return "", false, nil
		}
		step.Writer = Subject{Object: creator}
	}
	rel := step.Relationship
	subject := rel.Subject
	created := createdObjects(esc.moves)
	occ := e.pol.at(relKey{Type: rel.Resource.Type, Relation: rel.Relation})
	onlySubtracted := occ.neg && !occ.pos

	switch {
	// A delete under E1 removes a tuple that occurs only negatively, and a rewrite
	// puts a weaker form in its place, so either lifts a deny by exclusion. So does a
	// tuple added to a relation that occurs only negatively: only an all arrow under an
	// exclusion lets such a write raise, by linking an object that does not hold its target.
	case step.Delete || step.Rewrite || onlySubtracted:
		return CategoryFailOpenOnAbsence, true, nil

	case subject.ID == WildcardID:
		return CategoryGlobalSwitch, true, nil

	// An object linked across an arrow carries what the linked one grants back to it,
	// whether the coalition made that one or already holds something on it.
	case e.walked(rel.Resource.Type, rel.Relation) && subject.Relation == "" && subject.ID != WildcardID:
		return CategoryTransitiveGrant, true, nil

	case e.grantsToUserset(esc.Object.Type, rel.Resource.Type, rel.Relation) && e.controls(subject, step.Writer, created):
		return CategoryAssumableIdentity, true, nil
	}

	// One coalition subject writing for another a grant the writer does not hold
	// itself is a delegation. Reading what the writer held takes a check, which
	// can fail, so this case stands apart from the switch where its error can
	// travel rather than be read as "the writer held it".
	if subject.Object != step.Writer.Object {
		lacks, err := e.writerLacks(esc, step, i)
		if err != nil {
			return "", false, err
		}
		if lacks {
			return CategoryDelegationNotNarrowed, true, nil
		}
	}

	gate := step.gate()
	switch {
	case rel.Resource == esc.Object && e.controls(subject, step.Writer, created) && gate.Holds != "":
		return CategorySplitGrant, true, nil

	case rel.Resource == esc.Object && e.controls(subject, step.Writer, created) && gate.Anyone:
		return CategoryAttrSelfWrite, true, nil

	// The coalition written into another object that the object under attack reads, a
	// group across an arrow among them, takes on what that object passes on. The rows
	// above name the ways that are told apart; this one keeps the rest from going
	// unreported.
	case rel.Resource != esc.Object && e.controls(subject, step.Writer, created):
		return CategoryAssumableIdentity, true, nil
	}
	return "", false, nil
}

// onlyBuildsCreated reports whether a write only builds objects the coalition
// made: the birth of an object, or a write on an object a creation of the
// witness made, which created holds, whether a rule or a creation writes it.
// Such a write matches no row of the table: a raise on a pre-existing object is
// read from a write on an object the coalition did not make. A raise whose
// witness holds only such writes rests on a birth, which classify labels.
func (w WriteStep) onlyBuildsCreated(created map[Object]bool) bool {
	return w.Relationship.Relation == "" || created[w.Relationship.Resource]
}

// gate is the gate a write passed on the object it writes: its rule's, or for a
// tuple a creation writes on an object it is made in, that object's gate. It is
// the zero Gate for any other write.
func (w WriteStep) gate() Gate {
	switch {
	case w.Rule != nil:
		return w.Rule.Gate
	case w.Creation != nil:
		for _, on := range w.Creation.On {
			if in, ok := w.On[on.Type]; ok && in == w.Relationship.Resource {
				return on.Gate
			}
		}
	}
	return Gate{}
}

// controls reports whether a written subject is one the coalition controls: the
// writer itself, a starting coalition member, or an object a creation made on
// the witness.
func (e *engine) controls(subject, writer Subject, created map[Object]bool) bool {
	if subject.Relation != "" || subject.ID == WildcardID {
		return false
	}
	return subject.Object == writer.Object || containsObject(e.coalition, subject.Object) || created[subject.Object]
}

// createdObjects is the set of objects a witness made: the object each creation
// move brought into the coalition. A witness can only write a created object it
// made earlier on the same path, so its own moves are the complete set. Reading
// it this way, rather than from the shape of the identifier createdID gives a
// created object, never mistakes an input object named like a synthetic one for
// a created one.
func createdObjects(moves []move) map[Object]bool {
	created := map[Object]bool{}
	for _, mv := range moves {
		if mv.creates != nil {
			created[mv.created] = true
		}
	}
	return created
}

// arrowThroughs is the relations an arrow walks in the permissions of a type.
// The left side of an arrow is always a relation of the current object, so a
// write of one of these extends what an arrow reaches.
func arrowThroughs(model *Model, typeName string) map[string]bool {
	t := model.Type(typeName)
	if t == nil {
		return nil
	}
	result := map[string]bool{}
	seen := map[string]bool{}
	var walk func(expr Expr)
	walk = func(expr Expr) {
		switch ex := expr.(type) {
		case Union:
			for _, c := range ex.Children {
				walk(c)
			}
		case Intersection:
			for _, c := range ex.Children {
				walk(c)
			}
		case Exclusion:
			walk(ex.Base)
			for _, s := range ex.Subtracted {
				walk(s)
			}
		case Computed:
			if p := t.Permission(ex.Name); p != nil && !seen[ex.Name] {
				seen[ex.Name] = true
				walk(p.Expr)
			}
		case Arrow:
			result[ex.Through] = true
		}
	}
	for _, p := range t.Permissions {
		walk(p.Expr)
	}
	return result
}

// grantsToUserset reports whether an object type has a relation that admits a
// userset subject of usersetType#usersetRel, which is what the coalition joins.
func (e *engine) grantsToUserset(objectType, usersetType, usersetRel string) bool {
	t := e.model.Type(objectType)
	if t == nil {
		return false
	}
	for _, r := range t.Relations {
		for _, a := range r.Allowed {
			if a.Type == usersetType && a.Relation == usersetRel {
				return true
			}
		}
	}
	return false
}

// writerLacks reports whether the writer did not itself hold what it wrote for
// another, read on the state just before write i of the witness. A delegation
// is a grant the writer passes on without holding it.
func (e *engine) writerLacks(esc Escalation, step WriteStep, i int) (bool, error) {
	state := e.start.clone()
	objects := slices.Clone(e.coalition)
	for _, mv := range esc.moves[:i] {
		applyMove(state, &objects, mv)
	}
	checker := NewChecker(e.model, state.list(), e.caveats, e.opts.now())
	result, err := checker.Check(step.Relationship.Resource, step.Relationship.Relation, step.Writer, nil)
	if err != nil {
		return false, err
	}
	return result.Level == No, nil
}
