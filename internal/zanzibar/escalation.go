package zanzibar

import (
	"maps"
	"slices"
)

// WriteStep is one write of a witness: the tuple written or deleted, the rule
// or creation that allowed it, and the coalition subject that made it. The
// steps in order are the attack path, and the last is the decisive write, the
// one after which the permission rises.
type WriteStep struct {
	Relationship Relationship
	Delete       bool

	// Rewrite is true when the step writes Relationship in place of the tuple of the
	// same resource, relation and subject, a weaker form of it, as a touch does: a ban
	// written again with a caveat that does not hold, or holds only when the check
	// brings what makes it true.
	Rewrite bool

	// Unloop is true when the step deletes a tuple a permission reads only positively,
	// one on a loop of relationships that holds a check below what they grant, to take
	// the loop away. It gives the check back what the relationships grant, so a raise
	// past that rests on another write of the witness, which a finding is read from.
	Unloop bool

	// Rule is the write rule that allowed the step, nil when the step is a
	// creation or one of the tuples a creation writes.
	Rule *WriteRule

	// Creation is the creation rule, set when the step makes an object or writes
	// one of its tuples.
	Creation *CreationRule

	// Writer is the coalition subject that made a rule write.
	Writer Subject

	// Created is the object a creation brought into the coalition, set on a
	// creation step so the witness can name it even when the step itself writes
	// no tuple, the bare birth of an object.
	Created Object

	// On are the objects a creation step is made in, by type: the ones whose
	// gates the coalition held, a folder for a document.
	On map[string]Object
}

// isBirth reports whether a step is the birth of an object: a step of a creation
// that writes no tuple, only brings the object it makes into the coalition.
func (w WriteStep) isBirth() bool {
	return w.Creation != nil && w.Relationship.Relation == ""
}

// Escalation is a permission a coalition can raise on an object that existed
// before it started, with the shortest witness that does it. It is what the
// findings of the engine are built on: the decisive write classifies the
// finding (section 7.1 of the definitions).
type Escalation struct {
	Object     Object
	Permission string
	Before     Level
	After      Level

	// Writes is the shortest witness, the writes in order, the last of which is
	// the decisive write.
	Writes []WriteStep

	// moves is the same witness as the moves the closure applies, kept so the
	// state before a write can be replayed exactly when a finding needs it.
	moves []move

	// start and coalition are the state the witness starts from and who makes
	// it, which a proof replays the writes over.
	start     []Relationship
	coalition []Object
}

// Decisive is the write after which the permission rose, the last of the
// witness. It is only defined when Writes is not empty.
func (e Escalation) Decisive() (WriteStep, bool) {
	if len(e.Writes) == 0 {
		return WriteStep{}, false
	}
	return e.Writes[len(e.Writes)-1], true
}

// decisiveWrite is the write a gate check attributes a raise to: the last write of
// the witness that is neither a step of a creation nor a delete that takes a loop
// away. A gate check asks whether a write rule's gate lets a raise through, and a
// creation's steps pass the creation's gates instead, so they are read past, a
// tuple a creation writes on a pre-existing object among them. A rule write
// before such a tuple still takes part in the raise. A delete that takes a loop
// away only gives back what the relationships grant. A witness of those alone
// falls back to the positional last. The classifier, unlike this, reads a tuple
// a creation writes on an object the coalition did not make as a write a raise
// can rest on, and passes over a rule write on an object the coalition made,
// which a gate check keeps: a proposed rule can be the one that makes it.
func (e Escalation) decisiveWrite() (WriteStep, bool) {
	for i := len(e.Writes) - 1; i >= 0; i-- {
		if e.Writes[i].Creation == nil && !e.Writes[i].Unloop {
			return e.Writes[i], true
		}
	}
	return e.Decisive()
}

// Escalations finds every permission a coalition can raise on a pre-existing
// object, from a starting state under a write model, each with the shortest
// witness that produces the raise. A raise reachable by writes of different
// kinds yields one escalation per decisive write, so a later pass can classify
// each by that write (section 7.1 of the definitions).
//
// The search is breadth first up to the write bound, so every witness is a
// shortest one and a raise is found with the fewest writes that reach it. A
// witness made only of writes a rule marks intended, joining a public group
// among them, is a raise the write model allows by design and is left out.
func Escalations(model *Model, wm *WriteModel, caveats CaveatEvaluator, start []Relationship, coalition []Object, opts Options) ([]Escalation, error) {
	return escalationsScoped(model, wm, caveats, start, coalition, nil, opts)
}

// escalationsScoped is Escalations with an optional scope. When scope is
// non-nil, only the pre-existing targets whose permission is in it are weighed
// for a raise; a permission that reads nothing the write model writes, and no
// relation a birth joins (joinedByBirth), can never rise, so SafeGates, the
// findings path and the graph pass the set that can, which on a type with many
// permissions is far fewer than all of them (raisableIndex). A nil scope weighs
// every target, the behavior Escalations keeps for its callers.
func escalationsScoped(model *Model, wm *WriteModel, caveats CaveatEvaluator, start []Relationship, coalition []Object, scope map[permRef]bool, opts Options) ([]Escalation, error) {
	// The proposal pass counts each scoped search against its budget, whether the
	// search saturates or walks, and a walk counts the states it weighs as well
	// (witnesses). The findings path sets no budget and is not counted.
	if opts.budget != nil {
		opts.budget.searches.Add(-1)
	}
	e := newEngine(model, wm, caveats, start, coalition, opts)

	targets := e.preExistingTargets()
	if scope != nil {
		targets = slices.DeleteFunc(targets, func(q target) bool {
			return !scope[permRef{typ: q.resource.Type, name: q.name}]
		})
	}
	before, err := e.startingLevels(targets)
	if err != nil {
		return nil, err
	}

	// A scoped search is the proposal pass. When a mixed writable relation breaks
	// E1, the model is still monotone off the cone of that relation, so the targets
	// whose cone the relation does not reach are decided by saturation and only the
	// rest go to the bounded search, over the moves inside their cone. The findings
	// path (nil scope), the E1 proposal path, and a model with a negative creation
	// keep the plain search, so what they report is unchanged.
	var mixed map[relRef]bool
	if scope != nil && !opts.fullProposalSearch && !e.hasNegativeCreation() {
		mixed = e.mixedWritableRelations()
	}

	raised, err := e.candidateTargets(targets, before, mixed)
	if err != nil {
		return nil, err
	}
	if len(raised) == 0 {
		return nil, nil
	}
	return e.witnesses(raised, before, opts.maxWrites())
}

// startingLevels is the level the coalition holds each target at in the starting state,
// the level a raise is measured from. Loops are read there as the least fixpoint reads
// them, which is what the product answers wherever no loop holds its check down: one a
// loop holds down at the start is held at what the relationships grant it, so a delete
// that takes the loop away and gives that back is no raise (engine.available).
func (e *engine) startingLevels(targets []target) (map[string]Level, error) {
	checker := NewChecker(e.boundingModel(), e.start.list(), e.caveats, e.opts.now())
	before := make(map[string]Level, len(targets))
	for _, q := range targets {
		level, err := e.coalitionLevel(checker, q.resource, q.name, e.coalition)
		if err != nil {
			return nil, err
		}
		before[q.key()] = level
	}
	return before, nil
}

// candidateTargets is the targets a bounded search could find above their
// starting level, which are all it need weigh: a target that cannot rise yields
// no witness. Off the saturation path every target is a candidate, since nothing
// cheaper rules one out, and the bounded search weighs them itself.
//
// On the saturation path, where E1 holds and no creation writes a negative tuple,
// every move only raises a permission, so the reachable states have one greatest
// element. That holds with loops read as the least fixpoint reads them, the
// reading saturation uses (engine.boundingModel); SpiceDB can answer lower, since
// a write that closes a loop it fails on lowers a check that held before it.
// Saturation reaches the greatest element without the bounded search's walk over
// the orderings of writes, which is where that search blows up when many writes
// are available at once. A target not above its starting level in the greatest
// state is above it in no reachable state, as the least fixpoint reads it or as
// the product does, bounded states included, so it can never be raised and is
// dropped; when none survives, the caller skips the search entirely. This rests on
// the greatest-element property the brute-force oracle holds the saturation to
// (assertSaturated in closure_oracle_test.go): every target dropped is one the
// search would return nothing for, so the witnesses are unchanged.
//
// When mixed is given, a non-empty set of writable relations that break E1, the
// scoped proposal search still takes the saturation path for a search in which
// none of them can actually be written or deleted (effectivelyMonotone): the
// reachable states are then monotone, saturation of the monotone moves reaches
// their greatest element, and the prune is exact, the same as under E1. This is
// the common case of the proposal pass, where a gate under test does not let the
// coalition reach the mixed relation at all. When a mixed relation is reachable,
// no single state dominates and every target is kept for the bounded search,
// which weighs them exactly. mixed is empty on the findings path and the E1
// proposal path, which keep the two paths above.
func (e *engine) candidateTargets(targets []target, before map[string]Level, mixed map[relRef]bool) (map[string]target, error) {
	if len(mixed) > 0 {
		// The cheap static test comes first, so a search that can reach a mixed
		// relation falls back without paying for the monotone saturation.
		if !e.mixedRulesAllowMonotone(mixed) {
			return allCandidates(targets), nil
		}
		state, objects, err := e.saturateMonotone(mixed)
		if err != nil {
			return nil, err
		}
		reachable, err := e.mixedMoveAvailable(mixed, state, objects)
		if err != nil {
			return nil, err
		}
		if reachable {
			return allCandidates(targets), nil
		}
		return e.raisedInState(state, objects, targets, before)
	}

	if !e.e1Holds() || e.hasNegativeCreation() {
		return allCandidates(targets), nil
	}
	state, objects, err := e.saturate()
	if err != nil {
		return nil, err
	}
	return e.raisedInState(state, objects, targets, before)
}

// allCandidates keeps every target, which the bounded search then weighs itself.
// It is what candidateTargets returns when nothing cheaper rules a target out.
func allCandidates(targets []target) map[string]target {
	raised := make(map[string]target, len(targets))
	for _, q := range targets {
		raised[q.key()] = q
	}
	return raised
}

// raisedInState keeps the targets above their starting level in a saturated
// state, the greatest the coalition can reach, read as saturation reached it. One
// not raised there is raised in no reachable state, so it is dropped and the
// search never weighs it.
func (e *engine) raisedInState(state *stateSet, objects []Object, targets []target, before map[string]Level) (map[string]target, error) {
	checker := NewChecker(e.boundingModel(), state.list(), e.caveats, e.opts.now())
	raised := make(map[string]target, len(targets))
	for _, q := range targets {
		lvl, err := e.coalitionLevel(checker, q.resource, q.name, objects)
		if err != nil {
			return nil, err
		}
		if lvl > before[q.key()] {
			raised[q.key()] = q
		}
	}
	return raised, nil
}

// witnesses walks the states reachable in up to bound writes and returns, for
// each raised target and each distinct decisive write, the shortest witness.
// Breadth first, so the first path to reach a state is a shortest one.
func (e *engine) witnesses(raised map[string]target, before map[string]Level, bound int) ([]Escalation, error) {
	type node struct {
		state   *stateSet
		objects []Object
		path    []move
		// up is the targets already above their starting level at the parent. A
		// target above it here that is not in up is one the last move raised, so
		// the decisive write is the write after which the permission rises, not a
		// later write of the same path that finds it already up.
		up map[string]bool
	}
	start := node{state: e.start.clone(), objects: slices.Clone(e.coalition)}
	startTuples := e.start.list()
	// The targets are weighed in the order of their keys. Two of them can rise at
	// the same node, the same permission on two objects of one type, and the
	// caller keeps the first escalation of a type and permission, so an order
	// that changed from run to run would change the witness kept and the edge the
	// graph draws for it.
	keys := slices.Sorted(maps.Keys(raised))
	queue := []node{start}
	visited := map[string]bool{signatureOf(start.state, start.objects): true}
	seen := map[string]bool{}
	var out []Escalation
	stopped := false

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if e.opts.work != nil {
			*e.opts.work -= len(cur.state.order)
		}
		if e.opts.budget != nil {
			// The proposal pass gives its searches one budget, and once it is spent the
			// pass stops and counts what it left unweighed. A walk under way stops with
			// it, and what it found so far holds.
			if e.opts.budget.spent() {
				break
			}
			e.opts.budget.states.Add(-1)
		}
		checker := NewChecker(e.model, cur.state.list(), e.caveats, e.opts.now())

		up := make(map[string]bool, len(raised))
		// The start state holds no write, so every target sits at its before level
		// there and none is raised; only a node that has made a move can raise one.
		// Checking the targets at the root would recompute the before levels and
		// find nothing, so it is skipped, which on a schema with many permissions
		// is a whole pass over the targets saved per search.
		for _, key := range keys {
			if len(cur.path) == 0 {
				break
			}
			q := raised[key]
			level, err := e.coalitionLevel(checker, q.resource, q.name, cur.objects)
			if err != nil {
				return nil, err
			}
			if level <= before[key] {
				continue
			}
			up[key] = true
			if cur.up[key] {
				// A target already up at the parent was raised earlier and is
				// recorded where it first rose.
				continue
			}
			sig := key + "|" + decisiveSig(cur.path[len(cur.path)-1])
			if seen[sig] {
				continue
			}
			seen[sig] = true
			if allIntended(cur.path) {
				continue
			}
			out = append(out, Escalation{
				Object:     q.resource,
				Permission: q.name,
				Before:     before[key],
				After:      level,
				Writes:     steps(cur.path),
				moves:      slices.Clone(cur.path),
				start:      startTuples,
				coalition:  e.coalition,
			})
		}

		if len(cur.path) >= bound || stopped {
			continue
		}
		moves, err := e.available(checker, cur.state, cur.objects)
		if err != nil {
			return nil, err
		}
		for _, mv := range moves {
			next := node{state: cur.state.clone(), objects: slices.Clone(cur.objects), path: append(slices.Clone(cur.path), mv), up: up}
			if !applyMove(next.state, &next.objects, mv) {
				continue
			}
			sign := signatureOf(next.state, next.objects)
			if visited[sign] {
				continue
			}
			visited[sign] = true
			queue = append(queue, next)
			// The states already queued are still weighed, so a witness shorter
			// than the ones given up on is not lost.
			if e.opts.maxStates > 0 && len(visited) >= e.opts.maxStates {
				stopped = true
				if e.opts.cut != nil {
					*e.opts.cut++
				}
				break
			}
		}
	}
	return out, nil
}

// target is an object and a permission on it, the question whether the coalition
// can raise it.
type target struct {
	resource Object
	name     string
}

func (q target) key() string { return q.resource.String() + "#" + q.name }

// preExistingTargets is every object of the starting state the coalition did
// not create, paired with each permission of its type. These are the objects a
// raise is measured on: owning or using what the coalition itself made is not a
// raise (section 1 of the definitions).
func (e *engine) preExistingTargets() []target {
	var objects []Object
	for _, r := range e.start.list() {
		for _, o := range []Object{r.Resource, r.Subject.Object} {
			if o.ID != WildcardID && !containsObject(e.coalition, o) && !containsObject(objects, o) {
				objects = append(objects, o)
			}
		}
	}
	var out []target
	for _, o := range objects {
		t := e.model.Type(o.Type)
		if t == nil {
			continue
		}
		for _, p := range t.Permissions {
			out = append(out, target{resource: o, name: p.Name})
		}
	}
	return out
}

// steps turns a path of moves into the public witness.
func steps(path []move) []WriteStep {
	out := make([]WriteStep, 0, len(path))
	for _, mv := range path {
		out = append(out, WriteStep{
			Relationship: mv.rel,
			Delete:       mv.del,
			Rewrite:      mv.rewrites != nil,
			Unloop:       mv.unloops,
			Rule:         mv.rule,
			Creation:     mv.creates,
			Writer:       mv.writer,
			Created:      mv.created,
			On:           mv.ons,
		})
	}
	return out
}

// decisiveSig distinguishes the decisive writes of two witnesses of the same
// target, so that a raise reachable by different writes is recorded once per
// write rather than once overall. The writer is part of it: the same tuple
// written for oneself and written for another coalition subject are different
// decisive writes, one a self-write and the other a delegation.
func decisiveSig(mv move) string {
	switch {
	case mv.creates != nil && !mv.writesTuple():
		return "create:" + mv.created.String()
	case mv.del:
		return "del:" + tupleKey(mv.rel) + "@by:" + mv.writer.String()
	case mv.rewrites != nil:
		return "rewrite:" + tupleKey(*mv.rewrites) + "@by:" + mv.writer.String()
	default:
		return "add:" + tupleKey(mv.rel) + "@by:" + mv.writer.String()
	}
}

// allIntended reports whether every write of a path is one a rule marks intended,
// in which case the raise is one the write model allows by design.
func allIntended(path []move) bool {
	for _, mv := range path {
		switch {
		case mv.rule != nil:
			if !mv.rule.Intended {
				return false
			}
		case mv.creates != nil:
			if !mv.creates.Intended {
				return false
			}
		default:
			return false
		}
	}
	return len(path) > 0
}
