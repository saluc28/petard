package zanzibar

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Default bounds, measured on the corpus and overridable per run (section 10 of
// the definitions). StartingDepth and CreatedCopies are read by later steps;
// MaxWrites bounds the brute-force search the oracle runs and the search the
// engine falls back to when exactness condition E1 does not hold.
const (
	// DefaultMaxWrites is how many writes the bounded search looks ahead.
	DefaultMaxWrites = 4

	// DefaultStartingDepth is how many times a loop, a relation or permission
	// that reaches itself across objects, is unfolded when a starting position is
	// generated from the schema. A chain that does not loop is unfolded in full
	// whatever this is.
	DefaultStartingDepth = 2

	// DefaultCreatedCopies is how many objects a creation rule is kept at when
	// its exactness condition E2 does not hold.
	DefaultCreatedCopies = 2
)

// Options tune a closure run. The zero value takes the defaults above.
type Options struct {
	// MaxWrites bounds the look-ahead of the bounded search. Zero takes
	// DefaultMaxWrites.
	MaxWrites int

	// CreatedCopies is how many objects a creation rule is kept at when it
	// writes a negative tuple and E2 does not hold. Zero takes
	// DefaultCreatedCopies.
	CreatedCopies int

	// StartingDepth is how many times a loop is unfolded when a starting position
	// is generated from the schema; a chain that does not loop is unfolded in
	// full regardless. Zero takes DefaultStartingDepth.
	StartingDepth int

	// Now is the time expirations are read at. The zero value takes the current
	// time when the run starts.
	Now time.Time

	// maxStates stops the search for witnesses after that many states, and cut
	// counts the searches it stopped. A search over a sample sets them. Zero weighs
	// every state within MaxWrites, which is what the oracle holds the search to.
	maxStates int
	cut       *int

	// work, when set, goes down by the tuples of each state the search weighs, for a
	// caller that gives many searches one limit. It is not safe to share across
	// goroutines; a caller whose searches run in parallel uses budget instead.
	work *int

	// budget is the work a caller whose searches run across goroutines may spend,
	// the proposal pass among them: a search, and each state a bounded walk weighs,
	// go down from it atomically, so the one limit holds over searches running at
	// once.
	budget *workBudget

	// taken are the objects a sample names, whose names nothing the analysis supposes
	// may use.
	taken map[Object]bool

	// fullProposalSearch keeps the scoped proposal search on its plain path, with
	// no monotone saturation of the targets off the mixed cone and no pruning of
	// the moves to that cone. It is the reference an equivalence test holds the
	// scaled path to, so the two can be shown to find the same escalations.
	fullProposalSearch bool
}

// maxSearchStates is how many states one search for witnesses weighs over a sample.
// What it finds before the limit holds, each witness being a sequence of writes that
// raises the permission, and the report says the search stopped.
const maxSearchStates = 20000

func (o Options) maxWrites() int {
	if o.MaxWrites <= 0 {
		return DefaultMaxWrites
	}
	return o.MaxWrites
}

func (o Options) createdCopies() int {
	if o.CreatedCopies <= 0 {
		return DefaultCreatedCopies
	}
	return o.CreatedCopies
}

func (o Options) startingDepth() int {
	if o.StartingDepth <= 0 {
		return DefaultStartingDepth
	}
	return o.StartingDepth
}

func (o Options) now() time.Time {
	if o.Now.IsZero() {
		return time.Now()
	}
	return o.Now
}

// Reach is the result of a closure: the most access the coalition can bring
// about. State is the tuples the coalition can make true, Objects the subjects
// it ends up controlling.
type Reach struct {
	// State is the tuples the coalition can make true. When Exact, it is the
	// fixpoint: the starting state with every write the coalition can make
	// applied. When not Exact, it is the union of the tuples seen across the
	// bounded search, and is informational.
	State []Relationship

	// Objects are the subjects the coalition controls, its own subjects and
	// every object a creation rule let it make.
	Objects []Object

	// Exact is true when exactness conditions E1 and E2 both held, so the
	// reachable states have one greatest element and Holds answers it without a
	// bound or a caveat. Loops are read there as the least fixpoint reads them
	// (engine.boundingModel), so Holds answers at least what the product answers in
	// any state the coalition can reach, and the same unless a check meets a loop
	// the product fails on. The fields below say which condition fell short when it
	// is false.
	Exact bool

	// Bound is how many writes the search looked ahead when a move could lower a
	// permission, zero on the saturation path. Mixed names the relations that
	// broke E1.
	Bound int
	Mixed []MixedRelation

	// CreatedMerged names, by the type they create, the recursive creation rules
	// whose objects were merged to one each. The result is sound but may report
	// a raise only a merged object allows.
	CreatedMerged []string

	// CreatedCopies is how many objects a creation that writes a negative tuple
	// was kept at, zero when none did; the result is then exact up to that many
	// created objects.
	CreatedCopies int

	engine   *engine
	explored []exploredState

	// reading is the model Holds reads the explored states with: the one saturation
	// uses under E1, and the product's own over the states of the bounded search.
	reading *Model
}

// exploredState is one state the search reached, with the coalition it held
// there. Under E1 there is one, the fixpoint; without E1 there is one per state
// the bounded search reached.
type exploredState struct {
	state   *stateSet
	objects []Object
}

// Holds is the most a coalition subject reaches for a permission or relation on
// an object. Under E1 it reads the one greatest state as saturation reached it,
// with loops read as the least fixpoint reads them. Without E1 it is the highest
// over every state the bounded search reached, read as the product reads them, so
// a raise a mix of writes opens is still found, within the bound.
func (r *Reach) Holds(resource Object, name string) (Level, error) {
	best := No
	for _, es := range r.explored {
		checker := NewChecker(r.reading, es.state.list(), r.engine.caveats, r.engine.opts.now())
		level, err := r.engine.coalitionLevel(checker, resource, name, es.objects)
		if err != nil {
			return No, err
		}
		best = or(best, level)
		if best == Yes {
			break
		}
	}
	return best, nil
}

// Closure computes the most access a coalition can bring about from a starting
// state, under a write model.
//
// When exactness condition E1 holds, every write the coalition would make only
// raises a permission: it adds a relation only where the relation occurs
// positively and deletes one only where it occurs negatively. The reachable
// states then have one greatest element, and the closure saturates to it,
// adding and removing every such tuple while any change is still reachable. The
// order of the writes does not change the result. Loops are read there as the
// least fixpoint reads them (engine.boundingModel). SpiceDB fails a check on a
// loop it meets where it waits for every result, so in SpiceDB a write that closes
// such a loop can lower a permission.
//
// When E1 fails, a relation the coalition can write is mixed, so no single
// state dominates. The closure then searches every sequence of up to Bound
// writes and reports the raises found as exact up to that bound, with Mixed
// naming the relations that forced it.
//
// The coalition is its starting subjects together with every object a creation
// rule lets it make. A write is available when the rule's gate holds for one of
// those subjects on the resource and the subject written or removed is one the
// coalition can name. Service gates are never held by the coalition, and a
// relation with no rule is not writable, so the model stays closed: a rule left
// out is a missed write, never an invented one.
func Closure(model *Model, wm *WriteModel, caveats CaveatEvaluator, start []Relationship, coalition []Object, opts Options) (*Reach, error) {
	e := newEngine(model, wm, caveats, start, coalition, opts)

	e1ok, mixed := CheckE1(model, wm)
	e2ok, e2fail := CheckE2(model, wm)
	merged, negative := splitE2(e2fail)

	// Saturation reaches the one greatest element only while every move raises a
	// permission. A mixed relation (E1) or a creation that writes a negative
	// tuple (E2) can lower one, and then no single state dominates.
	if e1ok && !negative {
		state, objects, err := e.saturate()
		if err != nil {
			return nil, err
		}
		return &Reach{
			State:         state.list(),
			Objects:       objects,
			Exact:         e1ok && e2ok,
			CreatedMerged: merged,
			engine:        e,
			explored:      []exploredState{{state: state, objects: objects}},
			reading:       e.boundingModel(),
		}, nil
	}

	bound := e.opts.maxWrites()
	explored, err := e.explore(bound)
	if err != nil {
		return nil, err
	}
	union := e.start.clone()
	var unionObjects []Object
	for _, es := range explored {
		for _, r := range es.state.list() {
			union.add(r)
		}
		for _, o := range es.objects {
			if !containsObject(unionObjects, o) {
				unionObjects = append(unionObjects, o)
			}
		}
	}
	copies := 0
	if negative {
		copies = e.opts.createdCopies()
	}
	return &Reach{
		State:         union.list(),
		Objects:       unionObjects,
		Exact:         false,
		Bound:         bound,
		Mixed:         mixed,
		CreatedMerged: merged,
		CreatedCopies: copies,
		engine:        e,
		explored:      explored,
		reading:       e.model,
	}, nil
}

// splitE2 separates the recursive failures, whose rules are merged, from the
// negative-write failures, which force a bounded search. It returns the merged
// rules by created type and whether any rule writes a negative tuple.
func splitE2(failures []E2Failure) (merged []string, negative bool) {
	for _, f := range failures {
		if f.Reason == "recursive" {
			merged = append(merged, f.Creates)
		} else {
			negative = true
		}
	}
	return merged, negative
}

// saturate applies every available write each round until none changes the
// state, which under E1 is the one greatest element the coalition can reach, with
// loops read as the least fixpoint reads them.
func (e *engine) saturate() (*stateSet, []Object, error) {
	return e.saturateExcluding(nil)
}

// saturateMonotone saturates while never writing or deleting a mixed relation,
// the moves that are not one-way. It reaches the greatest state the coalition
// can bring about using only monotone writes. For a search that can reach no
// mixed relation at all (effectivelyMonotone), that is the greatest state
// outright, so a target not raised there is raised in no reachable state. The
// engine must have no negative creation, the other move that is not one-way,
// which the caller checks.
func (e *engine) saturateMonotone(mixed map[relRef]bool) (*stateSet, []Object, error) {
	return e.saturateExcluding(mixed)
}

// saturateExcluding applies every available write whose relation is not in
// exclude, each round until none changes the state, and returns the fixpoint. A
// nil exclude applies every write, the full saturation E1 reaches; excluding the
// mixed relations leaves the one-way moves alone, which stays confluent and
// terminating. Gates are read as the least fixpoint reads a loop, so a write whose
// gate held before another write closed a loop is still made.
func (e *engine) saturateExcluding(exclude map[relRef]bool) (*stateSet, []Object, error) {
	state := e.start.clone()
	objects := slices.Clone(e.coalition)

	for {
		checker := NewChecker(e.boundingModel(), state.list(), e.caveats, e.opts.now())
		moves, err := e.available(checker, state, objects)
		if err != nil {
			return nil, nil, err
		}
		grew := false
		for _, mv := range moves {
			if exclude[relRef{typ: mv.rel.Resource.Type, name: mv.rel.Relation}] {
				continue
			}
			if applyMove(state, &objects, mv) {
				grew = true
			}
		}
		if !grew {
			break
		}
	}
	return state, objects, nil
}

// explore walks every sequence of up to maxMoves writes and returns each state
// it reaches. It is the bounded search E1's failure falls back to: no single
// state dominates, so the raises are read across all of them, up to the bound.
func (e *engine) explore(maxMoves int) ([]exploredState, error) {
	type node struct {
		state   *stateSet
		objects []Object
		depth   int
	}
	start := node{state: e.start.clone(), objects: slices.Clone(e.coalition)}
	queue := []node{start}
	visited := map[string]bool{signatureOf(start.state, start.objects): true}
	var explored []exploredState

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		explored = append(explored, exploredState{state: cur.state, objects: cur.objects})
		if cur.depth >= maxMoves {
			continue
		}
		checker := NewChecker(e.model, cur.state.list(), e.caveats, e.opts.now())
		moves, err := e.available(checker, cur.state, cur.objects)
		if err != nil {
			return nil, err
		}
		for _, mv := range moves {
			next := node{state: cur.state.clone(), objects: slices.Clone(cur.objects), depth: cur.depth + 1}
			if !applyMove(next.state, &next.objects, mv) {
				continue
			}
			sig := signatureOf(next.state, next.objects)
			if visited[sig] {
				continue
			}
			visited[sig] = true
			queue = append(queue, next)
		}
	}
	return explored, nil
}

// applyMove changes a state by one move and reports whether anything changed.
func applyMove(state *stateSet, objects *[]Object, mv move) bool {
	changed := false
	switch {
	case mv.del:
		changed = state.remove(mv.rel)
	case mv.rewrites != nil:
		changed = state.remove(*mv.rewrites)
		if !mv.never && state.add(mv.rel) {
			changed = true
		}
	case mv.writesTuple():
		changed = state.add(mv.rel)
	}
	if mv.creates != nil && !containsObject(*objects, mv.created) {
		*objects = append(*objects, mv.created)
		changed = true
	}
	return changed
}

// engine holds what a closure and its brute-force oracle both read. The two
// share these primitives, the move set and how a move changes a state, and
// differ only in how they search: the closure saturates, the oracle in
// closure_oracle_test.go walks every sequence of moves. A fault in the search
// shows up as a disagreement; a fault in a primitive is caught against SpiceDB,
// which the checker is held to in spicedb/schema_oracle_test.go.
type engine struct {
	model     *Model
	wm        *WriteModel
	caveats   CaveatEvaluator
	start     *stateSet
	coalition []Object
	opts      Options
	pol       *polarities
	e2modes   []creationMode

	// throughs are, by type, the relations an arrow walks, filled as types are asked.
	throughs map[string]map[string]bool

	// bounding is the model with loops read as the least fixpoint reads them, built
	// the first time boundingModel is asked.
	bounding *Model
}

// boundingModel is the model with loops read as the least fixpoint reads them. A
// check over it answers at least what the product answers in the same state, and
// under E1 its answers only rise as the coalition writes. The product's answers
// can fall: SpiceDB fails a check on a loop it meets where it waits for every
// result, so a write that closes such a loop can lower a permission that a state
// short of that write held. Saturation, and every decision read off the state it
// reaches, use this model, which keeps that state above every reachable one; the
// search for witnesses reads each state as the product does.
func (e *engine) boundingModel() *Model {
	if e.bounding == nil {
		m := *e.model
		m.Walk = Walk{AnswersLoops: true, leastFixpoint: true}
		e.bounding = &m
	}
	return e.bounding
}

// walked reports whether an arrow of a type walks a relation, so a tuple of it can
// carry the permissions of the object it names back to the object it is on.
func (e *engine) walked(typ, relation string) bool {
	if e.throughs == nil {
		e.throughs = map[string]map[string]bool{}
	}
	through, known := e.throughs[typ]
	if !known {
		through = arrowThroughs(e.model, typ)
		e.throughs[typ] = through
	}
	return through[relation]
}

func newEngine(model *Model, wm *WriteModel, caveats CaveatEvaluator, start []Relationship, coalition []Object, opts Options) *engine {
	s := newStateSet()
	for _, r := range start {
		s.add(r)
	}
	pol := analyzePolarities(model, wm)
	modes, _ := e2plan(model, wm, pol, opts.createdCopies())
	return &engine{
		model:     model,
		wm:        wm,
		caveats:   caveats,
		start:     s,
		coalition: slices.Clone(coalition),
		opts:      opts,
		pol:       pol,
		e2modes:   modes,
	}
}

// move is one write the coalition can make: a tuple to add, with the rule that
// allowed it and the subject that made it, or a creation that also brings a new
// object into the coalition.
type move struct {
	rel     Relationship
	rule    *WriteRule
	creates *CreationRule
	created Object
	writer  Subject

	// ons are the objects a creation is made in, by type, whose gates held.
	ons map[string]Object

	// del is true when the move removes rel rather than adding it, the move
	// that lifts a deny by deleting a tuple that occurs negatively.
	del bool

	// rewrites is the tuple the move writes rel in place of, set on a move that lowers
	// a tuple read negatively by writing a weaker form of it there, as a touch does
	// (engine.rewrites). never is true when that form holds for no check, so the state
	// keeps no tuple for it, which a check reads as the product reads the form, but for
	// an all arrow, whose relations are not rewritten (engine.available).
	rewrites *Relationship
	never    bool

	// unloops is true on a delete of a tuple a permission reads only positively, one on a
	// loop of relationships (engine.loopTuples): it takes the loop away, so a check the loop
	// held below what the relationships grant can rise, which is how such a delete raises.
	unloops bool
}

// writesTuple reports whether a move adds a tuple. A pure creation move brings
// an object into the coalition and writes none.
func (m move) writesTuple() bool { return m.rel.Relation != "" && !m.del }

// available is every move the coalition can make in a state, over the objects
// it controls. It is the shared primitive: the closure applies all of them each
// round, the oracle applies them one at a time.
//
// A relation is added only where it occurs positively, and deleted or rewritten in
// a weaker form only where it occurs negatively, the two directions that raise a
// permission; the other direction only lowers one, so it is never a move. A
// relation that occurs in both, which E1 rules out of an exact run, offers both, and
// so does one an all arrow walks, on either side of an exclusion: a tuple added there
// or deleted can turn the arrow either way.
//
// A loop is where that rule bends. A product can answer a check that meets a loop of
// relationships below what they grant (Model.Walk): SpiceDB fails it, and OpenFGA denies
// an exclusion whose subtracted side meets one. So deleting a tuple of the loop, read
// only positively, can raise that check. Where the checker reads loops as the least
// fixpoint does, the reading saturation uses, a loop holds nothing down and such a delete
// only lowers, so it is a move only where the checker reads loops as the product does.
func (e *engine) available(checker *Checker, state *stateSet, objects []Object) ([]move, error) {
	var moves []move
	domain := e.domain(state, objects)
	tuples := state.list()
	written := make(map[string]bool, len(tuples))
	for _, r := range tuples {
		written[tupleIdentity(r)] = true
	}
	var loops map[string]bool

	for _, rule := range e.wm.Writes {
		relation := e.relation(rule.Resource, rule.Relation)
		if relation == nil {
			continue
		}
		occ := e.pol.at(relKey{Type: rule.Resource, Relation: rule.Relation})
		canAdd := writes(rule.Operations) && (occ.pos || occ.mixedAll)
		canDelete := deletes(rule.Operations) && (occ.neg || occ.mixedAll)
		canUnloop := deletes(rule.Operations) && !canDelete && occ.pos && !checker.model.Walk.leastFixpoint
		// A rewrite leaves the tuple where it was in a weaker form, and an all arrow walks it
		// still, with its caveat (internal/graph/check.go:914-938 at SpiceDB v1.57.1), where
		// the search keeps no tuple for a form that never holds. So a relation an all arrow
		// walks is not rewritten: the search would read the arrow over fewer tuples.
		canRewrite := e.touches(rule.Operations) && occ.neg && !occ.mixedAll
		if !canAdd && !canDelete && !canUnloop && !canRewrite {
			continue
		}
		for _, resource := range domain[rule.Resource] {
			// A resource gate is decided once for the resource. A subject gate is
			// decided per subject below, on the object each subject names, so the
			// resource-level check does not apply and the write proceeds to it.
			if !rule.Gate.onSubject() {
				held, err := e.gateHolds(checker, rule.Gate, resource, objects)
				if err != nil {
					return nil, err
				}
				if !held {
					continue
				}
			}
			if canAdd {
				for _, writer := range objects {
					subjects, err := e.subjects(checker, rule, relation, resource, writer, objects, domain)
					if err != nil {
						return nil, err
					}
					for _, named := range subjects {
						gated, err := e.subjectGateHolds(checker, rule.Gate, named.subject, objects)
						if err != nil {
							return nil, err
						}
						if !gated {
							continue
						}
						rel := Relationship{Resource: resource, Relation: rule.Relation, Subject: named.subject, Caveat: named.caveat}
						if state.has(rel) || (written[tupleIdentity(rel)] && !e.replaces(rule.Operations)) {
							continue
						}
						moves = append(moves, move{rel: rel, rule: rule, writer: Subject{Object: writer}})
					}
				}
			}
			if canDelete || canUnloop {
				if canUnloop && loops == nil {
					loops = e.loopTuples(tuples)
				}
				for _, rel := range tuples {
					if rel.Resource != resource || rel.Relation != rule.Relation || (canUnloop && !loops[tupleKey(rel)]) {
						continue
					}
					gated, err := e.subjectGateHolds(checker, rule.Gate, rel.Subject, objects)
					if err != nil {
						return nil, err
					}
					if !gated {
						continue
					}
					allowed, err := e.mayDelete(checker, rule.Subject, rel, objects)
					if err != nil {
						return nil, err
					}
					if allowed {
						moves = append(moves, move{rel: rel, rule: rule, del: true, unloops: canUnloop})
					}
				}
			}
			if canRewrite {
				rewrites, err := e.rewrites(checker, rule, relation, resource, tuples, objects)
				if err != nil {
					return nil, err
				}
				moves = append(moves, rewrites...)
			}
		}
	}

	creationMoves, err := e.creations(checker, state, objects, domain)
	if err != nil {
		return nil, err
	}
	return append(moves, creationMoves...), nil
}

// lowerMatters says whether lowering a tuple, by deleting it or writing a weaker form in its
// place, can matter to the coalition: a tuple that names it or a wildcard, a userset,
// which may hold it, or an object across a relation an arrow walks, whose permissions
// the tuple carries. A tuple that names any other object denies that object alone, so
// lowering it raises nothing for the coalition.
func (e *engine) lowerMatters(rel Relationship, objects []Object) bool {
	s := rel.Subject
	return s.ID == WildcardID || containsObject(objects, s.Object) || s.Relation != "" || e.walked(rel.Resource.Type, rel.Relation)
}

// mayDelete says whether a rule lets the coalition delete a tuple: the rule has to allow
// the tuple's subject, and deleting it has to be able to matter (engine.lowerMatters).
func (e *engine) mayDelete(checker *Checker, spec SubjectSpec, rel Relationship, objects []Object) (bool, error) {
	s := rel.Subject
	if !e.lowerMatters(rel, objects) {
		return false, nil
	}
	switch {
	case spec.Any:
		return true, nil
	case spec.Self:
		return s.Relation == "" && containsObject(objects, s.Object), nil
	case spec.Holds != "":
		if s.Relation != "" || s.ID == WildcardID {
			return false, nil
		}
		return subjectHolds(checker, rel.Resource, spec.Holds, s)
	case len(spec.Types) > 0:
		return slices.Contains(spec.Types, subjectForm(s)), nil
	}
	return false, nil
}

// subjectForm names a stored subject the way a write rule names an allowed one:
// user, team#member or user:*.
func subjectForm(s Subject) string {
	switch {
	case s.ID == WildcardID:
		return s.Type + ":*"
	case s.Relation != "":
		return s.Type + "#" + s.Relation
	default:
		return s.Type
	}
}

// creations is every creation move the coalition can make: one object per
// creation rule and per choice of its On objects, with the tuples the rule
// writes. One object per such choice is the exact materialization while
// exactness condition E2 holds. A recursive rule is merged to one object per
// rule, and a rule that writes a negative tuple is kept at k objects per choice,
// the two fallbacks E2 names.
func (e *engine) creations(checker *Checker, state *stateSet, objects []Object, domain map[string][]Object) ([]move, error) {
	var moves []move
	for i, rule := range e.wm.Creates {
		mode := e.e2modes[i]
		combos, err := e.onCombos(checker, rule, objects, domain)
		if err != nil {
			return nil, err
		}
		for _, combo := range combos {
			for n := range mode.copies {
				created := freeObject(e.opts.taken, rule.Creates, createdID(i, combo.sig, n, mode.merged))
				added := !containsObject(objects, created)
				if added {
					// The creation itself brings the object into the coalition.
					moves = append(moves, move{creates: rule, created: created, ons: combo.ons})
				}
				// The tuples the rule writes are moves of their own, so a rule
				// with several writes adds each. They are offered even when the
				// object is already in the coalition, since a merged object
				// gathers the writes of every choice that folds into it.
				for _, w := range rule.Writes {
					rel, ok := e.fillCreationWrite(w, created, combo.ons)
					if !ok || state.has(rel) {
						continue
					}
					moves = append(moves, move{rel: rel, creates: rule, created: created, ons: combo.ons})
				}
			}
		}
	}
	return moves, nil
}

// onCombo is one choice of the objects a creation is made in, with a signature
// that names the created object so that two choices make two objects.
type onCombo struct {
	ons map[string]Object
	sig string
}

// onCombos is every choice of On objects a creation can be made on: for each On
// type, the objects of that type the creation's gate holds on, combined across
// the On types. A rule with no On has one choice when its gate is anyone, and
// none otherwise. A gate that holds a permission needs an On object to hold on,
// so a rule with no On and such a gate makes nothing.
func (e *engine) onCombos(checker *Checker, rule *CreationRule, objects []Object, domain map[string][]Object) ([]onCombo, error) {
	if len(rule.On) == 0 {
		if rule.Gate.Anyone {
			return []onCombo{{}}, nil
		}
		return nil, nil
	}
	combos := []onCombo{{ons: map[string]Object{}}}
	for _, on := range rule.On {
		var candidates []Object
		for _, candidate := range domain[on.Type] {
			held, err := e.gateHolds(checker, on.Gate, candidate, objects)
			if err != nil {
				return nil, err
			}
			if held {
				candidates = append(candidates, candidate)
			}
		}
		if len(candidates) == 0 {
			return nil, nil
		}
		var next []onCombo
		for _, combo := range combos {
			for _, candidate := range candidates {
				ons := maps.Clone(combo.ons)
				ons[on.Type] = candidate
				next = append(next, onCombo{ons: ons, sig: joinSig(combo.sig, candidate)})
			}
		}
		combos = next
	}
	return combos, nil
}

// creator is the coalition subject that makes every creation, the first of the
// coalition, and false for a coalition with none.
func (e *engine) creator() (Object, bool) {
	if len(e.coalition) == 0 {
		return Object{}, false
	}
	return e.coalition[0], true
}

// fillCreationWrite turns a creation write into a tuple, its placeholders filled
// with the created object, the creator and the On objects. The creator is the
// coalition, written as its first subject.
func (e *engine) fillCreationWrite(w CreationWrite, created Object, ons map[string]Object) (Relationship, bool) {
	resource, ok := e.fillObject(w.Resource, created, ons)
	if !ok {
		return Relationship{}, false
	}
	subject, ok := e.fillSubject(w.Subject, created, ons)
	if !ok {
		return Relationship{}, false
	}
	return Relationship{Resource: resource, Relation: w.Relation, Subject: subject}, true
}

func (e *engine) fillObject(ref string, created Object, ons map[string]Object) (Object, bool) {
	switch ref {
	case CreatedPlaceholder:
		return created, true
	case CreatorPlaceholder:
		return e.creator()
	}
	if on, ok := ons[ref]; ok {
		return on, true
	}
	return Object{}, false
}

func (e *engine) fillSubject(ref string, created Object, ons map[string]Object) (Subject, bool) {
	obj, ok := e.fillObject(ref, created, ons)
	if !ok {
		return Subject{}, false
	}
	return Subject{Object: obj}, true
}

// gateHolds says whether a gate holds for the coalition on a resource. A service
// gate never holds, since no end user drives a service. A held gate holds when
// a coalition subject reaches the permission at all, Conditional included: the
// coalition may be able to satisfy the caveat, and reading a conditional gate as
// closed would miss a raise (section 5.4, precision only).
func (e *engine) gateHolds(checker *Checker, gate Gate, resource Object, objects []Object) (bool, error) {
	if gate.Service != "" {
		return false, nil
	}
	if gate.Anyone {
		return true, nil
	}
	if gate.onSubject() {
		// A subject gate is held on the object a subject names, which this call
		// does not carry: it is decided in subjectGateHolds, per subject. Reaching
		// here means a caller routed a subject gate to the resource check, so hold
		// nothing rather than invent a reach, and leave the miss to a test.
		return false, nil
	}
	level, err := e.coalitionLevel(checker, resource, gate.Holds, objects)
	if err != nil {
		return false, err
	}
	return level >= Conditional, nil
}

// subjectGateHolds narrows a write to the subjects the coalition may write when
// the rule's gate is held on the object the subject names rather than on the
// resource: granting a group a permission is authorized by the right to edit
// that group, the object the tuple's subject names, not by a permission on the
// resource. For any other gate it holds, since the resource-level check has
// already decided it. A subject that names no object, a wildcard, can hold no
// permission, so it never passes.
func (e *engine) subjectGateHolds(checker *Checker, gate Gate, subject Subject, objects []Object) (bool, error) {
	if !gate.onSubject() {
		return true, nil
	}
	if subject.ID == WildcardID {
		return false, nil
	}
	// A rule can name subjects of several types, and the permission may be one only
	// some of them declare: a team that can be managed beside a user that cannot. On
	// an object whose type does not declare it nobody holds it, so the gate does not
	// let the rule name that subject; asking would fail the check and the search.
	if t := e.model.Type(subject.Type); t == nil || !t.Declares(gate.HoldsOnSubject) {
		return false, nil
	}
	level, err := e.coalitionLevel(checker, subject.Object, gate.HoldsOnSubject, objects)
	if err != nil {
		return false, err
	}
	return level >= Conditional, nil
}

// coalitionLevel is the highest level any coalition subject reaches for a name
// on a resource, over the objects the coalition controls at the time. A check
// that names what the model does not declare is an error the caller sees; a
// wildcard subject is never asked, since the coalition holds access through its
// own subjects.
func (e *engine) coalitionLevel(checker *Checker, resource Object, name string, objects []Object) (Level, error) {
	best := No
	for _, o := range objects {
		if o.ID == WildcardID {
			continue
		}
		result, err := checker.Check(resource, name, Subject{Object: o}, nil)
		if err != nil {
			return No, err
		}
		best = or(best, result.Level)
		if best == Yes {
			break
		}
	}
	return best, nil
}

// writtenSubject is a subject a write names, and the caveat the tuple carries, nil when
// the grant holds whatever the check brings.
type writtenSubject struct {
	subject Subject
	caveat  *CaveatUse
}

// subjects is every subject a rule lets writer name on a tuple of relation on resource.
// A subject is one of the coalition's objects, or one of the state's where the tuple
// can carry something back to the coalition: a userset, which grants whoever is in it,
// or an object across a relation an arrow walks, which carries the permissions that
// object grants. A tuple naming any other object grants that object alone, so writing
// it raises nothing for the coalition.
func (e *engine) subjects(checker *Checker, rule *WriteRule, relation *Relation, resource, writer Object, objects []Object, domain map[string][]Object) ([]writtenSubject, error) {
	var out []writtenSubject
	add := func(subject Subject, allowed Allowed) {
		caveat := e.writtenCaveat(rule, allowed)
		for i := range out {
			if out[i].subject == subject {
				// Of two forms of one subject, the write takes the one that holds.
				if caveat == nil {
					out[i].caveat = nil
				}
				return
			}
		}
		out = append(out, writtenSubject{subject: subject, caveat: caveat})
	}
	for _, allowed := range relation.Allowed {
		// A wildcard is a separate axis from the subject list: the dedicated
		// wildcard flag allows it, not naming its type among the subjects.
		if allowed.Wildcard {
			if rule.Wildcard {
				add(Subject{Object: Object{Type: allowed.Type, ID: WildcardID}}, allowed)
			}
			continue
		}
		if !subjectAllowed(rule.Subject, allowed, writer) {
			continue
		}
		// subjectAllowed has already held a self subject to the writer's own type,
		// so the writer is a subject of this form.
		if rule.Subject.Self {
			add(Subject{Object: writer}, allowed)
			continue
		}
		candidates := objects
		if allowed.Relation != "" || e.walked(resource.Type, relation.Name) {
			// The domain holds the coalition's objects as well as the state's.
			candidates = domain[allowed.Type]
		}
		for _, o := range candidates {
			if o.Type != allowed.Type {
				continue
			}
			subject := Subject{Object: o, Relation: allowed.Relation}
			if rule.Subject.Holds != "" {
				held, err := subjectHolds(checker, resource, rule.Subject.Holds, subject)
				if err != nil {
					return nil, err
				}
				if !held {
					continue
				}
			}
			add(subject, allowed)
		}
	}
	return out, nil
}

// writtenCaveat is the caveat a write of an allowed form carries. A form the schema
// admits without one, or one whose every parameter the writer fills, which is the
// default for a caveat the rule leaves out, grants whatever the check brings: the writer
// fixes the values. A parameter the application fills comes with the check, so the grant
// waits on it, and the tuple carries the caveat with no context for the check to decide.
func (e *engine) writtenCaveat(rule *WriteRule, allowed Allowed) *CaveatUse {
	if allowed.Caveat == "" {
		return nil
	}
	caveat := e.model.Caveat(allowed.Caveat)
	if caveat == nil {
		return nil
	}
	write := CaveatWrite{Name: allowed.Caveat}
	for _, declared := range rule.Caveats {
		if declared.Name == allowed.Caveat {
			write = declared
		}
	}
	for _, p := range caveat.Parameters {
		if write.Filler(p.Name) == FillerApplication {
			return &CaveatUse{Name: allowed.Caveat}
		}
	}
	return nil
}

// subjectHolds reports whether a subject holds a permission on a resource, the way a
// gate is read: a grant that waits on a condition the coalition can meet counts.
func subjectHolds(checker *Checker, resource Object, permission string, subject Subject) (bool, error) {
	result, err := checker.Check(resource, permission, subject, nil)
	if err != nil {
		return false, err
	}
	return result.Level >= Conditional, nil
}

// subjectAllowed filters an allowed subject form against what the rule lets the
// writer write. Self is the writer, and a holds constraint is an object that holds
// the permission, so neither names a userset or a wildcard.
func subjectAllowed(spec SubjectSpec, allowed Allowed, writer Object) bool {
	switch {
	case spec.Any:
		return true
	case spec.Self:
		return allowed.Relation == "" && !allowed.Wildcard && allowed.Type == writer.Type
	case spec.Holds != "":
		return allowed.Relation == "" && !allowed.Wildcard
	case len(spec.Types) > 0:
		return slices.Contains(spec.Types, allowedName(allowed))
	}
	return false
}

func allowedName(a Allowed) string {
	if a.Wildcard {
		return a.Type + ":*"
	}
	if a.Relation != "" {
		return a.Type + "#" + a.Relation
	}
	return a.Type
}

// domain is every object the coalition may write on or name, by type: the
// objects of the state and the objects the coalition controls, which already
// hold every object a creation rule has made, since a creation puts its object
// into the coalition. Wildcards are subjects, not objects, so they are not
// here.
func (e *engine) domain(state *stateSet, objects []Object) map[string][]Object {
	byType := map[string][]Object{}
	add := func(o Object) {
		if o.ID == WildcardID {
			return
		}
		if !slices.Contains(byType[o.Type], o) {
			byType[o.Type] = append(byType[o.Type], o)
		}
	}
	for _, r := range state.list() {
		add(r.Resource)
		add(r.Subject.Object)
	}
	for _, o := range objects {
		add(o)
	}
	return byType
}

func (e *engine) relation(typeName, relation string) *Relation {
	t := e.model.Type(typeName)
	if t == nil {
		return nil
	}
	return t.Relation(relation)
}

// writes reports whether a set of operations adds a tuple, create or touch.
func writes(ops []Operation) bool {
	return slices.Contains(ops, Create) || slices.Contains(ops, Touch)
}

// replaces says whether a rule can put a tuple where one of the same resource,
// relation and subject is there already, a caveat on it or not. A create cannot: the
// product refuses it whatever the caveat (internal/datastore/memdb/readwrite.go:66-93
// at SpiceDB v1.57.1, pkg/storage/memory/memory.go:465-477 at OpenFGA v1.23.0), so it
// cannot lift a conditional tuple to an unconditional one. A delete makes room, and a
// touch writes over the tuple where the product has one (engine.touches).
func (e *engine) replaces(ops []Operation) bool {
	return slices.Contains(ops, Delete) || e.touches(ops)
}

// touches says whether a rule writes with a touch that puts its tuple in place of the
// one there, which a product with no such write (Model.NoTouch) takes as a create.
func (e *engine) touches(ops []Operation) bool {
	return slices.Contains(ops, Touch) && !e.model.NoTouch
}

// rewrites are the moves that lower a tuple read negatively by writing a weaker form of
// it in its place, which a touch does where the product has one (engine.touches). A ban
// written again with a caveat whose parameters its writer fills, and a context that
// makes the caveat false, denies nothing; one written with a caveat a parameter of which
// the application fills denies only when the check brings what makes it true. A form
// with an expiration is left out: whether the product takes an expiration already past
// is not settled here.
func (e *engine) rewrites(checker *Checker, rule *WriteRule, relation *Relation, resource Object, tuples []Relationship, objects []Object) ([]move, error) {
	var moves []move
	for _, rel := range tuples {
		if rel.Resource != resource || rel.Relation != rule.Relation || !e.lowerMatters(rel, objects) {
			continue
		}
		gated, err := e.subjectGateHolds(checker, rule.Gate, rel.Subject, objects)
		if err != nil {
			return nil, err
		}
		if !gated {
			continue
		}
		mv, ok, err := e.weakerForm(checker, rule, relation, rel, objects)
		if err != nil {
			return nil, err
		}
		if ok {
			moves = append(moves, mv)
		}
	}
	return moves, nil
}

// weakerForm is the move that writes, in place of a tuple, the weakest form of it a rule
// lets a coalition writer write, when that form is weaker than the tuple. A form whose
// caveat the writer fills, with a context that makes it false, holds for no check, the
// weakest of all, and is of use only against a tuple that holds for some. A form whose
// caveat the application fills holds only when the check makes it true, which is weaker
// than a tuple that holds for every check (engine.heldAlone).
func (e *engine) weakerForm(checker *Checker, rule *WriteRule, relation *Relation, rel Relationship, objects []Object) (move, bool, error) {
	held := e.heldAlone(rel)
	if held == No {
		return move{}, false, nil
	}
	var conditional *move
	for _, a := range relation.Allowed {
		if a.Caveat == "" || a.Expiration || !admits(a, rel.Subject) {
			continue
		}
		writer, ok, err := e.mayWrite(checker, rule, a, rel, objects)
		if err != nil {
			return move{}, false, err
		}
		if !ok {
			continue
		}
		written := Relationship{Resource: rel.Resource, Relation: rel.Relation, Subject: rel.Subject}
		if e.writtenCaveat(rule, a) == nil {
			// The writer fills every parameter, so it can fill them false.
			context, found := e.contextGiving(a.Caveat, No)
			if !found {
				continue
			}
			written.Caveat = &CaveatUse{Name: a.Caveat, Context: context}
			return move{rel: written, rule: rule, writer: Subject{Object: writer}, rewrites: &rel, never: true}, true, nil
		}
		if conditional == nil && held == Yes {
			written.Caveat = &CaveatUse{Name: a.Caveat}
			// A form the same as the tuple, caveat and context alike, changes nothing.
			if tupleKey(written) != tupleKey(rel) {
				conditional = &move{rel: written, rule: rule, writer: Subject{Object: writer}, rewrites: &rel}
			}
		}
	}
	if conditional != nil {
		return *conditional, true, nil
	}
	return move{}, false, nil
}

// mayWrite is a coalition writer a rule lets write the subject of a tuple in an allowed
// form, the way engine.subjects lets a write through, and false when there is none.
func (e *engine) mayWrite(checker *Checker, rule *WriteRule, a Allowed, rel Relationship, objects []Object) (Object, bool, error) {
	s := rel.Subject
	if a.Wildcard {
		if !rule.Wildcard || len(objects) == 0 {
			return Object{}, false, nil
		}
		return objects[0], true, nil
	}
	for _, writer := range objects {
		if !subjectAllowed(rule.Subject, a, writer) || (rule.Subject.Self && s != Subject{Object: writer}) {
			continue
		}
		if rule.Subject.Holds != "" {
			// Whether the subject holds the permission does not depend on the writer.
			held, err := subjectHolds(checker, rel.Resource, rule.Subject.Holds, s)
			if err != nil || !held {
				return Object{}, false, err
			}
		}
		return writer, true, nil
	}
	return Object{}, false, nil
}

// heldAlone is the level a tuple holds at before a check brings anything: no once it has
// expired or its own context makes its caveat false, yes with no caveat or with one its
// own context makes true, since the context written on a relationship wins over the
// check's (internal/caveats/run.go:223-230 at SpiceDB v1.57.1), and conditional
// otherwise. A caveat that cannot be evaluated is conditional, known neither way.
func (e *engine) heldAlone(r Relationship) Level {
	if r.Expires != nil && !r.Expires.After(e.opts.now()) {
		return No
	}
	if r.Caveat == nil {
		return Yes
	}
	if e.caveats == nil {
		return Conditional
	}
	level, err := e.caveats.Evaluate(r.Caveat.Name, r.Caveat.Context)
	if err != nil {
		return Conditional
	}
	return level
}

// admits says whether an allowed form is the form of a subject: its type, the relation
// of a userset, and whether it is a wildcard.
func admits(a Allowed, s Subject) bool {
	return a.Type == s.Type && a.Relation == s.Relation && a.Wildcard == (s.ID == WildcardID)
}

func containsObject(objects []Object, o Object) bool { return slices.Contains(objects, o) }

// createdID is the identifier of an object a creation rule makes. A merged
// rule has one object whatever the choice, so the signature and copy are left
// off; otherwise the choice of On objects and the copy number keep two objects
// of the same rule apart.
func createdID(ruleIndex int, comboSig string, copy int, merged bool) string {
	if merged {
		return fmt.Sprintf("created-%d", ruleIndex)
	}
	id := fmt.Sprintf("created-%d", ruleIndex)
	if comboSig != "" {
		id += "-" + comboSig
	}
	if copy > 0 {
		id += fmt.Sprintf("-copy%d", copy)
	}
	return id
}

// joinSig extends a choice signature with one more object, its colon turned to
// a dash so the signature stays a plain identifier.
func joinSig(sig string, o Object) string {
	part := o.Type + "-" + o.ID
	if sig == "" {
		return part
	}
	return sig + "_" + part
}

// stateSet is a set of relationships with a stable order, keyed so that the
// same tuple is not held twice.
type stateSet struct {
	order []Relationship
	keys  map[string]bool
}

func newStateSet() *stateSet {
	return &stateSet{keys: map[string]bool{}}
}

// add puts a relationship in the set and reports whether it was new.
func (s *stateSet) add(r Relationship) bool {
	key := tupleKey(r)
	if s.keys[key] {
		return false
	}
	s.keys[key] = true
	s.order = append(s.order, r)
	return true
}

func (s *stateSet) has(r Relationship) bool { return s.keys[tupleKey(r)] }

// remove takes a relationship out of the set and reports whether it was there.
func (s *stateSet) remove(r Relationship) bool {
	key := tupleKey(r)
	if !s.keys[key] {
		return false
	}
	delete(s.keys, key)
	s.order = slices.DeleteFunc(s.order, func(x Relationship) bool { return tupleKey(x) == key })
	return true
}

func (s *stateSet) list() []Relationship { return slices.Clone(s.order) }

func (s *stateSet) clone() *stateSet {
	c := &stateSet{order: slices.Clone(s.order), keys: make(map[string]bool, len(s.keys))}
	for k, v := range s.keys {
		c.keys[k] = v
	}
	return c
}

// tupleKey identifies a tuple for the set: its resource, relation and subject, the caveat
// it carries and the context written with it, and whether it expires. Two forms that
// differ in their context alone stand apart, since a check answers them apart: the
// context written on a tuple wins over the check's (internal/caveats/run.go:223-230 at
// SpiceDB v1.57.1), so a tuple whose context makes its caveat false holds for no check,
// and the same tuple with no context waits on the check.
func tupleKey(r Relationship) string {
	key := tupleIdentity(r)
	if r.Caveat != nil {
		key += "[" + r.Caveat.Name
		if r.Caveat.Context != nil {
			// A context holds only values JSON has, so it always encodes.
			context, _ := json.Marshal(r.Caveat.Context)
			key += ":" + string(context)
		}
		key += "]"
	}
	if r.Expires != nil {
		key += "!exp"
	}
	return key
}

// tupleIdentity is what makes a tuple the same tuple to the product: its resource,
// relation and subject, whatever it carries.
func tupleIdentity(r Relationship) string {
	return r.Resource.String() + "#" + r.Relation + "@" + r.Subject.String()
}

// signatureOf identifies a state and a coalition, so that two sequences of
// writes that reach the same place are explored once. It sorts both, since the
// set is what matters and not the order writes happened to arrive in.
func signatureOf(state *stateSet, objects []Object) string {
	keys := make([]string, 0, len(state.order))
	for _, r := range state.order {
		keys = append(keys, tupleKey(r))
	}
	slices.Sort(keys)
	names := make([]string, 0, len(objects))
	for _, o := range objects {
		names = append(names, o.String())
	}
	slices.Sort(names)
	return strings.Join(keys, ",") + "|" + strings.Join(names, ",")
}
