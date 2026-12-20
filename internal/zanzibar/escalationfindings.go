package zanzibar

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// patternID is the registry id of the pattern a decisive-write category belongs
// to. The self-asserted exemption is PTD-ZAN-001 and comes from
// SelfAssertedExemptions rather than the closure, so it has no entry here; a
// category with no id, should one be added without one, emits nothing.
func (c Category) patternID() string {
	switch c {
	case CategoryFailOpenOnAbsence:
		return "PTD-ZAN-002"
	case CategoryGlobalSwitch:
		return "PTD-ZAN-003"
	case CategoryTransitiveGrant:
		return "PTD-ZAN-004"
	case CategoryAssumableIdentity:
		return "PTD-ZAN-005"
	case CategoryDelegationNotNarrowed:
		return "PTD-ZAN-006"
	case CategorySplitGrant:
		return "PTD-ZAN-007"
	case CategoryAttrSelfWrite:
		return "PTD-ZAN-008"
	}
	return ""
}

// escalationFindings are the escalations a coalition can raise over a sample,
// each labelled with the registry id of its decisive-write category. It is
// classifiedEscalations turned into the matches a report prints, and what the real
// subjects of the sample can raise beside them, a fact about the schema told once
// whoever shows it. Some raises only a real subject shows: one who is both a viewer and
// banned deletes the ban, and no account the analysis supposes holds both. They are sorted
// so the same sample prints the same bytes on every run. Run is the one caller.
func escalationFindings(s Sample, wm *WriteModel) ([]Match, Limits) {
	found, limits := classifiedEscalations(s, wm)
	subjects, subjectLimits := subjectEscalations(s, wm, maxSubjectWork)
	limits.Add(subjectLimits)

	seen := make(map[string]bool, len(found))
	out := make([]Match, 0, len(found))
	for _, f := range slices.Concat(found, subjects) {
		if seen[f.key()] {
			continue
		}
		seen[f.key()] = true
		m := escalationMatch(f.patternID, f.esc)
		m.Raise.Witness = witnessOf(f.esc, s.Model)
		if proof, err := proofOf(s, f.esc.Escalation); err != nil {
			m.Raise.NoProof = err.Error()
		} else {
			m.Raise.Proof = proof
		}
		out = append(out, m)
	}

	// The closure visits states in an order a map decides, so the escalations
	// come out shuffled. A report prints the same bytes on every run, so the
	// matches are sorted by id and then by heading before they leave here.
	slices.SortFunc(out, func(a, b Match) int {
		if c := cmp.Compare(a.PatternID, b.PatternID); c != 0 {
			return c
		}
		return cmp.Compare(a.Subject, b.Subject)
	})
	return out, limits
}

// attackerEscalation is one escalation the coalition can raise, paired with the
// attacker whose witness was kept. The findings leave the attacker implicit, a
// heading naming only the object type and the permission; the graph needs it as
// the principal a PTD_CanEscalateTo starts from, so it is carried here and both
// are built from the one list.
type attackerEscalation struct {
	attacker  Object
	esc       ClassifiedEscalation
	patternID string

	// hypothetical is true of an attacker the analysis supposes, as against a subject
	// the relationships name, and position of a state generated from the schema, whose
	// objects nobody names either.
	hypothetical, position bool
}

// key is the identity a finding and the graph both deduplicate on: the
// category, the object type and the permission. The object it was shown on is
// not part of it, the fact being that the schema lets the raise happen at all
// rather than the particular object it turned up on.
func (a attackerEscalation) key() string {
	return a.patternID + "|" + a.esc.Object.Type + "|" + a.esc.Permission
}

// classifiedEscalations are the escalations a coalition can raise over a
// sample, deduplicated by category, object type and permission. The coalition
// is an attacker of every type the schema admits as a subject, run from both
// starting states the definitions name (section 3): the relationships of the
// validation file, and the starting positions generated from the schema. A
// raise reachable from more than one of those is kept once, with the first
// witness and attacker that reached it, so two runs keep the same one.
//
// It needs a write model, since every category rests on a write the model
// allows; with none it returns nothing. The findings and the graph are both
// built from this, so a report and a graph of one sample cannot disagree about
// what the engine found.
func classifiedEscalations(s Sample, wm *WriteModel) ([]attackerEscalation, Limits) {
	return classifiedWithin(s, wm, maxSupposedWork)
}

// classifiedWithin is classifiedEscalations with the work given, for each type of
// attacker, over the states of the sample. It goes to the smallest first, where a raise
// any account can make shows at the least cost. The positions take none of it: they are
// few and small, and what they say holds whatever the sample holds.
func classifiedWithin(s Sample, wm *WriteModel, work int) ([]attackerEscalation, Limits) {
	if s.Model == nil || wm == nil {
		return nil, Limits{}
	}
	var limits Limits
	named := namedObjects(s)
	opts := Options{Now: s.Now, maxStates: maxSearchStates, cut: &limits.SearchesStopped, taken: named}

	// The reach says which permissions a write or a birth under the model could
	// raise; it is read off the model once here and scopes every classification,
	// so a target neither can reach is not weighed, the same saving SafeGates
	// takes. A nil scope, when the model cannot be scoped soundly, weighs every
	// target.
	scope := newReach(s.Model, wm).scopeOf(s.Model, wm)

	seen := map[string]bool{}
	var out []attackerEscalation
	add := func(start []Relationship, attacker Object, position bool, opts Options) {
		classified, err := classifyScoped(s.Model, wm, s.Caveats, start, []Object{attacker}, scope, opts)
		if err != nil {
			// A starting state the caveat environment cannot evaluate yields no
			// finding from that state; another state reaches the same raise.
			return
		}
		for _, c := range classified {
			id := c.Category.patternID()
			if id == "" {
				continue
			}
			ae := attackerEscalation{attacker: attacker, esc: c, patternID: id, hypothetical: true, position: position}
			key := ae.key()
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, ae)
		}
	}

	states, leftOut := weighedStates(s, wm)
	limits.StartsLeftOut = leftOut
	slices.SortStableFunc(states, func(a, b weighedState) int { return cmp.Compare(len(a.tuples), len(b.tuples)) })
	for _, typ := range subjectTypes(s.Model) {
		attacker := freeObject(named, typ, "attacker")
		left := work
		ofStates := opts
		ofStates.work = &left
		// Two states of one shape raise the same permissions of the same types, and
		// a raise is kept once by type, so the second adds nothing.
		shapes := map[string]bool{}
		for _, state := range states {
			if shapes[state.shape] {
				continue
			}
			shapes[state.shape] = true
			if left <= 0 {
				limits.SupposedLeftOut++
				continue
			}
			add(state.tuples, attacker, false, ofStates)
		}
		for _, p := range StartingPositions(s.Model, attacker, opts) {
			add(p.Tuples, attacker, true, opts)
		}
	}
	return out, limits
}

// escalationMatch builds the finding for one classified escalation: the kind of
// the decisive write, who the write model lets make it, and the permission it
// raises, in Raise, and what else is true of it and the witness in the details.
func escalationMatch(id string, c ClassifiedEscalation) Match {
	kind := categoryPhrase(c.Category, c.DecisiveWrite)
	m := Match{
		PatternID: id,
		Verdict:   Finding,
		Subject:   fmt.Sprintf("%s#%s, %s", c.Object.Type, c.Permission, kind),
		Raise: &Raise{
			Cause:      decisiveText(c.DecisiveWrite),
			Kind:       kind,
			Type:       c.Object.Type,
			Permission: c.Permission,
			Before:     c.Before,
			After:      c.After,
		},
	}
	if c.DefeatsExpiry {
		m.Details = append(m.Details, Detail{
			Label: "also",
			Text:  "defeats a time bound: the relation carries an expiration the coalition sets or omits, so a grant meant to lapse does not (stale authority, unbounded delegation)",
		})
	}
	if len(c.Writes) > 1 {
		m.Details = append(m.Details, Detail{
			Label: "also",
			Text:  fmt.Sprintf("a chain of %d writes reaches it, not a single step: authority accumulates across the sequence (the agent delegation-chain risk)", len(c.Writes)),
		})
	}
	m.Details = append(m.Details, witnessDetails(c.Writes)...)
	return m
}

// witnessDetails are the evidence lines of a finding: the writes of the witness
// in order, each the tuple the coalition adds, rewrites or removes, or the object
// it creates, and who the write model lets make it. The summary names the
// decisive write alone; these show the whole path it ends, the setup a
// multi-write escalation needs, so -v answers "how" and the first screen does not
// carry it. They are marked verbose, since a path is read after the claim, not
// before it.
func witnessDetails(writes []WriteStep) []Detail {
	details := make([]Detail, 0, len(writes))
	for i, w := range writes {
		label := ""
		if i == 0 {
			label = "path"
		}
		details = append(details, Detail{Label: label, Text: stepText(w), Verbose: true})
	}
	return details
}

// stepText describes one write of a witness: the tuple it adds, rewrites or
// removes, or the object it creates, and who the write model lets make it. Every
// step of a creation names who may make the creation.
func stepText(w WriteStep) string {
	verb, what, who, via := stepFields(w)
	line := verb + " " + what
	if who == "" {
		return line
	}
	if via != "" {
		who += ", through " + via
	}
	return line + " (" + who + ")"
}

// stepFields reads the parts of a witness step from the write alone: the verb,
// what it writes or creates, who may make it, empty when no gate is given, and
// the endpoint it goes through. The schema position of the relation needs the model,
// so the caller that has one resolves it. The two readers of a witness, the -v
// path lines and petard why, share this so they describe a write the same way.
func stepFields(w WriteStep) (verb, what, who, via string) {
	switch {
	case w.Delete:
		verb, what = "delete", w.Relationship.String()
	case w.Rewrite:
		verb, what = "rewrite", writtenForm(w.Relationship)
	case w.isBirth():
		// A birth writes no tuple of its own, so it is named by the object it
		// brings in.
		verb, what = "create", w.Created.String()
	default:
		verb, what = "write", w.Relationship.String()
	}
	switch {
	case w.Creation != nil:
		// Whoever may make the creation makes its birth and every tuple it writes.
		who, via = creationWho(w.Creation), w.Creation.Via
	case w.Rule != nil && w.Rule.Gate != (Gate{}):
		who, via = gatePhrase(w.Rule.Gate), w.Rule.Via
	}
	return verb, what, who, via
}

// creationWho names who may make a creation: whoever holds the permissions its
// gates ask on the objects it is made in, each named with the type of its
// object, or anyone where they ask none. A creation made in no object is gated
// by its own gate.
func creationWho(c *CreationRule) string {
	if len(c.On) == 0 {
		return gatePhrase(c.Gate)
	}
	var held []string
	for _, on := range c.On {
		if on.Gate.Holds != "" {
			held = append(held, on.Gate.Holds+" on "+on.Type)
		}
	}
	if len(held) == 0 {
		return "anyone"
	}
	return "whoever holds " + strings.Join(held, " and ")
}

// witnessOf resolves the writes of a classified escalation for a report: each
// with the schema position of the relation it writes and the decisive write
// marked. It is the one place a witness becomes the structured steps that
// Raise.Witness carries, so petard why renders exactly the writes the closure
// produced rather than finding them a second way.
func witnessOf(c ClassifiedEscalation, model *Model) []WitnessStep {
	decisive := stepKey(c.DecisiveWrite)
	steps := make([]WitnessStep, 0, len(c.Writes))
	for _, w := range c.Writes {
		verb, what, who, via := stepFields(w)
		step := WitnessStep{
			Verb:     verb,
			Tuple:    what,
			At:       relationPosition(model, w),
			Decisive: stepKey(w) == decisive,
			Who:      who,
		}
		if who != "" {
			step.Via = via
		}
		steps = append(steps, step)
	}
	return steps
}

// relationPosition is where the relation a write targets is declared in the
// schema. It is the zero Position for a creation, which writes no relation, and
// for a relation the model does not declare.
func relationPosition(model *Model, w WriteStep) Position {
	if model == nil || w.Relationship.Relation == "" {
		return Position{}
	}
	t := model.Type(w.Relationship.Resource.Type)
	if t == nil {
		return Position{}
	}
	r := t.Relation(w.Relationship.Relation)
	if r == nil {
		return Position{}
	}
	return r.Position
}

// stepKey identifies a write within a witness so the decisive write can be
// found among the steps: the tuple and who wrote it, a bare creation by the
// object it makes.
func stepKey(w WriteStep) string {
	switch {
	case w.isBirth():
		return "create:" + w.Created.String()
	case w.Delete:
		return "del:" + w.Relationship.String() + "@by:" + w.Writer.String()
	case w.Rewrite:
		return "rewrite:" + w.Relationship.String() + "@by:" + w.Writer.String()
	default:
		return "add:" + w.Relationship.String() + "@by:" + w.Writer.String()
	}
}

// writtenForm writes a tuple with the caveat it carries and the context written with
// it, the form a rewrite puts in place of a tuple:
// document:readme#banned@user:alice with flag_ok {"flag":false}.
func writtenForm(r Relationship) string {
	s := r.String()
	if r.Caveat == nil {
		return s
	}
	s += " with " + r.Caveat.Name
	if len(r.Caveat.Context) > 0 {
		// A context holds only values JSON has, so it always encodes.
		encoded, _ := json.Marshal(r.Caveat.Context)
		s += " " + string(encoded)
	}
	return s
}

// categoryPhrase names the kind of a decisive write in a few words, for the
// heading a report prints the finding under.
func categoryPhrase(c Category, decisive WriteStep) string {
	switch c {
	case CategoryFailOpenOnAbsence:
		switch {
		case decisive.Rewrite:
			return "a deny lifted by a rewrite"
		case decisive.Delete:
			return "a deny lifted by a delete"
		}
		// A tuple added lifts a deny only by linking to an all arrow under the exclusion
		// an object that does not hold its target (classifyStep).
		return "a deny lifted by a link"
	case CategoryGlobalSwitch:
		return "a grant to every subject at once"
	case CategoryTransitiveGrant:
		return "linked to an object the coalition holds a permission on"
	case CategoryAssumableIdentity:
		if decisive.isBirth() {
			// The group is every object of a type, which a wildcard grants to and
			// which the coalition joins by making one (classify).
			return "a grant to every " + decisive.Creation.Creates + " the coalition can create"
		}
		return "a group the coalition can join"
	case CategoryDelegationNotNarrowed:
		return "a grant written for another the writer lacks"
	case CategorySplitGrant:
		return "written in behind a permission the coalition held"
	case CategoryAttrSelfWrite:
		return "written in behind a gate that needs no permission"
	}
	return string(c)
}

// ruleVerb is what a write a rule allows does to its tuple, in a word.
func ruleVerb(w WriteStep) string {
	switch {
	case w.Delete:
		return "delete"
	case w.Rewrite:
		return "rewrite"
	}
	return "write"
}

// decisiveText describes the decisive write: who the write model lets make it,
// what it writes or deletes, and where. A tuple a creation writes is told as the
// creation that writes it, the rule somebody changes to close the raise, and a
// birth as the creation alone.
func decisiveText(dw WriteStep) string {
	relation := dw.Relationship.Resource.Type + "#" + dw.Relationship.Relation
	who, what, via := "a coalition subject", ruleVerb(dw)+" "+relation, ""
	switch {
	case dw.Rule != nil:
		who, via = gatePhrase(dw.Rule.Gate), dw.Rule.Via
	case dw.isBirth():
		who, what, via = creationWho(dw.Creation), "create "+dw.Creation.Creates, dw.Creation.Via
	case dw.Creation != nil:
		who, what, via = creationWho(dw.Creation), "create "+dw.Creation.Creates+" writing "+relation, dw.Creation.Via
	}
	if via != "" {
		via = ", through " + via
	}
	return who + " may " + what + via
}
