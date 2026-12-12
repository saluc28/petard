package zanzibar

// loopTuples are the tuples of a state that lie on a loop of relationships a check can
// walk, by tupleKey. A tuple that names a userset, or sits on a relation an arrow walks,
// takes a check of the object it is on to the object it names, and it lies on a loop when
// that object leads back to the first through such tuples. A loop that holds a check down
// is made of them, and a tuple with any other subject is matched where it stands and
// leads nowhere.
func (e *engine) loopTuples(tuples []Relationship) map[string]bool {
	next := map[Object][]Object{}
	var walked []Relationship
	for _, r := range tuples {
		if r.Subject.ID == WildcardID || (r.Subject.Relation == "" && !e.walked(r.Resource.Type, r.Relation)) {
			continue
		}
		next[r.Resource] = append(next[r.Resource], r.Subject.Object)
		walked = append(walked, r)
	}
	component := stronglyConnected(next)
	on := map[string]bool{}
	for _, r := range walked {
		if component[r.Resource] == component[r.Subject.Object] {
			on[tupleKey(r)] = true
		}
	}
	return on
}

// stronglyConnected gives every node of a graph the number of its strongly connected
// component, from 1, the same number to two nodes exactly when each reaches the other.
// A node that only ends edges is numbered too. It is Tarjan's algorithm, one pass over the
// edges.
func stronglyConnected[N comparable](next map[N][]N) map[N]int {
	index := map[N]int{}
	low := map[N]int{}
	onStack := map[N]bool{}
	component := map[N]int{}
	var stack []N
	visited, components := 0, 0
	var visit func(v N)
	visit = func(v N) {
		visited++
		index[v], low[v] = visited, visited
		stack = append(stack, v)
		onStack[v] = true
		for _, w := range next[v] {
			switch {
			case index[w] == 0:
				visit(w)
				low[v] = min(low[v], low[w])
			case onStack[w]:
				low[v] = min(low[v], index[w])
			}
		}
		if low[v] != index[v] {
			return
		}
		components++
		for {
			w := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			onStack[w] = false
			component[w] = components
			if w == v {
				return
			}
		}
	}
	for v := range next {
		if index[v] == 0 {
			visit(v)
		}
	}
	return component
}
