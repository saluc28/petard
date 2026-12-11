package zanzibar

import "strings"

// maxContextTries bounds how many contexts contextGiving tries for one caveat.
const maxContextTries = 1024

// contextGiving is a context that fills every parameter of a caveat with a typical value
// of its type and gives the level want, as the product evaluates it. False when none of
// the contexts tried does.
func (e *engine) contextGiving(name string, want Level) (map[string]any, bool) {
	caveat := e.model.Caveat(name)
	if caveat == nil || e.caveats == nil {
		return nil, false
	}
	options := make([][]any, len(caveat.Parameters))
	for i, p := range caveat.Parameters {
		options[i] = typicalValues(p.Type)
		if len(options[i]) == 0 {
			return nil, false
		}
	}
	at := make([]int, len(options))
	for range maxContextTries {
		context := make(map[string]any, len(options))
		for i, p := range caveat.Parameters {
			context[p.Name] = options[i][at[i]]
		}
		if level, err := e.caveats.Evaluate(name, context); err == nil && level == want {
			return context, true
		}
		k := 0
		for ; k < len(at); k++ {
			at[k]++
			if at[k] < len(options[k]) {
				break
			}
			at[k] = 0
		}
		if k == len(at) {
			break
		}
	}
	return nil, false
}

// typicalValues are a few values of a parameter type, the way a context read from a file
// holds them: numbers as JSON numbers, timestamps, durations and addresses as strings,
// bytes as base64 (pkg/caveats/types/basic.go:63-75 at SpiceDB v1.57.1).
func typicalValues(typ string) []any {
	switch {
	case typ == "bool":
		return []any{true, false}
	case typ == "int" || typ == "double":
		return []any{float64(0), float64(1), float64(-1), float64(1000000)}
	case typ == "uint":
		return []any{float64(0), float64(1), float64(1000000)}
	case typ == "string":
		return []any{"", "x"}
	case typ == "bytes":
		return []any{"", "eA=="}
	case typ == "duration":
		return []any{"0s", "876000h"}
	case typ == "timestamp":
		return []any{"1970-01-01T00:00:00Z", "2999-12-31T23:59:59Z"}
	case typ == "ipaddress":
		return []any{"127.0.0.1", "10.0.0.1", "192.168.0.1"}
	case strings.HasPrefix(typ, "list"):
		// An empty list, and a list of one value of the element type, so a membership
		// test the context can make true has a list that holds the value.
		out := []any{[]any{}}
		if inner, ok := strings.CutPrefix(typ, "list<"); ok {
			for _, v := range typicalValues(strings.TrimSuffix(inner, ">")) {
				out = append(out, []any{v})
			}
		}
		return out
	case strings.HasPrefix(typ, "map"):
		return []any{map[string]any{}}
	case typ == "any":
		return []any{true, float64(0), ""}
	}
	return nil
}
