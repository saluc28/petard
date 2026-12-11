package spicedb

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	yaml "go.yaml.in/yaml/v3"

	"github.com/saluc28/petard/internal/zanzibar"
	"github.com/saluc28/petard/internal/zanzibar/zanzibartest"
)

// zedEnv names the zed binary the oracle runs, and corpusEnv a directory of
// validation files to hold against it besides testdata, such as the
// integration test configs of SpiceDB:
//
//	PETARD_ZED=zed PETARD_ZANZIBAR_CORPUS="$(go list -m -f '{{.Dir}}' github.com/authzed/spicedb)/internal/services/integrationtesting/testconfigs" go test ./internal/zanzibar/spicedb -run TestOracle
const (
	zedEnv    = "PETARD_ZED"
	corpusEnv = "PETARD_ZANZIBAR_CORPUS"
)

// zedBehind names validation files whose answers zed gets wrong because the
// SpiceDB it bundles predates a fix the SpiceDB petard compiles in has. petard
// matches the current SpiceDB, held to the file's own assertions by
// TestAssertions, so these are left out of the zed comparison.
var zedBehind = map[string]string{
	"expirationwithnonterminalsibling.yaml": "zed 1.2.1 bundles a SpiceDB predating the expiration and non-terminal-sibling fix, so it answers the expired grant as held; petard matches SpiceDB v1.57.1",
}

// raceAttempts is how many times a check SpiceDB answers in a race is asked before
// the depth limit it keeps reaching counts as its answer.
const raceAttempts = 5

// The engine against SpiceDB itself. For every validation file, those of
// testdata, the SpiceDB fixture the demo carries and the corpus, every check
// the file's objects allow is answered by the engine and written as an
// assertion, and zed validate says whether SpiceDB gives the same answers. The
// subjects are the objects and the usersets the schema allows, and each check
// is asked with no context and with every context the file's own assertions
// supply. A check that cut a loop without granting is left out: SpiceDB fails
// it at its depth limit rather than answering.
//
// A check the engine answers yes past a loop it cut is asked on its own.
// SpiceDB answers it in a race: a union where one result is enough runs its
// ways concurrently and answers with the first grant or the first error that
// comes back (internal/graph/check.go:1106-1118 and :1270-1288 at v1.57.1), so
// the way that grants races the way round the loop. The grant nearly always
// comes first, and on a busy machine the loop now and then reaches the depth
// limit before it. Such a check holds when zed answers it true in one of
// raceAttempts runs; an answer of false, or the depth limit in every run, is a
// disagreement.
func TestOracle(t *testing.T) {
	zed := os.Getenv(zedEnv)
	if zed == "" {
		t.Skipf("%s is not set: the oracle needs the zed binary", zedEnv)
	}

	paths, err := filepath.Glob(filepath.Join("testdata", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	paths = append(paths, fixtureValidation, agentSwarmValidation)
	if corpus := os.Getenv(corpusEnv); corpus != "" {
		more, err := filepath.Glob(filepath.Join(corpus, "*.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if len(more) == 0 {
			// A corpus that resolved to the wrong directory would otherwise
			// pass on testdata alone and look like a run over it.
			t.Fatalf("%s=%s holds no validation file", corpusEnv, corpus)
		}
		paths = append(paths, more...)
	}

	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			if reason := zedBehind[filepath.Base(path)]; reason != "" {
				t.Skip("left out: " + reason)
			}
			o := oracleFile(t, path)
			out, err := exec.Command(zed, "validate", o.file).CombinedOutput()
			if err != nil {
				t.Fatalf("zed validate disagrees on %d checks of %s: %v\n%s", o.count, path, err, tail(out))
			}
			for _, r := range o.racing {
				if err := grantsInARace(zed, r); err != nil {
					t.Errorf("%s: %v", path, err)
				}
			}
			t.Logf("SpiceDB agrees on %d checks and on %d it answers in a race; %d left out for a loop", o.count, len(o.racing), o.skipped)
		})
	}
}

// oracle is what oracleFile writes for a validation file, in a directory
// removed when the test ends.
type oracle struct {
	// file asserts the engine's answer to every check SpiceDB answers the
	// same way each time, and count is how many checks that is.
	file  string
	count int

	// racing are the checks the engine answers yes past a loop it cut, each
	// with a file of its own, and skipped is how many checks are left out
	// because they cut a loop without granting.
	racing  []race
	skipped int
}

// race is a check SpiceDB answers in a race, and the file that asserts it
// true on its own.
type race struct {
	check, file string
}

// grantsInARace runs zed on the file of a check SpiceDB answers in a race, up
// to raceAttempts times, and says why the check does not hold: zed answered it
// false or failed it another way, or reached the depth limit in every run.
func grantsInARace(zed string, r race) error {
	var out []byte
	for range raceAttempts {
		var err error
		out, err = exec.Command(zed, "validate", r.file).CombinedOutput()
		if err == nil {
			return nil
		}
		if !strings.Contains(string(out), "max depth exceeded") {
			return fmt.Errorf("the engine answers %s true and zed does not: %w\n%s", r.check, err, tail(out))
		}
	}
	return fmt.Errorf("the engine answers %s true and zed reached the depth limit in each of %d runs\n%s", r.check, raceAttempts, tail(out))
}

// oracleFile writes the files TestOracle runs zed on for the validation file
// at path: one asserting the engine's answer to every check SpiceDB answers
// the same way each time, and one for each check it answers in a race.
func oracleFile(t *testing.T, path string) oracle {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v validationFile
	if err := yaml.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	schemaText := v.Schema.Value
	if v.SchemaFile != "" {
		named, err := os.ReadFile(filepath.Join(filepath.Dir(path), filepath.FromSlash(v.SchemaFile)))
		if err != nil {
			t.Fatal(err)
		}
		schemaText = string(named)
	}

	f := findOne(t, path)
	checker := zanzibar.NewChecker(f.Schema.Model, f.Relationships, f.Schema, time.Now())

	asserted := map[zanzibar.Level][]string{}
	var o oracle
	objects := zanzibartest.Objects(f.Schema.Model, f.Relationships)
	subjects := zanzibartest.Subjects(f.Schema.Model, f.Relationships)
	for _, context := range contextsOf(t, f) {
		for _, resource := range objects {
			typ := f.Schema.Model.Type(resource.Type)
			for _, name := range zanzibartest.Names(typ) {
				for _, subject := range subjects {
					check := zanzibar.Assertion{Resource: resource, Name: name, Subject: subject, Context: context}
					got, err := checker.Check(resource, name, subject, context)
					if err != nil {
						t.Fatalf("Check(%s) error = %v", check, err)
					}
					switch {
					case got.Cycle && got.Level != zanzibar.Yes:
						o.skipped++
					case got.Cycle:
						o.racing = append(o.racing, race{check: check.String()})
					default:
						asserted[got.Level] = append(asserted[got.Level], check.String())
						o.count++
					}
				}
			}
		}
	}

	// A temp directory of our own, not t.TempDir(): its name carries the
	// subtest's, and two fixtures with the same base name make the second
	// "validation.yaml#01", whose "#" some versions of zed read as the start
	// of a URL fragment and cut the path at.
	dir, err := os.MkdirTemp("", "petard-oracle-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	o.file = filepath.Join(dir, "oracle.yaml")
	writeValidation(t, o.file, schemaText, v.Relationships.Value, map[string][]string{
		"assertTrue":     asserted[zanzibar.Yes],
		"assertFalse":    asserted[zanzibar.No],
		"assertCaveated": asserted[zanzibar.Conditional],
	})
	for i := range o.racing {
		o.racing[i].file = filepath.Join(dir, fmt.Sprintf("race-%d.yaml", i))
		writeValidation(t, o.racing[i].file, schemaText, v.Relationships.Value, map[string][]string{
			"assertTrue": {o.racing[i].check},
		})
	}
	return o
}

// writeValidation writes a validation file holding a schema, its
// relationships and assertions to path.
func writeValidation(t *testing.T, path, schema, relationships string, assertions map[string][]string) {
	t.Helper()

	encoded, err := yaml.Marshal(map[string]any{
		"schema":        schema,
		"relationships": relationships,
		"assertions":    assertions,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
}

// contextsOf is no context, then every distinct context the file's
// assertions supply.
func contextsOf(t *testing.T, f *File) []map[string]any {
	t.Helper()

	out := []map[string]any{nil}
	seen := map[string]bool{}
	for _, a := range f.Assertions {
		if a.Context == nil {
			continue
		}
		key, err := json.Marshal(a.Context)
		if err != nil {
			t.Fatal(err)
		}
		if !seen[string(key)] {
			seen[string(key)] = true
			out = append(out, a.Context)
		}
	}
	return out
}

// tail keeps the end of what zed printed, where it says which assertion
// failed.
func tail(out []byte) string {
	const keep = 4000
	s := strings.TrimSpace(string(out))
	if len(s) > keep {
		return "..." + s[len(s)-keep:]
	}
	return s
}
