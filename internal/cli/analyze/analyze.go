// Package analyze is the petard analyze command. It reads Rego policies and
// reports what their decisions read from data, who chooses the documents they
// land on, and which patterns of the taxonomy match.
package analyze

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/saluc28/petard/internal/cli/render"
	"github.com/saluc28/petard/internal/cli/zanzibarsetup"
	"github.com/saluc28/petard/internal/graph"
	"github.com/saluc28/petard/internal/opaengine"
	"github.com/saluc28/petard/internal/opengraph"
	"github.com/saluc28/petard/internal/taxonomy"
	"github.com/saluc28/petard/internal/zanzibar/openfga"
	"github.com/saluc28/petard/internal/zanzibar/spicedb"
	registry "github.com/saluc28/petard/taxonomy-registry"
)

const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
	exitFound   = 3
)

// repeatedString is a flag that may be given more than once, the way opa build
// takes its entrypoints. The standard library has no such flag, and the
// alternative, one comma separated string, would break on the first value that
// contains a comma.
type repeatedString []string

func (r *repeatedString) String() string { return strings.Join(*r, " ") }

func (r *repeatedString) Set(value string) error {
	*r = append(*r, value)
	return nil
}

// Run is the subcommand, taking its arguments without the name and returning
// the exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("petard analyze", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprint(stderr, "usage: petard analyze [flags] <path>...\n\n"+
			"Paths are Rego files, directories holding them, bundle archives such as bundle.tar.gz,\n"+
			"or the URL of a running OPA, whose policies are read over its API; a bearer token for it\n"+
			"is read from $"+taxonomy.TokenEnv+". SpiceDB schema files (.zed) and validation files under\n"+
			"the paths are read as well, and a running SpiceDB may be named as spicedb://host:port\n"+
			"(spicedb+insecure://host:port over plaintext), its schema read over its API with a token\n"+
			"from $"+spicedb.TokenEnv+". So are OpenFGA models (.fga, fga.mod, a model in JSON) and store\n"+
			"files (.fga.yaml), and a store of a running OpenFGA may be named as openfga://host:port/store\n"+
			"(openfga+insecure://host:port/store over plaintext, /model after the store for a model other\n"+
			"than the latest), read over its gRPC API with a token from $"+openfga.TokenEnv+".\n\n")
		flags.PrintDefaults()
	}

	regoV0 := flags.Bool("rego-v0", false, "parse as Rego v0, like opa --v0-compatible")
	regoV1 := flags.Bool("rego-v1", false, "parse as Rego v1 and do not fall back to v0")
	var entrypoints repeatedString
	flags.Var(&entrypoints, "entrypoint", "a rule the PEP queries, or a field of what it returns, as data.authz.allow or authz/allow; with =answer when it grants on one value of several, as authz/verdict=allowed; repeat for more; without one, the rules no other rule uses")
	var denyEntrypoints repeatedString
	flags.Var(&denyEntrypoints, "deny-entrypoint", "a rule the PEP queries to refuse the request when it holds or collects anything, as k8sallowedrepos/violation; with =answer when it refuses on one value of several; repeat for more")
	subject := flags.String("subject", "", "the part of the request that names who is asking, as input.user; without it, it is recognized")
	action := flags.String("action", "", "the part of the request that names what is done, as input.request.method; declared with -resource or alone, it replaces what is recognized for both")
	resource := flags.String("resource", "", "the part of the request that names what is asked for, as input.request.path; declared with -action or alone, it replaces what is recognized for both")
	enforcementPoint := flags.String("pep", "", "the product that asks for the decisions: an id from pep-registry, as spacelift-login, or a declaration of your own ending in .yaml")
	var granted repeatedString
	flags.Var(&granted, "granted", "a file holding a request the decisions grant, in JSON or YAML, as the policy reads input; repeat for more; a question that has to start from a granted request starts from these")
	maxCallDepth := flags.Int("max-call-depth", 0, "how many calls deep to follow an argument (0 for the default)")
	maxCallPaths := flags.Int("max-call-paths", 0, "how many call paths to explore per reference (0 for the default)")
	maxResiduals := flags.Int("max-residuals", 0, "how many residual conditions to report per decision (0 for the default)")
	writeModelPath := flags.String("write-model", "", "path to a write model; without it a match that rests on who writes a path or a relation stays a candidate")
	dataPath := flags.String("data", "", "path to the concrete data, in place of the data.json and data.yaml files of the bundle; with it the decisions are also partially evaluated")
	registryPath := flags.String("registry", "", registry.FlagUsage)
	showGraph := flags.Bool("graph", false, "also build the internal graph model and report what it holds")
	verbose := flags.Bool("v", false, "print the evidence too: every read, the residual decisions and every place to look")
	quiet := flags.Bool("quiet", false, "print the escalations and the findings alone, and nothing at all when there are none")
	failOn := flags.String("fail-on", failOnFindings, "exit 3 on findings, on any match including candidates, or on neither: findings|any|none")
	noColor := flags.Bool("no-color", false, "never use escape sequences, whatever the terminal says")
	testsPath := flags.String("tests", "", "write an opa test for each escalation proven by a request to this file; it fails while the escalation is open")
	questionsPath := flags.String("questions", "", "write a write model to this file, one entry per open question, to fill in and rerun with -write-model")
	code := flags.String("code", "", "the source of the application that writes the tuples: the evidence the write model cites is read in it, and it is searched for the places that call a write of SpiceDB or OpenFGA; without it, the evidence is read beside the write model")
	proofsPath := flags.String("proofs", "", "write to this empty directory, for each escalation of a SpiceDB schema or an OpenFGA model, the files zed validate or fga model test reads to show it; they pass while the escalation is open")

	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	paths := flags.Args()
	if len(paths) == 0 {
		flags.Usage()
		return exitUsage
	}
	if *regoV0 && *regoV1 {
		fmt.Fprintln(stderr, "petard analyze: -rego-v0 and -rego-v1 ask for opposite things")
		return exitUsage
	}
	if *verbose && *quiet {
		fmt.Fprintln(stderr, "petard analyze: -v and -quiet ask for opposite things")
		return exitUsage
	}
	if !slices.Contains([]string{failOnFindings, failOnAny, failOnNone}, *failOn) {
		fmt.Fprintf(stderr, "petard analyze: -fail-on %s is none of %s, %s, %s\n",
			*failOn, failOnFindings, failOnAny, failOnNone)
		return exitUsage
	}

	mode := opaengine.ParseModeAuto
	switch {
	case *regoV0:
		mode = opaengine.ParseModeV0
	case *regoV1:
		mode = opaengine.ParseModeV1
	}

	if *proofsPath != "" {
		if err := checkProofsDir(*proofsPath); err != nil {
			fmt.Fprintf(stderr, "petard analyze: %v\n", err)
			return exitFailure
		}
	}

	// Before the analysis rather than after it: a registry that cannot be read
	// is the difference between a report and a list of codes, and finding that
	// out at the end means having waited for it.
	patterns, err := taxonomy.LoadRegistries(registry.Source(*registryPath))
	if err != nil {
		fmt.Fprintf(stderr, "petard analyze: %v\n", err)
		return exitFailure
	}

	// Before the policies, so that a schema that does not compile stops the
	// run the way a policy that does not parse does. The write-model flag feeds
	// both engines, and zanzibarsetup tells them apart by the kind the file declares.
	ctx := context.Background()
	setup, err := zanzibarsetup.Load(ctx, paths, *writeModelPath)
	if err != nil {
		fmt.Fprintf(stderr, "petard analyze: %v\n", err)
		return exitFailure
	}
	style := render.StyleFor(stdout, *noColor)
	schemas, err := runZanzibar(setup, time.Now(), !*quiet || *questionsPath != "")
	if err != nil {
		fmt.Fprintf(stderr, "petard analyze: %v\n", err)
		return exitFailure
	}
	cited, err := checkEvidence(writeModelsOf(setup.WriteModels), *code)
	if err != nil {
		fmt.Fprintf(stderr, "petard analyze: %v\n", err)
		return exitFailure
	}
	pr := printing{style: style, quiet: *quiet, verbose: *verbose}

	analyzed, err := taxonomy.Load(ctx, taxonomy.Inputs{
		Paths:            setup.PolicyPaths,
		Mode:             mode,
		Entrypoints:      entrypoints,
		DenyEntrypoints:  denyEntrypoints,
		Subject:          *subject,
		Action:           *action,
		Resource:         *resource,
		EnforcementPoint: *enforcementPoint,
		Granted:          granted,
		DataPath:         *dataPath,
		WriteModelPath:   setup.PolicyWriteModel,
		Limits: opaengine.Limits{
			MaxCallDepth: *maxCallDepth,
			MaxCallPaths: *maxCallPaths,
			MaxResiduals: *maxResiduals,
		},
	})
	if errors.Is(err, opaengine.ErrNoModules) && len(setup.Files) > 0 {
		printZanzibar(stdout, schemas, patterns, pr)
		printEvidence(stdout, cited, style, *quiet)
		if *questionsPath != "" {
			written, err := writeSchemaQuestions(*questionsPath, schemas.proposals, cited.uncited)
			if err != nil {
				fmt.Fprintf(stderr, "petard analyze: %v\n", err)
				return exitFailure
			}
			if !*quiet {
				reportEntriesWritten(stdout, written, *questionsPath)
			}
		}
		if err := proofs(stdout, *proofsPath, schemas, *quiet); err != nil {
			fmt.Fprintf(stderr, "petard analyze: %v\n", err)
			return exitFailure
		}
		printFooter(stdout, pr, false, schemas.hasEvidence())
		return max(schemas.exitCode(*failOn), cited.exitCode(*failOn))
	}
	if errors.Is(err, opaengine.ErrNoModules) {
		// ErrNoModules here means no Zanzibar files were found either, so the
		// paths hold nothing petard reads. Name what it reads and where to see it
		// work, rather than leave the reader with a bare "no rego file".
		fmt.Fprintln(stderr, "petard analyze: nothing to analyze under the paths. petard reads Rego policies, SpiceDB schemas (.zed) and OpenFGA models (.fga); run petard demo for a worked example.")
		return exitFailure
	}
	if err != nil {
		fmt.Fprintf(stderr, "petard analyze: %v\n", err)
		return exitFailure
	}

	findings, err := taxonomy.Run(ctx, analyzed)
	if err != nil {
		fmt.Fprintf(stderr, "petard analyze: %v\n", err)
		return exitFailure
	}
	coverage, err := taxonomy.CoverageOf(analyzed.Reads, analyzed.Model)
	if err != nil {
		fmt.Fprintf(stderr, "petard analyze: %v\n", err)
		return exitFailure
	}

	found := summarize(analyzed, findings, patterns)
	printSummary(stdout, analyzed, found, coverage, pr)
	// The SpiceDB files are summed up beside the policies, ahead of the
	// evidence -v adds for the policies, so the first screen holds both.
	if len(setup.Files) > 0 && (!*quiet || len(schemas.matches) > 0) {
		// The separator is for the full report, where printZanzibar opens with
		// the file list: quiet, it opens with a blank line of its own, so a
		// separator here would only add a stray one, a leading blank when the
		// policy summary above printed nothing.
		if !*quiet {
			fmt.Fprintln(stdout)
		}
		printZanzibar(stdout, schemas, patterns, pr)
	}
	printEvidence(stdout, cited, style, *quiet)
	printFooter(stdout, pr, true, schemas.hasEvidence())

	if *verbose {
		fmt.Fprintln(stdout)
		report(stdout, analyzed)
		if analyzed.Data != nil {
			if err := reportResiduals(ctx, stdout, analyzed); err != nil {
				fmt.Fprintf(stderr, "petard analyze: %v\n", err)
				return exitFailure
			}
		}
		reportFindings(stdout, analyzed, findings, patterns, coverage)
		if err := reportSuppositions(ctx, stdout, analyzed, found.questions); err != nil {
			fmt.Fprintf(stderr, "petard analyze: %v\n", err)
			return exitFailure
		}
	}

	if *showGraph {
		if err := reportGraph(ctx, stdout, analyzed, findings); err != nil {
			fmt.Fprintf(stderr, "petard analyze: %v\n", err)
			return exitFailure
		}
	}

	if *testsPath != "" {
		written, err := writeTests(*testsPath, analyzed, found.escalations)
		if err != nil {
			fmt.Fprintf(stderr, "petard analyze: %v\n", err)
			return exitFailure
		}
		if !*quiet {
			fmt.Fprintf(stdout, "\n%s written to %s\n", render.Count(written, "test"), *testsPath)
		}
	}

	if *questionsPath != "" {
		written, err := writeQuestions(*questionsPath, analyzed.Shape.Subject, found.questions, opaengine.WriteEndpoints(analyzed.Reads))
		if err != nil {
			fmt.Fprintf(stderr, "petard analyze: %v\n", err)
			return exitFailure
		}
		if !*quiet {
			reportEntriesWritten(stdout, written, *questionsPath)
		}
	}
	if err := proofs(stdout, *proofsPath, schemas, *quiet); err != nil {
		fmt.Fprintf(stderr, "petard analyze: %v\n", err)
		return exitFailure
	}
	return max(exitCode(found, *failOn), schemas.exitCode(*failOn), cited.exitCode(*failOn))
}

// proofs writes the proofs of the escalations to dir, when -proofs named one, and says
// what it wrote unless the run is quiet.
func proofs(out io.Writer, dir string, schemas zanzibarRun, quiet bool) error {
	if dir == "" {
		return nil
	}
	written, without, err := writeProofs(dir, schemas.escalations)
	if err != nil {
		return err
	}
	if !quiet {
		reportProofs(out, dir, written, without)
	}
	return nil
}

// reportEntriesWritten says how many write-model entries were written and where,
// for the two flags that write one.
func reportEntriesWritten(out io.Writer, n int, path string) {
	entries := "entries"
	if n == 1 {
		entries = "entry"
	}
	fmt.Fprintf(out, "\n%d %s written to %s\n", n, entries, path)
}

// How -fail-on is spelled, and what each spelling counts.
const (
	// failOnFindings is the default, and it is the default because a check
	// nobody can fail is a check nobody runs twice. A finding needs a write
	// model to exist at all for the patterns that ask for one, so a first run
	// against a policy with nothing declared does not fail on those: it fails
	// on the ones that read the policy alone, which are facts about the bundle
	// as it stands.
	//
	// Precedent: regal --fail-level defaults to error and exits 3
	// (cmd/lint.go:136 at v0.42.0), conftest and staticcheck fail on what they
	// find as well.
	failOnFindings = "findings"

	// failOnAny counts candidates too, for the run that wants to know about
	// everything the patterns matched, write model or no write model.
	failOnAny = "any"

	// failOnNone reports and exits 0 regardless, which is what a demonstration
	// wants, and a first look at somebody else's policy.
	failOnNone = "none"
)

// exitCode separates having found something from having broken down.
//
// A pipeline has to tell the two apart: a failing analysis is a bug to fix, and
// a finding is the tool doing its job. Hence 3 for what was found, 1 for what
// went wrong, 2 for a command line that made no sense.
func exitCode(found summary, failOn string) int {
	switch failOn {
	case failOnFindings:
		if found.findings() > 0 {
			return exitFound
		}
	case failOnAny:
		if found.findings()+found.candidates() > 0 {
			return exitFound
		}
	}
	return exitOK
}

// reportGraph assembles the internal model and says what it holds.
//
// It is behind a flag because the model is not the report: the report is what
// an analyst reads, and the model is what petard export serializes. Counting
// what the model holds shows that every kind it declares has something in it,
// and that a kind nothing fills is a hole rather than a decision.
func reportGraph(ctx context.Context, out io.Writer, a taxonomy.Analysis, findings taxonomy.Findings) error {
	g, gaps, err := taxonomy.Assemble(ctx, a, findings)
	if err != nil {
		return err
	}
	printGraph(out, g, gaps)

	// The model is only worth what BloodHound will accept of it, and an ingest
	// job answers late and badly. Checking the payload against the schema here
	// costs nothing and is the difference between finding a mistake now and
	// finding it in a graph that quietly holds less than it should.
	if err := opengraph.Validate(opengraph.Payload(g)); err != nil {
		return err
	}
	fmt.Fprintf(out, "  the payload validates against schema/%s\n", opengraph.SchemaFile)
	return nil
}

func printGraph(out io.Writer, g *graph.Graph, gaps taxonomy.Gaps) {
	nodes := map[string]int{}
	for _, node := range g.Nodes() {
		nodes[string(node.Kind)]++
	}
	// Counted as they leave, so these are the edges BloodHound will show.
	uploaded := opengraph.Payload(g).Edges
	edges, traversable := map[string]int{}, 0
	for _, edge := range uploaded {
		edges[edge.Kind]++
		if graph.EdgeKind(edge.Kind).IsTraversable() {
			traversable++
		}
	}

	fmt.Fprintf(out, "\ngraph model\n")
	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "  KIND\tCOUNT")
	for _, kind := range append(sortedKeys(nodes), sortedKeys(edges)...) {
		fmt.Fprintf(table, "  %s\t%d\n", kind, nodes[kind]+edges[kind])
	}
	table.Flush()
	fmt.Fprintf(out, "  %d of %d edges are traversable\n", traversable, len(uploaded))

	for _, line := range gaps.Lines() {
		fmt.Fprintf(out, "  %s\n", line)
	}
}

// sortedKeys returns the keys of a map in order, so that two runs of the same
// bundle print the same report.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// reportFindings prints what the patterns made of the analysis, under the
// titles the registry gives them, and says what the write model could and could
// not answer for.
func reportFindings(out io.Writer, a taxonomy.Analysis, findings taxonomy.Findings, patterns []taxonomy.Pattern, coverage taxonomy.Coverage) {
	// In a closed world an undeclared path is an assumed safe path, so this
	// number is what keeps a clean run from looking like an empty model.
	fmt.Fprintf(out, "\nwrite model: %d of %s covered (%d%%)\n",
		len(coverage.Covered), render.Count(len(coverage.Read), "path"), coverage.Percent())
	for _, path := range coverage.Uncovered {
		fmt.Fprintf(out, "  not covered: %s\n", path)
	}

	for _, reported := range []struct {
		id    string
		found []taxonomy.Finding
	}{
		{taxonomy.AttrSelfWrite, findings.SelfWrite},
		{taxonomy.DenyUndefinedOnMissingData, findings.MissingData},
		{taxonomy.TransitiveGrantViaOwnership, findings.Transitive},
		{taxonomy.ExternalSourceTaint, findings.Tainted},
		{taxonomy.FailOpenOnSourceUnavailable, findings.Unavailable},
		{taxonomy.EveryOverEmptyDomain, findings.EveryEmpty},
		{taxonomy.WriteAllowedByAnotherDecision, findings.SplitGrant},
		{taxonomy.GlobalDocumentDecides, findings.GlobalSwitch},
		{taxonomy.SelfAssertedExemption, findings.SelfAsserted},
		{taxonomy.GrantOnUncontrolledName, findings.UncontrolledName},
		{taxonomy.GrantOnAssumableIdentity, findings.AssumableIdentity},
		{taxonomy.GrantOnLooseMatch, findings.LooseMatch},
		{taxonomy.GrantBeyondDelegatedScope, findings.Delegation},
	} {
		// Printing nothing for a pattern that could not run would read as "the
		// check covers everything", which is the one thing these patterns exist
		// to disprove.
		if why, skipped := findings.Skipped[reported.id]; skipped {
			reportSkipped(out, patterns, reported.id, why)
			continue
		}
		reportPattern(out, patterns, reported.id, reported.found)
	}
}

// reportResiduals asks every decision what is left of it once the data is
// concrete and the request is not.
//
// The whole request is the unknown here, which is the widest question and the
// one worth printing without being asked something narrower: what can anybody
// get out of this decision, given these documents. Narrowing the unknown to one
// part of the request is what turns the same call into a question about a
// single principal, and that belongs to a pattern rather than to a summary.
//
// A decision OPA panics on has its row all the same, saying so, and the panic
// is printed with the warnings: the other decisions still have their answers.
func reportResiduals(ctx context.Context, out io.Writer, a taxonomy.Analysis) error {
	fmt.Fprintf(out, "\nagainst %s, with the request unknown:\n", render.Count(len(a.Data.Files), "data document"))

	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "  DECISION\tRESIDUAL CONDITIONS\tDEFAULT")
	var warnings []string

	for _, decision := range a.Reads.Decisions {
		residuals, err := opaengine.Residuals(ctx, a.Bundle, a.Data, opaengine.Request{Decision: decision}, a.Limits)
		var panicked *opaengine.EvaluatorPanicError
		if errors.As(err, &panicked) {
			fmt.Fprintf(table, "  %s\tnot evaluated, OPA panicked\t\n", decision)
			warnings = append(warnings, fmt.Sprintf("OPA panicked while evaluating %s: %s", panicked.Decision, panicked.Cause))
			continue
		}
		if err != nil {
			return err
		}

		fallback := residuals.Default
		if fallback == "" {
			fallback = "undefined"
		}
		fmt.Fprintf(table, "  %s\t%s\t%s\n", decision, describeResiduals(residuals), fallback)
		warnings = append(warnings, residuals.Warnings...)
	}
	table.Flush()

	for _, warning := range warnings {
		fmt.Fprintf(out, "warning: %s\n", warning)
	}
	return nil
}

// describeResiduals says how much of a decision is left to check. Holding
// always and holding under no condition at all are answers, not counts, and
// printing them as a number would lose the difference.
func describeResiduals(residuals *opaengine.ResidualSet) string {
	switch {
	case residuals.Always:
		return "holds on the data alone"
	case residuals.Never():
		return "nothing can make it hold"
	case residuals.Truncated:
		return fmt.Sprintf("%d, and the bound cut the rest", len(residuals.Conditions))
	default:
		return fmt.Sprintf("%d", len(residuals.Conditions))
	}
}

// reportPattern prints one pattern and what it matched, under the title the
// registry gives it: the id alone is a filename, and a report is read by
// somebody who has not opened the registry.
func reportPattern(out io.Writer, patterns []taxonomy.Pattern, id string, findings []taxonomy.Finding) {
	fmt.Fprintf(out, "\n%s\n", patternTitle(patterns, id))

	if len(findings) == 0 {
		fmt.Fprintln(out, "  nothing")
		return
	}
	for _, finding := range findings {
		fmt.Fprintf(out, "  %s\n", finding)
		for _, site := range finding.Reads {
			fmt.Fprintf(out, "    %s at %s:%d in %s\n", site.Ref, site.File, site.Line, site.Rule)
		}
		if finding.SubjectElement > 0 {
			fmt.Fprintf(out, "    the subject is found in it by value, at segment %d\n", finding.SubjectElement)
		}
		if finding.ViaWritePath != "" {
			fmt.Fprintf(out, "    declared writable at %s\n", finding.ViaWritePath)
		}
		if w := finding.Witness; w != nil {
			fmt.Fprintf(out, "    proven by %s\n", taxonomy.JSON(w.Request))
			render.Print(out, fmt.Sprintf("refused today, granted once %s holds %s",
				w.Document, taxonomy.JSON(w.Value)), "      ")
			if w.AuthorizedBy != "" {
				render.Print(out, fmt.Sprintf("%s allows the write on %s", w.AuthorizedBy, taxonomy.JSON(w.WriteRequest)), "      ")
			}
		}
		if len(finding.UncoveredKeys) > 0 {
			fmt.Fprintf(out, "    absent for: %s\n", strings.Join(finding.UncoveredKeys, ", "))
			fmt.Fprintf(out, "    side that applies the check: %s\n", finding.EnforcingSide)
		}
		if finding.Note != "" {
			fmt.Fprintf(out, "    %s\n", finding.Note)
		}
	}
	if closes := closesOf(patterns, id); closes != "" {
		render.Print(out, "to close: "+closes, "  ")
	}
}

// reportSuppositions runs the patterns against a model where every open question
// is answered yes, and prints the escalations that answer would open, each with
// the request that proves it. It is how the evidence view shows the consequence
// of a question a reader has not answered yet.
//
// Only an escalation is shown, since that is what comes with a witness and is the
// consequence worth weighing before declaring a writer. A question that would
// open nothing but an ordinary finding is left to its line above.
func reportSuppositions(ctx context.Context, out io.Writer, a taxonomy.Analysis, questions []taxonomy.Question) error {
	if len(questions) == 0 {
		return nil
	}
	findings, err := taxonomy.Run(ctx, taxonomy.Suppose(a, questions))
	if err != nil {
		return err
	}

	opened := map[string]taxonomy.Finding{}
	for _, finding := range findings.All() {
		if finding.Verdict == taxonomy.VerdictFinding && finding.Principal != "" && finding.ViaWritePath != "" {
			if _, seen := opened[finding.ViaWritePath]; !seen {
				opened[finding.ViaWritePath] = finding
			}
		}
	}

	printed := false
	for _, question := range questions {
		finding, ok := opened[question.Writable]
		if !ok {
			continue
		}
		if !printed {
			fmt.Fprintf(out, "\nif the answers are yes\n")
			printed = true
		}
		fmt.Fprintf(out, "  %s: %s reaches %s (%s)\n",
			question.Writable, finding.Principal, finding.Target, finding.PatternID)
		if w := finding.Witness; w != nil {
			fmt.Fprintf(out, "    proven by %s\n", taxonomy.JSON(w.Request))
		}
	}
	return nil
}

// reportSkipped prints a pattern the run could not apply, with what it would
// have taken. A pattern silently left out reads as a pattern that found
// nothing.
func reportSkipped(out io.Writer, patterns []taxonomy.Pattern, id, why string) {
	fmt.Fprintf(out, "\n%s\n  not applied: %s\n", patternTitle(patterns, id), why)
}

// patternTitle names a pattern the way a report should: the id plus the title
// the registry gives it, and the id alone when the registry could not be read.
func patternTitle(patterns []taxonomy.Pattern, id string) string {
	if pattern, found := taxonomy.Find(patterns, id); found {
		return pattern.ID + ", " + pattern.Title
	}
	return id
}

// describeSource names where a value came from: the builtin, and the
// destination when the policy writes it out. A computed destination is said to
// be computed rather than left blank, since that is the more interesting of the
// two and would otherwise look like something the engine failed to read.
func describeSource(taint opaengine.Taint) string {
	if taint.Endpoint == "" {
		return taint.Origin + ", destination computed"
	}
	return taint.Origin + " " + taint.Endpoint
}

// describeCheckSide says what a check holding does to one decision.
func describeCheckSide(decision opaengine.CheckedDecision) string {
	switch {
	case decision.Exception:
		return "lifts a refusal in " + decision.Name
	case decision.Grants:
		return "grants in " + decision.Name
	default:
		return "refuses in " + decision.Name
	}
}

// oneOf writes alternatives the way a sentence lists them: a, b or c.
func oneOf(alternatives []string) string {
	return listed(alternatives, "or")
}

// listed writes items the way a sentence lists them, with the word that joins
// the last one: a, b and c.
func listed(items []string, word string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	last := len(items) - 1
	return strings.Join(items[:last], ", ") + " " + word + " " + items[last]
}

// describeShape prints only the parts that were recognized. A field left out
// is not a gap to paper over: it is the recognizer declining to guess.
func describeShape(shape opaengine.Shape) string {
	parts := make([]string, 0, 3)
	for _, part := range []struct{ role, path string }{
		{"subject", shape.Subject},
		{"action", shape.Action},
		{"resource", shape.Resource},
	} {
		if part.path != "" {
			parts = append(parts, part.role+"="+part.path)
		}
	}
	if len(parts) == 0 {
		return "not recognized"
	}
	return strings.Join(parts, " ")
}

func report(out io.Writer, a taxonomy.Analysis) {
	bundle, reads, shape := a.Bundle, a.Reads, a.Shape
	fmt.Fprintf(out, "bundle:    %s, parsed as rego %s\n", render.Count(len(bundle.Files), "file"), bundle.RegoVersion)
	inferred := ""
	if a.DecisionsInferred {
		inferred = ", inferred as the rules no other rule uses"
	}
	fmt.Fprintf(out, "decisions: %d%s\n", len(reads.Decisions), inferred)
	for _, decision := range reads.Decisions {
		line := "  " + decision
		if reads.Denies(decision) {
			line += ", to deny"
		}
		// A decision declared with answers is on its side for those alone, and
		// every side below is counted from them.
		if answers := reads.Answers[decision]; len(answers) > 0 {
			line += ", when it answers " + oneOf(answers)
		}
		fmt.Fprintln(out, line)
	}

	if shape.TargetRecognizer == "" {
		fmt.Fprintf(out, "\nrequest shape:  %s (level %s, %s)\n", describeShape(shape), shape.Confidence, shape.Recognizer)
	} else {
		// The subject was declared, or nothing names one, and what is asked for
		// was recognized apart from it: two levels, so two lines.
		target := shape.Target()
		fmt.Fprintf(out, "\nrequest shape:  %s (level %s, %s)\n",
			describeShape(opaengine.Shape{Subject: shape.Subject}), shape.Confidence, shape.Recognizer)
		fmt.Fprintf(out, "asked for:      %s (level %s, %s)\n", describeShape(target), target.Confidence, target.Recognizer)
	}

	// The two measures stay apart, because one says what the engine can find
	// and the other what it can explain, and a single number would hide
	// whichever of the two is missing.
	fmt.Fprintf(out, "\ndata paths read by the decisions: %d\n", len(reads.Paths()))
	fmt.Fprintf(out, "reads:                            %d\n", len(reads.Reads))
	for _, provenance := range []opaengine.Provenance{
		opaengine.ProvenanceInput,
		opaengine.ProvenanceData,
		opaengine.ProvenanceBuiltin,
		opaengine.ProvenanceStatic,
		opaengine.ProvenanceUnresolved,
	} {
		if count := reads.CountWithProvenance(provenance); count > 0 {
			fmt.Fprintf(out, "  chosen by %-11s %14d\n", provenance.String()+":", count)
		}
	}

	fmt.Fprintln(out)
	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "PATH\tCHOSEN BY\tWHERE\tRULE")
	for _, read := range reads.Reads {
		chosenBy := read.Provenance.String()
		switch {
		case read.Origin != "":
			chosenBy += " (" + read.Origin + ")"
		case read.Trace != nil && read.Trace.Term != "":
			chosenBy += " (" + read.Trace.Term + ")"
		}
		if read.UnderNegation {
			chosenBy += ", negated"
		}
		fmt.Fprintf(table, "%s\t%s\t%s:%d\t%s\n", read.Path, chosenBy, read.File, read.Line, read.Rule)
	}
	table.Flush()

	// Kept apart from the reads above, and counted apart, because these name no
	// document: whatever answered the call is what they read.
	if len(reads.Taints) > 0 {
		fmt.Fprintf(out, "\nvalues read from outside the policy: %d\n", len(reads.Taints))
		for _, taint := range reads.Taints {
			fmt.Fprintf(out, "  %s from %s at %s:%d\n", taint.Ref, describeSource(taint), taint.File, taint.Line)
			for _, decision := range taint.Decisions {
				reaches := "reaches " + decision.Name
				if decision.UnderNegation {
					reaches += ", to deny"
				}
				fmt.Fprintf(out, "    %s\n", reaches)
			}
		}
	}

	// The request held against values the policy writes. Who can put such a
	// value in the request is not in the policy, the same way who writes a
	// document is not, and the side says what putting it there does.
	if len(reads.Checks) > 0 {
		fmt.Fprintf(out, "\nchecks on the request against values the policy writes: %d\n", len(reads.Checks))
		for _, check := range reads.Checks {
			fmt.Fprintf(out, "  %s at %s:%d\n", check.Expression(), check.File, check.Line)
			for _, decision := range check.Decisions {
				fmt.Fprintf(out, "    %s\n", describeCheckSide(decision))
			}
		}
	}

	// The same matches where the value is read from the data and not written.
	if len(reads.DataMatches) > 0 {
		fmt.Fprintf(out, "\nloose matches of the request against values read from the data: %d\n", len(reads.DataMatches))
		for _, match := range reads.DataMatches {
			fmt.Fprintf(out, "  %s at %s:%d\n", match.Expression(), match.File, match.Line)
			for _, decision := range match.Decisions {
				fmt.Fprintf(out, "    %s\n", describeCheckSide(decision))
			}
		}
	}

	if endpoints := opaengine.WriteEndpoints(reads); len(endpoints) > 0 {
		fmt.Fprintf(out, "\nwrites the bundle authorizes, to point a write model's authorized_by at:\n")
		table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, endpoint := range endpoints {
			fmt.Fprintf(table, "  %s\t%s\t%s:%d\n", endpoint.Method+" "+endpoint.Path, endpoint.Decision, endpoint.File, endpoint.Line)
		}
		table.Flush()
		fmt.Fprintln(out, "  which document each writes is not in the policy, and the write model is where to say it.")
	}

	if indexed := opaengine.SubjectIndexedReads(shape, reads); len(indexed) > 0 {
		fmt.Fprintf(out, "\nreads the subject (%s) indexes itself:\n", shape.Subject)
		subjectTable := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, read := range indexed {
			fmt.Fprintf(subjectTable, "  %s\t%s:%d\n", read.Path, read.File, read.Line)
		}
		subjectTable.Flush()
		fmt.Fprintln(out, "  whether any of these is a finding depends on who can write them,")
		fmt.Fprintln(out, "  which is not in the policy and has to be declared.")
	}

	if matched := opaengine.SubjectMatchedReads(shape, reads); len(matched) > 0 {
		fmt.Fprintf(out, "\nreads that look the subject (%s) up by value:\n", shape.Subject)
		matchedTable := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, read := range matched {
			fmt.Fprintf(matchedTable, "  %s\t%s:%d\n", read.Path, read.File, read.Line)
		}
		matchedTable.Flush()
		fmt.Fprintln(out, "  whether any of these is a finding depends on who can add the subject to them,")
		fmt.Fprintln(out, "  which is not in the policy either.")
	}

	if len(reads.SkippedUnderWith) > 0 {
		fmt.Fprintf(out, "\nrules reached only under a with modifier, left out of the decisions:\n")
		for _, rule := range reads.SkippedUnderWith {
			fmt.Fprintf(out, "  %s\n", rule)
		}
	}
	for _, warning := range reads.Warnings {
		fmt.Fprintf(out, "\nwarning: %s\n", warning)
	}
}
