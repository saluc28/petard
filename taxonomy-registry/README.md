# Taxonomy registry

> The taxonomy of abuse patterns. This is the project. Reading a Rego policy, a SpiceDB schema or
> an OpenFGA model is largely solved by the products' own libraries, which Petard compiles in; the part that is not
> solved is which of the things a decision depends on somebody else can change, and that is what
> these files say.
>
> Versioned data, not code, with one directory per engine. The engines read these files and hold
> no hardcoded pattern.

---

## 1. Why this registry exists

For each engine, two checks say what is not covered elsewhere.

For Rego, `regal` has no `security` category. Its categories are `bugs`, `custom`, `idiomatic`,
`imports`, `performance`, `style`, `testing`, confirmed at the source of v0.42.0 by listing the
rule directories rather than reading them off a documentation page. The official linter of the
OPA ecosystem, written by the maintainers, has no notion of "this Rego is dangerous". And
`regal lint` on the fixture, which holds the case and the counter case of all thirteen patterns,
reports zero violations.

OPA's security documentation is about the server, not about the policy. It covers TLS,
binding to localhost, credentials that should not be passed on a command line, and the
authorization policy of the API itself. It says how to secure the *engine*. It says nothing
about how to reason about the attack surface of policy plus data.

So there is guidance on how to *write* clean Rego and on how to *expose* OPA safely, and none on
who can make a policy say what they want by writing the data it reads.

For a SpiceDB schema, SpiceDB's own warnings read the schema alone. At v1.57.1 there are five
(`pkg/development/warnings.go:19-31`, defined in `pkg/development/warningdefs.go`): a relation or
a permission whose name ends with the name of its type, a permission that references itself, and
three about arrows. One names a target that none of the types it walks to declares, one walks a
relation of usersets and so ignores their subject relation, and one points to a relation where a
permission is recommended. `zed validate` checks that the answers a validation file asserts are
the answers SpiceDB gives, and those stay right until somebody writes a relationship differently.
Neither asks who can write a relationship, or with which context.

For an OpenFGA model, the validation OpenFGA runs when a model is written reads the model alone
(`pkg/typesystem/typesystem.go:1170-1233` at v1.23.0): names, type restrictions, rewrites and
conditions. The tests of a store file check the answers the file asserts, and those stay right until
somebody writes a tuple differently. Neither asks who can write a tuple, or with which context.

That is what this registry is for, in both engines.

---

## 2. The rule that decides what goes in: the linter test

> If the linter of its language can find it by reading a file, `regal` for Rego, SpiceDB's
> warnings for a schema or OpenFGA's validation for a model, it is not a pattern of this registry.
> It is a lint rule.

This is not a rule of taste. It is what keeps the project from becoming a worse version of a
linter that already exists. regal's `bugs` category holds, among others, `impossible-not`,
`constant-condition`, `rule-assigns-default`, `not-equals-in-loop` and
`redundant-existence-check`: real defects, some of them with security consequences, and all of
them visible in one file.

What Petard adds is what needs the graph: crossing the line between whoever decides and
whoever writes what the decision reads. A linter sees one file. Petard sees the policy or the
schema, what it decides on and who writes that, together.

Every pattern carries a mandatory `not_a_lint_rule` field that has to explain, in one
sentence, why a linter cannot find it. If you cannot write that sentence, the pattern does not
go in.

---

## 3. A two level structure

An abstract category, independent of the engine, and one or more concrete instances.

```
Abstract category              SELF-ASSERTED-EXEMPTION
   "whoever is checked supplies the value that lifts the check"
        │
        ├── OPA instance       PTD-OPA-009   (a request that says it is exempt)
        └── Zanzibar instance  PTD-ZAN-001   (a relationship written with the value the check brings)
```

A second engine is added as a new instance on the same category, not as a refactor. If a
category does not exist in some engine, that gets declared and explained: it is information, not
a hole.

### The Zanzibar engine

The schemas of SpiceDB and the models of OpenFGA, read by the engine in `internal/zanzibar`, have
eight instances, the same eight on both:
`PTD-ZAN-001` in SELF-ASSERTED-EXEMPTION, and `PTD-ZAN-002` through `PTD-ZAN-008`, one for each
kind of decisive write a coalition can make against a write model (section 7.1 of the
definitions). Two categories still have none, for a reason in how a Zanzibar model works:

- EXTERNAL-SOURCE-TAINT: a schema reads no source outside the relationships and the context of
  the check, so there is nothing from outside to follow.
- UNCONTROLLED-IDENTIFIER and LOOSE-ENFORCEMENT-MATCH: they live in how the application turns a
  user or a resource into an identifier, which no schema holds.

Two of the eight take a shape the OPA instance of the same category does not, because a Zanzibar
model fails open and grants globally through different mechanisms:

- FAIL-OPEN-ON-ABSENCE is `PTD-ZAN-002`, through a write and not a gap alone: a relationship that
  is not there grants nothing, and an arrow with `all` over nothing gives nobody
  (`internal/graph/check.go:852-854` at v1.57.1), where an `every` over an empty domain in Rego
  holds. The Zanzibar fail-open is deleting a tuple an exclusion subtracts, or in SpiceDB
  rewriting it in a weaker form with a touch, or linking to an arrow with `all` it subtracts one
  more object that does not hold the target (`:898-943`), which lifts the deny it kept.
- GLOBAL-SWITCH is `PTD-ZAN-003`, through a wildcard subject and not a document: there is no
  document every check shares, but a relationship written with `user:*` grants a relation to every
  object of its type at once.

The rest, `PTD-ZAN-004` through `PTD-ZAN-008`, are the writes that rest on who writes which
relation, which a `relationship-writes` write model declares: an object linked across an arrow to
one the coalition holds a permission on, a group somebody joins, a grant written for another, and a self-write
behind a permission or behind an open gate. `PTD-ZAN-001` rests on the write model too, for the
context a write may carry.

### More than one instance per engine, when the causes are disjoint

`PTD-OPA-002` and `PTD-OPA-005` are two OPA instances of the same category,
`FAIL-OPEN-ON-ABSENCE`: in both, a check stops applying because the data holding it up is not
there. But the absence has two disjoint causes, one in the data (persistent, visible in a
snapshot) and one in the network (transient, visible in no snapshot), with different
preconditions, different signals and different engine capabilities: 002 requires
`concrete-data`, 005 does not.

```
Abstract category           FAIL-OPEN-ON-ABSENCE
        │
        ├── OPA instance    PTD-OPA-002   absence in the data     (persistent)
        └── OPA instance    PTD-OPA-005   absence from the network (transient)
```

The rule: two instances on the same engine are justified when the cause is disjoint and the
signals do not overlap. If the signals overlap it is one pattern written twice, and it gets
merged. The practical test: if the two `detection.requires` are identical and the `signals`
differ only in their prose, they are not two patterns.

### A resource that describes itself is read by an existing pattern

A tool that declares a property about itself, an MCP server's `readOnlyHint`, an advertised
capability or a schema annotation, invites a pattern of its own, "the policy trusts what the tool
says it is." It does not get one, by the disjoint cause rule above.

A decision that grants on such a property is read by `PTD-OPA-010`: the declarer picks the value
the decision trusts, as whoever creates a group picks its name. The only new element is who the
issuer is, the tool rather than an identity provider, which is a flavor of issuer and not a
disjoint cause. Declare the property a part of the request `set_by: issuer`, with the server as
the issuer and `identifier: name`, and the pattern reports a comparison of it with a value the
policy writes, whether the comparison grants or lifts a check. Where the client itself sends the
property it is `set_by: caller`, and a check it lifts is `PTD-OPA-009`.

One shape is read by neither: a property an issuer sets that is asked to be true,
`not input.tool.read_only`, with no value to compare it with. `PTD-OPA-010` reads a comparison
with a value the policy writes, and `PTD-OPA-009` a part the caller sets.

A policy that validates the declaration instead of granting on it, a readiness rule that flags a
tool with too many capabilities or no error schema, is admission: a `violation` on the object it is
handed, the deny side `PTD-OPA-012` carves out and the no-data note already covers. And a model
that trusts the tool's description at discovery, the full-schema poisoning of the MCP literature,
is a trust the LLM places in text and not a decision a policy makes, so it is outside what the
engine reads at all.

### Two patterns on the same rule do not silence each other

One rule of the fixture, `quill.risk.allow_positive_side`, is a counter case of `PTD-OPA-005`,
because the source being unavailable makes it fail closed, and a finding of `PTD-OPA-004`,
because the content of the response grants access. Different categories, different claims, both
true.

The rule: a pattern does not look at what the others say. A result is identified by the pair
of pattern and site, not by the site. It is also how the linter of the ecosystem behaves,
checked by running it: `regal` v0.42.0 on a line that violates two rules reports two distinct
violations, one per rule.

It is written here rather than left to good sense because the alternative has a consequence that
does not show up straight away: suppressing the finding of 004 because 005 is quiet on that rule
would create a dependency between patterns, and from that moment the order in which the engine
applies them would change the output. The relation between patterns is declared in `related`,
where it serves whoever is reading, and it does not filter results.

### The side of a decision matters for absence, not for control

A value can reach a decision on the side that grants or on the side that denies. For some
patterns that side is the finding, and for others it does not count. The side is the parity of
the negations between the decision and the value, the one on the read included, so two take each
other back: an exemption a violation asks not to hold, in a decision that asks for no violation,
is on the side that grants.

It is the finding when the value is missing, because then the outcome is fixed and only the
side is left to decide it. An undefined read on the side that denies silences the check and the
request goes through, which is what `PTD-OPA-002` and `PTD-OPA-005` report, while the same read
on the side that grants fails closed. An empty collection makes an `every` true, which grants on
the side that grants, and that is `PTD-OPA-007`.

It does not count when somebody controls the value, because they pick it. A field read to
deny is a field its writer can clear, and a source consulted to deny is a source that decides
who is not denied. `PTD-OPA-001`, `PTD-OPA-004` and `PTD-OPA-008` report both sides for that
reason: a suspension the subject writes is one the subject lifts, a blocklist served from outside
is decided by whoever serves it, and a setting that shuts a door on everybody is one its writer
opens for everybody. `PTD-OPA-006` stays on the side that grants, and that is a limit of
how it measures rather than an exception to the rule: it writes the values a decision compares
with, and on the side that denies those are the values that deny, so its file declares the gap.

It is how CWE-807, "Reliance on Untrusted Inputs in a Security Decision", reads: a protection
an untrusted actor bypasses by changing an input, with no line drawn between inputs that grant
and inputs that deny. CodeQL's `java/user-controlled-bypass`, tagged with it, reports a
sensitive call that may not run depending on a user-controlled condition, which is the denying
side exactly (checked at `codeql-cli/v2.27.0`).

### A request carries identities, and a document can be picked by value

Two assumptions are easy to make about a request and wrong about most of them.

The first is that a request names one principal. Chef Automate sends the user and every team
the user is in, in one list, and the policy ranges over it
(`input.subjects`, built at `components/authz-service/engine/opa/opa.go:252` at `61ca031`).
Kubernetes does the same without calling it a list: a role binding applies when one of its
subjects equals the name or one of the groups of whoever is asking
(`appliesTo` and `appliesToUser`, `pkg/registry/rbac/validation/rule.go:263` at `v1.37.0`).

So a subject the decisions range over is read as one element of the list, `input.subjects[_]`,
and a request that names one principal carries a list holding that principal alone, which is how
Chef's own tests ask (`with input.subjects as ["z"]` in `authz_test.rego`). What somebody holds
together with the teams an authenticator would add is the union of those measurements, and which
teams go with which user is not in the policy.

The second is that a document is picked by its key. `data.users[input.user].tier` is one way,
and searching a collection for a value is the other. OPA compiles the second into a database
query and ships an example that does exactly that: `post.author == input.subject.user` over
`data.posts` becomes a `WHERE` clause (`data_filter_example` in `open-policy-agent/contrib` at
`90f7ca9`). A value compared with the request selects documents, the same way an index does.

The engine therefore records, on each read, the parts of the request it is compared with, and
counts it as a lookup only when the segment holding the value ranges over its collection.
`data.documents[input.doc].owner == input.user` is not one: that document is the one the request
asks about, and checking its owner is a check on a resource, not a search for the requester.

For `PTD-OPA-001` the write model is then asked about the element:
`data.teams.{team}.members.{member}` writable by `{member}` says anybody can add themselves,
while an entry on the list alone says who writes the list and nothing about who may join it.
BloodHound keeps the two apart for the same reason, `AddSelf` next to `AddMember`
(`packages/cue/bh/ad/ad.cue:1393` and `1488` at `v9.9.2`).

`PTD-OPA-006` reads the same search from the other side: there the writer is not the subject but
an endpoint with a decision behind it, and joining is what that decision authorizes. What varies
is then the collection rather than the value, since the value added is the subject.

A lookup marks the read that holds the value and not the other fields of the same element, but a
grant on one of those other fields is the third shape of `PTD-OPA-006` below, so a role read next
to a matched user is reached after all. One limit stays a false negative rather than noise: a
match on a prefix, as Chef's `team:*` members are, is not a lookup by value. The chain of
`PTD-OPA-001` into `PTD-OPA-003` leaves a join alone as well: it writes a document of the
subject's own and lets partial evaluation find the value, and an element added to a list is
neither.

### An element a list names the subject in is the subject's record

A list of records, each with a field that says which principal it is about, is a document keyed by
that field. A grant that reads `data.members[i].role` where `data.members[i].user` is the
requester reads the role of one document, the requester's, found by matching the field that names
them rather than by a key. Changing that role is writing a field of the subject's own record, the
value form of `PTD-OPA-006`, and the only thing new is how the record is located: by a matched
field instead of by a segment of the path. So the engine resolves the element against the concrete
data, and its finding comes out under `PTD-OPA-006` like the other two shapes.

It is not a fourth pattern, because the cause is the split grant already there: one decision
governs who may set the field, another grants on it, and the second instance the registry keeps is
for a disjoint cause, not a new shape of the same one. BloodHound draws a membership as an edge
and a role on it as a property of that edge, kept apart from the member; here there is no type to
lean on, so the engine reads the record's field the way the policy does, straight from the list,
and tells one member's record from another by the field that names them.

The values the write could set the field to are read off the data, the roles other members hold,
rather than off the residual, because the grant reaches the field through a lookup,
`roles[member.role] >= 3`, and a lookup leaves no constant to compare against. The write is a step
up only where the decision that authorizes it asks for less than the one that grants: an editor
who may assign roles setting their own to owner, while removing the team needs owner. Where the
two thresholds meet, no lower privilege reaches the value, and the file carries that counter case.

### A declared subject is level A, whoever declares it

The `confidence` of a finding says how the subject was found, and a declaration is worth more
than any way of recognizing one. The author of a policy can declare the shape of the request with
a `METADATA` schemas annotation. Whoever deploys the policy can declare the subject with
`-subject`, because which field names the requester is decided where the request is built, and
the policy only reads it.
AWX sends the user who launched a job under `created_by`, next to the teams and the superuser
flag (`awx/main/tasks/policy.py:49` and `194` at `bbda905`), where no recognizer looks.

Both declarations are level A. OPA takes a declaration of its input from either place too: it
checks the input against a schema given in an annotation or on the command line
(`opa eval --schema`, `cmd/eval.go:289` at `v1.22.4`). A declared subject that no decision reads
is refused, the way an entrypoint that names no rule is.

A declared subject says who is asking and nothing of what is asked for. The action and the
resource are still recognized, at the level they are worth, and a `PTD_CanPerform` edge, which
names a principal and what they reach, carries the weaker of the two levels. They can be declared
as well, with `-action` and `-resource` or in the declaration of the enforcement point, and are
then level A. Declaring one of the two replaces what was recognized for both.

### Which way a decision answers is declared too

Whether a decision grants or refuses is up to the point that enforces it, and a policy has no way
to say it. Gatekeeper queries `violation` on every constraint template
(`data.template.violation[r]`, `frameworks/constraint/pkg/client/drivers/rego/rego.go:34` at
`241c4a079fc8`, the revision Gatekeeper `v3.21.0` vendors) and refuses the request when a result
carries the deny action (`pkg/webhook/policy.go:206` at `v3.21.0`). conftest counts every element
of a rule named `deny` or `violation`, with a suffix or without, as a failure
(`policy/engine.go:48` and `393` at `v0.71.0`). OPA's annotations mark an entrypoint and carry no
direction (`v1/ast/annotations.go:28` at `v1.22.4`).

So a decision that refuses is declared, `-deny-entrypoint k8sallowedrepos/violation`, like the
decision itself and the subject. A name alone does not say it: a rule called `deny` can just as
well be one an `allow` negates. Only where nothing names a decision at all does the engine read
names, on the rules no other rule uses: one called `deny`, `violation` or `warn`, alone or with a
suffix, is taken to refuse, and the report says the decisions were inferred. The engine reads a
decision that refuses as its own negation, a set asked to be empty or a rule asked not to hold,
so `violation` declared to deny and `allow if count(violation) == 0` declared to grant put every
value on the same side.

What partial evaluation leaves of a decision that denies are the ways to be refused. The patterns
that measure access with it, `PTD-OPA-003` and `PTD-OPA-006`, leave such a decision out, and so
do the capability edges of the graph: an edge somebody walks is a way in, and the complement of a
residual condition is a negation no edge can carry.

A decision can also answer with one value of several, and then the side is in the value. The
admission policy of defenseclaw answers `scan` by default and `blocked`, `allowed`, `clean`,
`rejected` or `warning` as its rules decide (`policies/rego/admission.rego:39`, `45`, `53`, `97`,
`113` and `131` at `9bc62550`). The decision contract of caracal answers an object whose
`decision` is `deny` by default, `allow` from two functions and `deny` again from a third, with
the reason (`services/sts/internal/decision_contract.rego:11`, `18`, `30` and `331` at
`c6a0689`). Such a rule is defined for every request, so asked whether it holds it holds on its
refusals too. Which answers let a request through is declared with the decision,
`-entrypoint gate/verdict=allowed`, once for each, or as `answers` in the declaration of the
enforcement point. The decision is then asked for those answers alone, and a rule that writes
out another one is on the side that refuses: a check that keeps a request out of
`verdict := "blocked"` lifts a refusal, as one under a `not` does. With no answer declared the
decision is taken to grant wherever it answers anything other than its default, and the report
says so.

### An escalation edge goes towards a gain, read by content

A principal who can add themselves to a policy, or write a value a decision grants on, reaches
somebody else's position only when that position grants a request they could not already make.
Counting how many ways a decision has of granting cannot tell that: joining a policy that grants
one action adds a way to a principal who already grants every action, and the count rises while
nothing new is reached.

So the edge is drawn by reading what each side grants, not by counting it. Partial evaluation
leaves each way of granting as a condition on the request, and each condition reads as the
constraint it puts on the fields of the request: a value, a membership, a prefix from a wildcard
match, or nothing, which is any value. One grant covers another when it is at least as permissive
on every field, and a principal gains only when the position they reach grants a request none of
theirs covers.

When two positions can each add the other, the edge goes to the one that gains and not back. When
a condition constrains the request in a way the comparison cannot read, a builtin it does not
model or a truth test, the gain cannot be proven, and the match is a candidate rather than a
finding: an edge somebody walks is a claim, and a claim that cannot be proven is not made.

BloodHound draws the capability edge and leaves whether it gains anything to Tier Zero and the
pathfinding towards it. This registry marks no such target, so the edge carries the judgement
instead.

---

## 4. Format

One YAML file per instance. No accompanying `.md`: the prose lives in the fields as block
scalars, so there are never two documents about the same pattern drifting apart.

```
taxonomy-registry/
├── README.md          this file
├── SCHEMA.md          the fields, v2
├── opa/
│   └── PTD-OPA-001-attribute-self-write.yaml
└── zanzibar/
    └── PTD-ZAN-001-writer-set-check-parameter.yaml
```

Every file carries `schema_version`, now `2`. The schema is versioned because it changes: this
is data, and data outlives the code that reads it.

---

## 5. Discipline

A pattern is not a description of a risk. It is an executable specification.

If the `detection` field does not say which pass of the engine produces which signal, the
pattern is not finished, it is a note. The difference between this registry and a blog post
about the risks of ABAC is entirely there.

False positives get declared. Precision is measured, not only recall: a pattern that finds
everything and produces noise is unusable in an assessment. Every file lists the conditions
where the signal fires with no abuse behind it, and what it would take to tell them apart.

Nobody writes "privilege escalation" lightly. Only a claim that names who can reach what
deserves the phrase, and that needs the write path model. A pattern that stops short produces a
candidate, not a finding, and the `graph.emits` field says which of the two.

Every pattern has a fixture. Without a case in the vulnerable bundle that the engine has to
find, the pattern is not verifiable and stays `status: draft`.

---

## 6. Status

| ID | Category | Engine | Emits | Conf. | Status |
|---|---|---|---|---|---|
| `PTD-OPA-001` | ATTR-SELF-WRITE | opa | finding | C | `verified`, with the case and the counter case separated on the fixture |
| `PTD-OPA-002` | FAIL-OPEN-ON-ABSENCE | opa | finding | B | `verified`, the one that emits findings on its own, with no write model |
| `PTD-OPA-003` | TRANSITIVE-GRANT | opa | candidate | B | `verified`, and it chains with 001, which is where a route comes from |
| `PTD-OPA-004` | EXTERNAL-SOURCE-TAINT | opa | finding | A | `verified`, a value from outside the policy followed to the decision it reaches, the taint 005 follows too |
| `PTD-OPA-005` | FAIL-OPEN-ON-ABSENCE | opa | finding | B | `verified`, and it needs no attacker and nothing wrong beforehand: a slow endpoint is enough |
| `PTD-OPA-006` | SPLIT-GRANT | opa | finding | C | `verified`, the second edge that means escalation, from a write a decision authorizes rather than a position: a value in the subject's record, the subject added to a collection, or a field of a record a list names them in |
| `PTD-OPA-007` | FAIL-OPEN-ON-ABSENCE | opa | finding | B | `verified`, the third instance of the category: an `every` over a domain the request can empty |
| `PTD-OPA-008` | GLOBAL-SWITCH | opa | finding | C | `verified`, a document every request shares, and the question asked about somebody no document names |
| `PTD-OPA-009` | SELF-ASSERTED-EXEMPTION | opa | finding | A | `implemented`, the first to read the request instead of the data, for a check the caller lifts by writing a part of it |
| `PTD-OPA-010` | UNCONTROLLED-IDENTIFIER | opa | finding | A | `implemented`, a grant on a group name an issuer hands over, where whoever creates or renames the group picks the name |
| `PTD-OPA-011` | ASSUMABLE-IDENTITY | opa | finding | A | `implemented`, a grant on a runtime identity an enforcement point proves, where whoever can deploy the workload it names or hold its credential assumes it |
| `PTD-OPA-012` | LOOSE-ENFORCEMENT-MATCH | opa | finding | C | `implemented`, a grant on a resource matched as a substring, a prefix, a glob or an unanchored regex, wider than the value the enforcement point serves |
| `PTD-OPA-013` | DELEGATION-NOT-NARROWED | opa | finding | A | `implemented`, a grant of a requested authority not bounded by the delegator's, so a delegated agent mints scopes the delegating user never held |
| `PTD-ZAN-001` | SELF-ASSERTED-EXEMPTION | zanzibar | finding | | `verified`, the first of the Zanzibar engine: a caveat parameter the check is meant to supply, which whoever writes the relationship can fix |
| `PTD-ZAN-002` | FAIL-OPEN-ON-ABSENCE | zanzibar | finding | | `verified`, deleting a tuple an exclusion subtracts, rewriting it in a weaker form, or linking one more object to an arrow with `all` it subtracts lifts the deny it kept |
| `PTD-ZAN-003` | GLOBAL-SWITCH | zanzibar | finding | | `verified`, a wildcard subject grants a relation to every object of a type at once |
| `PTD-ZAN-004` | TRANSITIVE-GRANT | zanzibar | finding | | `verified`, an arrow links an object to one the coalition holds a permission on |
| `PTD-ZAN-005` | ASSUMABLE-IDENTITY | zanzibar | finding | | `verified`, joining a group an object grants to, or creating an object of a type it grants to through a wildcard, takes on its access |
| `PTD-ZAN-006` | DELEGATION-NOT-NARROWED | zanzibar | finding | | `verified`, a gated write grants to another a right the writer never held |
| `PTD-ZAN-007` | SPLIT-GRANT | zanzibar | finding | | `verified`, a weaker permission gates writing a stronger one into the object |
| `PTD-ZAN-008` | ATTR-SELF-WRITE | zanzibar | finding | | `verified`, a subject writes itself a relation behind an open gate |

Between them the thirteen OPA patterns exercise `binding-resolution`, `concrete-data`, `enforcement-point`,
`rule-graph` and `taint`. 007 adds no new capability, only a new construct within `rule-graph`,
008 asks a new question of `concrete-data`, what a decision gives a principal the data knows
nothing about, 009 needs the declaration of the enforcement point, which says who sets each part
of the request, 010 asks the same declaration what kind of value an issuer puts there, 011
asks it whether a part is a runtime identity and who can assume it in another layer, 012 reads
the loose-match builtins off the policy and needs no enforcement point at all, and 013 asks a
granting decision whether it bounds a requested authority by the delegated one, needing the
enforcement point and, where the decision reads any, the concrete data.

`PTD-ZAN-001` reads the relationships and the assertions of a validation file, or the tuples and
the checks of a store file, and evaluates caveats in the product's own environment. `PTD-ZAN-002`
through `PTD-ZAN-008` read the write model and run the closure from the two starting states the
definitions name, the relationships of that file and the positions generated from the schema, then
classify each escalation by its decisive write.

`partial-eval` is not among the capabilities a pattern requires. Partial evaluation is the tool
the engine measures with, and in 002 it is how the fixture checks the consequence of a
finding. The distinction is worth keeping: `detection.requires` says what it takes to find a
defect, not what it takes to show its effect.

### The two escalations, and what holds them up

Two claims in the registry deserve the words privilege escalation, and each is a
`PTD_CanEscalateTo` between two principals. The first is the chain from `PTD-OPA-001` to
`PTD-OPA-003`, closed on the fixture as one edge from `mallory` to `dave`, with the path to write
and the endpoint to write it through. It lives in `internal/taxonomy/escalation.go`, which is not
a pattern of its own but the place where two of them meet, and that is why its result comes out
under the id of `PTD-OPA-003`, where the registry says a candidate becomes a finding. The second
is `PTD-OPA-006`, one edge from `carol` to `alice`: a value one decision lets her write, and
another decision grants on.

What holds both up is the write model. Without one, 001 produces a candidate and the chain
stays quiet, 006 has no decision behind the write to ask, and everything else is still measured.
That is the closed world rule applied where it matters most: an incomplete model costs false
negatives, not false positives.

### What `verified` asks for

`implemented` means the engine looks for the pattern and finds it in the fixture together with
its counter case. `verified` adds the other half: every condition the file declares it fires on
for nothing is settled, and there are two ways to settle one.

Either the condition can be written as a policy, and then the file carries that policy and the
engine is run over it on every build, or the thing that would tell it apart is not in the policy
and not in the data, and then the file says exactly that. Intent is of the second kind. So is a
guarantee something upstream of OPA makes and nothing in the bundle enforces. Naming those is
not a way around measuring: it is what tells whoever reads a report which findings a person
still has to judge, and which ones the engine has already been held to.

A case that still fires is the honest outcome and not a defect to hide. Running it is what keeps
the admission true: the day the engine learns to tell that condition apart, the case goes quiet
and the file is wrong about itself where the tests run instead of in somebody's assessment.

The linters of this field measure their own precision the same way. Semgrep annotates the lines
of a test file with `ruleid` where the rule has to fire and `ok` where it must not, and keeps
`todoruleid` and `todook` for what fails today and is declared. `regal` v0.42.0 ships a test
beside every rule of its bundle, `impossible_not.rego` next to `impossible_not_test.rego`. In
both, precision is a small case per condition rather than a corpus.

The table above says which patterns are there. In `PTD-OPA-007`, two of the five conditions are
intent and are declared as such. The other three are policies in the file that the engine runs on
every build. An `every` guarded by iterating its domain instead of counting it comes out quiet,
alone and beside a rule that grants whatever the domain holds: the decision is asked with the
domain empty, of the policy and of a copy where that `every` cannot be vacuous, and says the
same. The same guard over a domain kept in the data, in a case that gives none, reports: that
false positive is measured rather than only admitted. A quiet case is a condition the engine
tells apart, like the fail-open in 005 that the rule writes down by reading `error`, and running
it keeps that true.

### What generated worlds answer instead

Generated worlds with a fixed seed answer a different question: whether the engine invents
escalations. That is the worst thing it could do and the hardest to catch by reading the code
that does it. On worlds it has never seen, it does not, and that covers both
escalations, the 001 to 003 chain whose planted principals it finds and no others, and the split
grant of 006, which it reports for nobody on data that gives everybody the viewer role. The
every of 007 is measured there too, from the other side: it rests on the policy, so on every
generated world it reports the same one decision and never a second, the way 004 and 005 do.

The two measurements do not overlap. A dataset can produce the case and never the reason, so
intent stays out of reach, and so does the completeness of the write model, which a person
declares by definition. Those are the conditions a file marks `out-of-band`.

### What a real corpus said

The engine has been run over
[`open-policy-agent/gatekeeper-library`](https://github.com/open-policy-agent/gatekeeper-library),
at commit `e4d3bd2448b20bc7910417f5b2cf18b63a0bd33c`: 51 units under `src/`, 142 Rego files, all
of them written by other people. On that corpus the patterns find zero, and not because of a
limit in the engine:

| Pattern | Why it is silent |
|---|---|
| `PTD-OPA-001` | no recognized subject, so no read indexed by the subject. `input.review.userInfo` appears once in 142 files |
| `PTD-OPA-002` | the few policies that read `data` all read the same inventory document Gatekeeper replicates |
| `PTD-OPA-003` | no transitive construct anywhere in the corpus |
| `PTD-OPA-004`, `PTD-OPA-005` | zero calls to nondeterministic builtins in the whole corpus |
| `PTD-OPA-006` | needs a write model naming the decision behind a write, and the corpus ships none |
| `PTD-OPA-007` | not one `every` in the corpus: the keyword does not appear in any of the 142 files |
| `PTD-OPA-008` | it measures against concrete data, and the corpus ships none. One read in the whole corpus names a document every request shares, the storage classes Gatekeeper replicates into its inventory |
| `PTD-OPA-009` | it runs only with the enforcement point declared, and `pep-registry/` declares none for Gatekeeper, since an admission review is the object the policy judges, written whole by the caller. With a declaration that asks for `violation` and covers no field it reports 90 candidates in 37 units, among them a container's own resource limits and, in 21 units, the list of exempt images a constraint passes in its parameters |
| `PTD-OPA-010` | it runs only with the enforcement point declared, too. The one policy that reads who is asking, `noupdateserviceaccount`, compares the user's name and groups with the lists the constraint passes in its parameters, and never with a name the policy writes |
| `PTD-OPA-011` | it runs only with the enforcement point declared as well, and none is declared for Gatekeeper. An admission policy judges the object being admitted, and grants on no runtime identity of the caller, which is what this pattern keys on |
| `PTD-OPA-012` | the engine reads 60 loose matches in the corpus, thirteen of them on `input.review.object`, a suffix on a cpu limit and a regex on an image digest among them, but reports none: every one is in a `violation`, a decision that refuses, and this pattern reports only in a decision that grants. A Gatekeeper policy validates the object it is handed; it does not grant |
| `PTD-OPA-013` | it runs only with the enforcement point declared, and none is declared for Gatekeeper. An admission policy judges the object being admitted and mints no credential for a delegated agent, so there is no requested authority to bound, which is what this pattern keys on |

A zero against a real corpus is neither a confirmation nor a refutation of the declared false
positives: it is a measurement of what that corpus holds. Kubernetes admission policies decide
about an object that is being admitted and almost never about who is asking for it, so the line
between whoever decides and whoever writes the data, which is the material of this registry, is
barely there.

[`open-policy-agent/contrib`](https://github.com/open-policy-agent/contrib), at commit
`90f7ca99ce603c4ce3e40cc990b5a33bb895b557`, is a different kind of corpus: 28 units, all of them
Rego v1, among them OPA behind Kafka, Kong, PAM, a Kubernetes authorizer and an AuthZEN proxy, and
in front of databases that filter by a decision.
Each of those queries its own decision, so each unit was run through `petard analyze` with the
decision its configuration or code queries; `petard measure` declares decisions by rule name,
which suits Gatekeeper and not this. 16 units have a request to decide about. The other 12 are
configuration checks, libraries, test inputs and a bundle signing demo.

| Units | What the decisions read | What the patterns say |
|---|---|---|
| 1, the AuthZEN interop policy | `data.users[input.subject.id].roles` and `.email` | `PTD-OPA-001`: two candidates, confidence B |
| 2, Puppet and a Kubernetes node selector | a document the request picks, with no recognizable subject | nothing |
| 6, data filtering over SQL, Elasticsearch, MongoDB and Azure, and an image policy | documents that other data picks, and in two of them a record the requester is searched for | `PTD-OPA-001`: three candidates over those two |
| 7, an HTTP API, Kafka, Kong, PAM, a Kubernetes authorizer, Dart, Wasm | no `data` | `PTD-OPA-012`: one candidate in the Kong example, confidence D |

The three candidates are what a lookup by value finds. The Elasticsearch example keeps the posts
whose `author` is the requester, and the MongoDB one the employees whose `name` is, plus the ones
whose `manager` is. None of the three is indexed by anybody: they are rows kept by a comparison,
which is what data filtering is for. Whoever can write those fields decides who reads what, and
the write model is where that gets declared.

No value from outside the policy reaches any of the 16 decisions, so `PTD-OPA-004` and
`PTD-OPA-005` have nothing to look at, and no policy in contrib uses `every` either, so
`PTD-OPA-007` has nothing to find in its 49 files. No decision reads a document every request
shares, so `PTD-OPA-008` has nowhere to start. `PTD-OPA-009`, `PTD-OPA-010`, `PTD-OPA-011` and
`PTD-OPA-013` run only with the enforcement point declared, and `pep-registry/` declares none of
these products. `PTD-OPA-012` needs none and reports one candidate: the engine reads three loose
matches on the request, two prefixes in the Puppet example on the side that refuses, and a glob
on `input.path` that grants in the Kong example
(`kong_api_authz/integration/testdata/opa/bundle/httpapi/authz/policy.rego:11`).
`glob.match("/status**", ["/"], input.path)` is written for the `/status` endpoints, and a path
such as `/status-other` matches it too. The two candidates of the AuthZEN policy stay
candidates: whether a user can change their own `roles` depends on the application that stores
them, and the write model is where that is declared.

Four more corpora were run the same way, with the decisions their enforcement points query:

| Corpus | Decisions | What they read | What the patterns say |
|---|---|---|---|
| `ynotbhatc/rego_policy_libraries`, `enforcement/aap` | 11 | one block of `data.aac.aap.config` each | `PTD-OPA-008`: 11 candidates, confidence A |
| `chef/automate` | 3 | 15 reads over 8 paths under `data.policies` and `data.roles` | `PTD-OPA-001`: one candidate, confidence D |
| `SAP/InfraBox` | 1 | 64 reads over 6 paths, in the two documents its API pushes | `PTD-OPA-001`: one candidate, confidence A |
| `magda-io/magda` | 1 | no `data` | nothing |

[`ynotbhatc/rego_policy_libraries`](https://github.com/ynotbhatc/rego_policy_libraries), at commit
`e1eb90b5a73f8d90362833228837dded51547c87`, gives `petard measure` 296 units, all Rego v1, and
295 of them load. The other, `benchmarks/cis/saas/m365_v7`, iterates an object it declares empty
(`attestation_validation.rego:83` and `126`), which OPA has refused to compile since v1.21.0. 122
of the 295 define the `compliance_report` its README queries, and for 121 of those no request
shape is recognized, because the input they take describes a system rather than somebody asking.
`enforcement/aap` is the part that decides about a request, eleven decisions
Ansible Automation Platform queries before it runs a job, each answering in an `allowed` field.
Run with those eleven, the subject declared as `input.created_by.username` and the example
configuration the directory ships as data, each decision reads its own block of
`data.aac.aap.config`, and that block decides for a principal no document names. On the example
configuration `deny_all` and `maintenance_mode` grant that principal whatever they ask, and the
other nine grant it in one way each. They stay candidates until a write model says who can change
the configuration.

[`chef/automate`](https://github.com/chef/automate), at commit
`61ca031112bf605c9c2a8975957b505635374e49`, has six Rego files in the whole repository, the three
policies of its authorization service and their tests, in
`components/authz-service/engine/opa/policy`, Rego v0. The service queries three decisions
(`engine/opa/opa.go:36` to `38`), `authz/authorized_project`, `authz/introspection/authorized_pair`
and `authz/introspection/authorized_project`. The subject is recognized from field names as
`input.subjects[_]`, level D, and the candidate is `data.policies[_].members[_]` at
`authz.rego:10`, where a policy applies to a request when one of the request's subjects is among
its members. Whoever can add a member to a policy decides who it applies to. The repository ships
no data, so the four patterns that evaluate against it, `PTD-OPA-002`, `PTD-OPA-003`,
`PTD-OPA-006` and `PTD-OPA-008`, did not run, and neither did `PTD-OPA-013`, which waits for an
enforcement point to be declared.

[`SAP/InfraBox`](https://github.com/SAP/InfraBox), at commit
`946edc0871c3b04e477ed216ffb47db4d11ef089`, keeps 25 policies and one test in
`src/openpolicyagent/policies`, one package, Rego v0. The API asks `data.infrabox.authz`
(`src/pyinfraboxutils/ibopa.py:12`) and, on a timer, pushes two documents out of its database:
who collaborates on which project with which role, and which projects are public (`ibopa.py:39`
to `52`). With the subject declared as `input.token.user.id`, the walk finds 64 reads over 6
paths, all of them in those two documents. `PTD-OPA-001` reports one candidate,
`data.infrabox.collaborators.collaborators[_].user_id`, which the decisions search for the
requester in 17 places. The functions that make the search take the requester and the project as
one array, `project_collaborator([user, project])` at `project.rego:11`, and the requester is the
first element of what the caller passes. Whoever can add a row to the collaborator table decides
who the search finds. No value from outside the policy reaches the decision, no rule uses
`every`, and the repository ships no data.

[`magda-io/magda`](https://github.com/magda-io/magda), at commit
`854854fa53c4852437f81cfb044e9e744adf354e`, keeps 45 policy files in 27 directories under
`magda-opa/policies`, Rego v0. Loaded directory by directory, 24 of the 27 fail to compile on the
functions of `common` they call, so the tree was run as one bundle. Its decision is
`data.entrypoint.allow`, the one the authorization API asks
(`magda-authorization-api/src/createOpaRouter.ts:505` and `511`), and it hands each kind of object
to the `allow` of its own package. The 45 files read no `data`. The roles, permissions and
organizational units of the user travel in the request under `input.user`, which the API sets to
the current user it looks up before asking (`createOpaRouter.ts:143` and `180`). Eight of the
thirteen patterns start from a read of `data`, from a value from outside the policy or from an
`every`, and the 45 files contain none of them. Three more, `PTD-OPA-009`, `PTD-OPA-010` and
`PTD-OPA-011`, run only with the enforcement point declared. `PTD-OPA-012` reads the request and
needs none, but the files hold no loose match on a resource it grants on. The last,
`PTD-OPA-013`, asks a decision whether it bounds a delegated authority and needs the enforcement
point declared, and the files mint no delegated credential to ask about.

A corpus is not what `verified` waits for, and this is worth separating: a corpus says what other
people write, which is why these six are here, while the conditions a pattern declares against
itself are settled one case at a time, in the file that declares them.

### The fixture

`fixtures/vulnerable-bundle/` holds a case and at least one counter case for each of the
thirteen, in Rego v1 and v0, with the write model, the declaration of its gateway, and an
`EXPECTED.md` that declares in words what the engine has to find and what it must not. The numbers
there are executed, not estimated.

### Candidates not yet written

None open.

Role hierarchy expansion is not a pattern of its own. It is `PTD-OPA-003`. The
relation the transitive signals cut is named by what the rule building it reads, whatever that
relation connects, and Rego forbids recursion between rules, so an unbounded role expansion runs
through `graph.reachable` or `walk` like any other hierarchy. A role that reaches far only through
the inheritance graph is measured there, with no file of its own.
