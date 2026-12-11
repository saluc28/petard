# Petard

[![Release](https://img.shields.io/github/v/release/saluc28/petard?sort=semver)](https://github.com/saluc28/petard/releases/latest)
[![Tests](https://github.com/saluc28/petard/actions/workflows/test.yml/badge.svg)](https://github.com/saluc28/petard/actions/workflows/test.yml)
[![Lint](https://github.com/saluc28/petard/actions/workflows/lint.yml/badge.svg)](https://github.com/saluc28/petard/actions/workflows/lint.yml)
[![Security](https://github.com/saluc28/petard/actions/workflows/security.yml/badge.svg)](https://github.com/saluc28/petard/actions/workflows/security.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/saluc28/petard.svg)](https://pkg.go.dev/github.com/saluc28/petard)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

An authorization system answers who has access now: OPA evaluates a decision, SpiceDB and OpenFGA
answer a check. Petard asks who can change that answer without changing the policy: by writing the
data a decision reads, by setting a part of the request it trusts, or by writing a relationship
with the context its caveat reads already filled in. It reads Rego (OPA) policies, SpiceDB schemas
and OpenFGA models, applies a registry of escalation patterns kept as data, and reports each match
with what it rests on and, where it finds one, a request or a check that shows it.

A linter sees one file. Petard is built to see the policy, what it decides on and who can write
that, together, because that is where the interesting failures live: the ones that cross the line
between whoever takes a decision and whoever writes what the decision is taken on. It runs
locally or [in a pipeline](#in-a-pipeline), where `-fail-on` decides which matches fail the run.

It has little to say about a policy that judges the object it is handed and reads nothing stored,
an admission controller or a configuration check, and the report says so when that is the case.

## What it reads

| Engine | Reads | Patterns | Answers held to |
|---|---|---|---|
| [OPA](docs/opa.md) | Rego policies in either syntax, directories and bundle archives, a running OPA over its API, and the data beside them | 13, `PTD-OPA-001` to `PTD-OPA-013` | OPA v1.22.4, compiled in, which Petard asks by partial evaluation what is left of each decision |
| [Zanzibar](docs/zanzibar.md) | [SpiceDB](docs/spicedb.md) schemas (`.zed`) and the validation files `zed validate` reads, [OpenFGA](docs/openfga.md) models (`.fga`, `fga.mod`, JSON) and the store files `fga model test` reads | 8, `PTD-ZAN-001` to `PTD-ZAN-008` | SpiceDB v1.57.1, whose compiler and caveats are compiled in, and `zed validate`, which agrees with the engine on 26,796 checks in CI. OpenFGA v1.23.0, whose type system and conditions are compiled in, and `Check` of a server in the test process, which agrees with the engine on more than 20,000 checks |

On a policy, a match becomes a finding once what it rests on is known: the policy alone, or a
write model and an enforcement point you declare. On a SpiceDB schema or an OpenFGA model it
becomes a finding once a `relationship-writes` write model names who writes the relationship, a
`writes.yaml` beside the schema or one given with `-write-model`, and stays a candidate without one.
[docs/concepts.md](docs/concepts.md) is what the two engines share.

## Quickstart

With Go 1.27.5 or newer:

```
go install github.com/saluc28/petard/cmd/petard@latest
petard demo
petard analyze path/to/policy-or-schema
```

Without Go, [Install](#install) has a binary for Linux, macOS and Windows, and a container image.
Analyzing a policy never calls the endpoints written in it, and analyzing a schema or a model
connects to a server only when a path names one.

`demo` analyzes a policy, a SpiceDB schema and an OpenFGA model carried inside the binary, written
by hand with defects in them, so there is something to look at before you point the tool at your
own. `petard demo opa`, `petard demo spicedb` and `petard demo openfga` take one of them alone. For
the policy it leads with
who can take whose place:

<!-- output of: petard demo opa -->
```
Escalations
  mallory -> dave  (PTD-OPA-003, confidence D)
    writes     data.users.{owner}.profile.department
    through    PATCH /api/v1/me/profile
    in         data.quill.authz.allow
    proven by  {"action":"read","doc":"d-t11-1","user":"mallory"}

  carol -> alice  (PTD-OPA-006, confidence D)
    writes     editor into data.users.{owner}.roles
    through    PUT /api/v1/users/{id}/roles
    allowed by data.quill.admin.allow
    in         data.quill.publish.allow
    proven by  {"action":"publish","user":"carol"}
```

The `proven by` line is a request the decision refuses as the data stands and grants once the
write is made. For the schema it leads with the caveat finding, a parameter the check was meant to
bring which whoever writes the relationship can set instead, and then the escalations: a permission
a coalition can raise by a write the model allows, one for each kind of decisive write, a deleted
ban, a wildcard subject, an arrow to a folder it controls, a team it joins, and a relation it
writes for itself or another.

<!-- output of: petard demo spicedb -->
```
  document#viewer, user_ip of caveat ip_allowlist  (PTD-ZAN-001)
    written by   anyone may write document#viewer, at vulnerable-spicedb/schema.zed:33:3, with
                 ip_allowlist, through POST /api/v1/documents/{id}/viewers
    the check brings user_ip, which the writer may set on the relationship instead, fixing it for every
                 check that goes through
    raises       view and access on document, from conditional to unconditional
```

`written by` is who the write model lets write the relation, `the check brings` the parameter the
application was meant to supply, and `raises` the permissions the exemption lifts from conditional
to unconditional. Without a write model the same shape is a candidate. Around these the demo counts
the matches by pattern, and for the policy says how much to trust them. `-v` adds the evidence
behind the policy: every read with its file and line, and every place to look. The OpenFGA model is
the same service in the words of its product, a condition on a tuple rather than a caveat on a
relationship.

`analyze` needs no flags to start. Where a policy annotates no entrypoint it takes the rules no
other rule uses as the decisions, it reads the data the bundle carries and the SpiceDB and OpenFGA
files under the paths, and it lists what only you can answer as questions.
[docs/ten-minutes.md](docs/ten-minutes.md) takes a public policy and a public schema from that
first run to an answer.

The patterns travel in the binary, so the two commands that read them work without a checkout:

```
petard patterns
petard explain PTD-ZAN-001
```

`explain` prints what the pattern looks for signal by signal, what it needs to run, what has to be
true for a match to be a defect, the conditions it fires on with nothing behind them, what closes
it, and where the file is.

## Install

Without Go, one file and no runtime:

```
# Linux, x86_64
curl -L -o petard https://github.com/saluc28/petard/releases/latest/download/petard_Linux_x86_64
chmod +x ./petard

# macOS, Apple silicon
curl -L -o petard https://github.com/saluc28/petard/releases/latest/download/petard_Darwin_arm64
chmod +x ./petard
```

On Windows:

```
Invoke-WebRequest -Uri "https://github.com/saluc28/petard/releases/latest/download/petard_Windows_x86_64.exe" -OutFile "petard.exe"
```

In a pipeline, `ghcr.io/saluc28/petard:latest`, or pin the version.

`petard version` says which build it is and which OPA, SpiceDB and OpenFGA are compiled into it,
which is what an analysis depends on.

## BloodHound

The escalations Petard finds, in a policy, a SpiceDB schema or an OpenFGA model, go to BloodHound
CE as an OpenGraph, where they are edges pathfinding walks. `petard export` writes the payload or uploads
it, installs the extension schema and 50 saved queries, and with `-verify` asks the server for a
path along every escalation, and fails if it will not walk one.

![Two escalations in the graph](docs/assets/escalations.png)

[docs/opa.md](docs/opa.md#bloodhound) has the command, what it prints, and what the Entity Panel
of an escalation says.

## An agent reaching a credential

Agents act under their own identities, spawn sessions that act for them, and reach tools that
hold credentials. `fixtures/agent-credential` is an OpenFGA model of such a platform, written by
hand. A session calls a tool it is registered to call, an observer audits a tool without calling
it, and a maintainer configures a tool and reads the credential stored on it. On its own the model
is sound.

The defect is in the write model, in two rules that compose. Any session may register a session it
spawns as a caller of a tool, so it hands a sub-agent a tool the delegating side never held.
Whoever can invoke a tool may add itself as a maintainer, so the weaker permission writes the
stronger relation in, and a maintainer reads the credential on the tool.

```
petard analyze fixtures/agent-credential/openfga
```

The assistant in the store may only audit the deploy tool. Petard reports that it raises `read` on
`credential:prod-api-key` in two writes it is allowed to make: it delegates its own session a
caller of the tool, which gives it invoke, and then writes itself a maintainer, which gives it
configure and the credential. It names three escalations under this: a delegation that does not
narrow (`PTD-ZAN-006`), a weaker permission that gates a stronger write (`PTD-ZAN-007`), and the
maintainer set the credential grants read to, which the coalition joins (`PTD-ZAN-005`).

The model carries an identity map: each principal is a service principal in a directory, named by
its object id. `petard export` writes the escalations as graph edges, with an `ActsAs` edge keyed
by that id. Loaded beside a directory collection that holds the assistant's account, the edges join
the account to the escalation by its id, and pathfinding in BloodHound reaches the production
credential from whoever can take over that account. Petard reads the OpenFGA model, not the
directory collection beside it.

![An agent reaching a credential](docs/assets/agent-credential.png)

[fixtures/agent-credential/EXPECTED.md](fixtures/agent-credential/EXPECTED.md) is what the analysis
has to find, write by write.

## In a pipeline

```
petard analyze -quiet -fail-on findings -write-model write-model.yaml -data data policy
```

| Exit | What it means |
| ---- | ------------- |
| 0 | nothing above the threshold |
| 1 | the analysis could not run |
| 2 | the command line was wrong |
| 3 | matches above the threshold |

`-fail-on findings` is the default and counts findings; `any` counts candidates as well, which is
what fails a run on a schema or a model with no write model, and `none` reports and exits 0 whatever
it finds. Exit 3
means the analysis ran and found something, exit 1 means it could not run, and a pipeline needs
to tell those apart.

`-quiet` prints the escalations and the matches and nothing around them, and prints nothing at
all when there are none. The report goes to stdout and everything else to stderr, and two runs
over the same files print the same bytes, unless a relationship expires in between. Escape
sequences are used only when the output is a terminal that takes them; `NO_COLOR` and
`-no-color` turn them off.

## What it does not do

It does not decide whether a finding is a problem in your system. A position in a hierarchy is a
target rather than a defect, and the report says who can take it and leaves the judgment to you.

It does not know who writes what in your deployment unless you say so. A match that rests on who
writes a path of a policy, or a relation of a SpiceDB schema or an OpenFGA model, stays a candidate
until a write model names the writer.

It reads files, and a running OPA, SpiceDB or OpenFGA over its API when a path names one, read only.
It never asks the server to decide anything.

## Documentation

- [docs/ten-minutes.md](docs/ten-minutes.md): a public policy and a public schema, from the first
  run to an answer
- [docs/concepts.md](docs/concepts.md): what every engine shares, from the question to the graph
- [docs/opa.md](docs/opa.md): how a Rego policy is read, the patterns, the flags for a policy of
  your own, BloodHound, and how each claim is checked
- [docs/zanzibar.md](docs/zanzibar.md): how a Zanzibar model is read and a check answered, how the
  answers are held to SpiceDB and OpenFGA, and the patterns
- [docs/spicedb.md](docs/spicedb.md): the SpiceDB files Petard reads, and what a run on them
  prints
- [docs/openfga.md](docs/openfga.md): the OpenFGA files Petard reads, and what a run on them
  prints
- [taxonomy-registry/README.md](taxonomy-registry/README.md): the format of a pattern file and
  what `verified` means
- [pep-registry/README.md](pep-registry/README.md): the format of an enforcement point
  declaration, and the ones the binary carries
- [fixtures/vulnerable-bundle/EXPECTED.md](fixtures/vulnerable-bundle/EXPECTED.md),
  [fixtures/vulnerable-spicedb/EXPECTED.md](fixtures/vulnerable-spicedb/EXPECTED.md) and
  [fixtures/vulnerable-openfga/EXPECTED.md](fixtures/vulnerable-openfga/EXPECTED.md): what the
  analysis has to find in the demo fixtures, and what it must not
- [queries/README.md](queries/README.md): the saved queries, and what the BloodHound backend
  will and will not run
- [CHANGELOG.md](CHANGELOG.md): what changed between versions
- [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md): how to send a change, and
  how to report a vulnerability

## License

Apache-2.0. See [LICENSE](LICENSE).
