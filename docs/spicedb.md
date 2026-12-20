# SpiceDB

The SpiceDB files Petard reads, how it reads them, and what a run on them prints.
[zanzibar.md](zanzibar.md) is how the engine answers a check and the patterns it applies.

## The files

`petard analyze` reads two kinds of SpiceDB file under the paths it is given, beside any policy
there:

- a schema file, ending in `.zed`;
- a validation file, the YAML format `zed validate` reads (`pkg/validationfile/fileformat.go:21-47`
  at v1.57.1): a `schema` written inline or a `schemaFile` naming one, the `relationships` written
  against it, the `assertions` checked against them, under `assertTrue`, `assertFalse` and
  `assertCaveated`, and the expected relations under `validation`.

A YAML file is read as a validation file when every top-level key is one of those five and it
holds or names a schema. Any other YAML file is left alone, and so is a directory whose name
starts with a dot. A file named on the command line is read the same way, on its own.

An assertion can carry the context of its check after `with`, as JSON:

```yaml
assertions:
  assertFalse:
    - 'document:roadmap#view@user:vic with {"user_ip": "192.168.0.1"}'
```

Those contexts, and the contexts the relationships carry, are the evidence `PTD-ZAN-001` reads
for a candidate. A `writes.yaml` beside the schema, a `relationship-writes` write model, turns it
into a finding: it says who writes a relation and, per caveat parameter, whether the writer or the
application fills it. Petard counts the expected relations of a file and does not read them;
`zed validate` checks them in full.

Schemas are compiled with SpiceDB's own compiler, from SpiceDB v1.57.1, which `petard version`
names. A schema that does not compile stops the run, as a policy that does not parse does, and so
does one that names a type, a relation, a permission or a caveat it does not declare, or that
walks a permission or a wildcard with an arrow. A schema reads its imports from its own
directory, and SpiceDB refuses an import path that holds `..` or is not local
(`pkg/schemadsl/compiler/importer.go:35-50` at v1.57.1).

Nothing outside the paths given is read. The files are opened through an `os.Root`, so a link
that leads out of a directory is refused rather than followed. A `schemaFile` is resolved against
the directory of its validation file, as SpiceDB resolves it
(`pkg/validationfile/loader.go:153-158` at v1.57.1), and one that is absolute or climbs out of the
directory analyzed is refused. So is a validation file that holds a schema and names a
`schemaFile` as well, which SpiceDB refuses too (`pkg/validationfile/loader.go:124-126` at
v1.57.1).

Caveats are evaluated with SpiceDB's own caveat package, in the CEL environment SpiceDB uses, so
`ipaddress` and `in_cidr` behave as they do there. A parameter the context leaves out stays
unknown, and a caveat that depends on it is conditional.

## A running SpiceDB

A running SpiceDB can be named in place of a path, as `spicedb://host:port`, or
`spicedb+insecure://host:port` over plaintext for a local development server without a certificate.
Petard reads the schema over the API, read only, and analyzes it the way it analyzes a `.zed` file
on disk. It also reads a bounded sample of the relationships, so a finding can rest on what the store
holds and not only on the positions the schema generates. It never asks the server to check
anything, and the offline default is untouched: nothing connects unless a path names an endpoint.

```
petard analyze spicedb://localhost:50051
```

This is how a schema that lives only inside a running SpiceDB is analyzed. A schema written from
code, a Go or TypeScript builder, or one assembled at runtime, has no `.zed` file to point at. The
server returns the canonical `.zed` whatever the schema was written as, so petard reads that text and
never parses the host language. A bearer token the server needs is read from `$PETARD_SPICEDB_TOKEN`,
and the insecure scheme also lets that token reach a local server over plaintext.

A live schema has no directory beside it to hold a `writes.yaml`, so a write model for it comes from
`-write-model`. Without one the schema is read as one with no evidence, the same as a bare `.zed`,
and petard proposes the safe gates to start a write model from.

## A run

`fixtures/vulnerable-spicedb` holds a schema of a documents service and a validation file for it,
written by hand with the case and the counter case of `PTD-ZAN-001` in them, and
`fixtures/vulnerable-spicedb/EXPECTED.md` says what an analysis has to find there.
`petard demo spicedb` analyzes it on its own, and `petard demo` beside the policy fixture.

<!-- output of: petard analyze fixtures/vulnerable-spicedb -->
```
2 SpiceDB files
  fixtures/vulnerable-spicedb/schema.zed       4 definitions, 8 relations, 4 permissions, 2 caveats
  fixtures/vulnerable-spicedb/validation.yaml  validation file of fixtures/vulnerable-spicedb/schema.zed, 5 relationships, 9 assertions

Findings
    2  PTD-ZAN-001  A relationship fixes a condition value the check was meant to supply
    1  PTD-ZAN-002  Changing what an exclusion subtracts lifts the deny
    2  PTD-ZAN-003  A wildcard subject grants a relation to every object of a type
    2  PTD-ZAN-004  An arrow links an object to one the coalition holds a permission on
    2  PTD-ZAN-005  Joining a group an object grants to takes on its access
    3  PTD-ZAN-006  A gated write grants to another a right the writer never held
    3  PTD-ZAN-007  A weaker permission gates writing a stronger one into the object
    2  PTD-ZAN-008  A subject writes itself a relation behind an open gate

  document#viewer, user_ip of caveat ip_allowlist  (PTD-ZAN-001)
    written by   anyone may write document#viewer, at fixtures/vulnerable-spicedb/schema.zed:33:3,
                 with ip_allowlist, through POST /api/v1/documents/{id}/viewers
    the check brings user_ip, which the writer may set on the relationship instead, fixing it for every
                 check that goes through
    raises       view and access on document, from conditional to unconditional

  document#editor, now of caveat not_expired  (PTD-ZAN-001)
    written by   whoever holds view may write document#editor, at
                 fixtures/vulnerable-spicedb/schema.zed:32:3, with not_expired, through POST
                 /api/v1/documents/{id}/editors
    the check brings now, which the writer may set on the relationship instead, fixing it for every
                 check that goes through
    raises       edit, view and access on document, from conditional to unconditional

  anyone may write document#viewer, through POST /api/v1/documents/{id}/viewers
    PTD-ZAN-003  a grant to every subject at once
    raises       access and view on document, from no to yes
    PTD-ZAN-006  a grant written for another the writer lacks
    raises       access and view on document, from no to yes
    also         a chain of 2 writes reaches it, not a single step: authority accumulates across the
                 sequence (the agent delegation-chain risk)
    PTD-ZAN-008  written in behind a gate that needs no permission
    raises       access and view on document, from no to yes
```

They are findings because `fixtures/vulnerable-spicedb/writes.yaml` is a write model beside the
schema. The run lists what each file declares, then a count per pattern, then the matches. Two
kinds of finding come out of it.

`PTD-ZAN-001` is the caveat finding, a parameter the check was meant to bring and the writer can
fix instead. Each match names a relation, a parameter and the caveat it belongs to, and under it:

- `written by` is who the write model lets write the relation, and where the schema declares it.
  SpiceDB lets a write carry any parameter of the caveat and the written value wins over the
  check's, so that writer can fix the parameter.
- `the check brings` is the parameter the write model marks the application's, the one the writer
  sets instead.
- `raises` is the permissions the relation feeds, which go from conditional to unconditional once
  the parameter is fixed.

`PTD-ZAN-002` through `PTD-ZAN-008` are the escalation findings, one per kind of decisive write a
coalition can make: changing what an exclusion subtracts, writing a wildcard subject, linking an
object across an arrow, joining a group, writing a grant for another, and writing itself in
behind a gate that is a permission or none. They come under the write rule behind them, the rule
that opens the most first, since a rule is what somebody changes. A raise with another way up comes
back under the rule of that way on the next run. The heading is who the write model lets make the
write, and the endpoint it goes through. Under it:

- the id says which pattern classified the write, and the words beside it what kind it is;
- `raises` is what the write lifts on the object, with the permissions that rise the same way on one
  line;
- `also` is what else is true of it, a chain of writes or a time bound that does not hold.

With `-v` each adds `path`, the writes in order that reach the raise. A run over several schemas adds
`in`, the schema the rule belongs to. `petard explain <id>` has the full account of each pattern,
and `petard why <id>` lays out a single finding as a chain of its own: the writes that reach it,
where each relation is declared, and the command to confirm it with `zed validate`.

These escalations also leave petard as a BloodHound OpenGraph. `petard export` reads the same
schemas and draws each as an edge pathfinding can walk; [concepts.md](concepts.md#the-graph) has
the model.

Without a write model the two `PTD-ZAN-001` matches are candidates instead, read off the
relationships and the checks: a parameter a check of the file supplies and the relationships leave
out is one meant for the check, and the candidate carries the check whose answer rises once a
relationship fixes it. The escalations rest on who writes a relation, which only a write model
says, so with none they are not reported at all.

## The write model it proposes

A relation the write model leaves without a rule is one no coalition can write (section 4.3 of the
definitions), so the run cannot reach a permission through it. Rather than leave that unsaid, petard
proposes a gate: for each such relation it computes the permissions that are safe gates, the ones
that let no coalition raise anything when their holders write the relation, and names them.

<!-- output of: petard analyze fixtures/vulnerable-spicedb -->
```
Relations with no write rule
  folder#parent   can raise 3  safe to gate on view
  folder#viewer   can raise 3  safe to gate on view
  document#owner  can raise 3  safe to gate on edit
```

`document#owner` is set by a service when a document is created; `edit` is a safe gate for it,
because an editor who makes itself owner gains nothing it did not already hold, while a viewer
would gain `edit`. A relation with no safe gate at all is named as such. The gates are checked
together before being proposed, since two writes a coalition can make can raise what neither raises
alone.

The relations come in the order of how many permissions writing each can raise, the most first,
since that answer decides the most; two that raise as many keep the order of the schema. The number
is read off the schema: the permissions that read the relation at all, whether or not a coalition
can get there.

The proposals take a bounded amount of work. On a large schema, or on one where a write can lower a
permission, the run can stop before it has weighed every gate. It then marks each relation it did
not weigh in full, and says how many gates it did not weigh and how many gates shown safe it did not
hold against the others. The findings are not part of that work, and `-quiet` leaves the proposals
out.

`-questions <file>` writes the proposal out as a `relationship-writes` write model, one entry per
relation without a rule in the same order, gated by a safe permission, with what it can raise
above it and the subject and the `via` to fill in. With `-code` as well, the skeleton lists the
write sites found in the source above the entries, to assign each to a `via`.
Confirm the gate the application really uses, then rerun with `-write-model <file>` and it is input
no longer. A run that also reads a policy writes the policy's questions there instead.

## Repeating a witness with zed

The finding says the writer can fix `user_ip`, and `zed validate` shows what that does. Write
Vic's relationship with the address set, which is the write the finding describes:

```
document:roadmap#viewer@user:vic[ip_allowlist:{"cidr":"10.0.0.0/8","user_ip":"10.1.2.3"}]
```

and run zed v1.2.1 on the file:

```
zed validate validation.yaml
```

zed now fails on two assertions: Vic is no longer refused from `192.168.0.1`, and the view is no
longer caveated, since the relationship settles the caveat whatever the check brings.

## Proofs

`-proofs <dir>` writes each escalation as validation files, one for each point of its witness where
something is asked, and `zed validate` passes on them while the escalation is open:

```
petard analyze -proofs proofs fixtures/vulnerable-spicedb
zed validate proofs/ptd-zan-007-document-edit/1-before.yaml proofs/ptd-zan-007-document-edit/2-after.yaml
```

The first lines of each file give the command for its proof. [zanzibar.md](zanzibar.md#proofs) has
what a proof holds and when an escalation has none.

## In a pipeline

A match on a schema with a write model beside it is a finding, which fails a run by default. A
match with no write model is a candidate, which `-fail-on any` fails on:

```
petard analyze -quiet -fail-on any path/to/schemas
```

The exit codes are those of any run: 0 when nothing is above the threshold, 3 when something is,
1 when the analysis could not run, and 2 for a command line that is wrong.
