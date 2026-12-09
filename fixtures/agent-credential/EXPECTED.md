# What the analysis has to find in the agent-credential fixture

The fixture is an agent platform whose sessions act for workload identities and
call tools, and whose tools hold a stored credential a maintainer may read. It is
not real. It is in OpenFGA under `openfga/`: the model in `model.fga`, the store and
its checks in `store.fga.yaml`, the write model in `writes.yaml`, and the identity
map in `identities.yaml`, which says that a principal of the platform is a service
principal of Microsoft Entra ID, the one whose `objectid` is the subject's id.

The model is sound on its own: a session calls a tool it is registered to call, an
observer may audit a tool without calling it, and a maintainer configures a tool and
reads the credential stored on it. The defect is in the write model, in two rules
that compose:

- any session may register a sub-session it spawns as a caller of any tool, so a
  sub-agent is delegated a tool the delegating side never held;
- whoever can invoke a tool may add itself as a maintainer, so the weaker permission
  writes the stronger relation in, and a maintainer reads the credential stored on
  the tool.

```
petard analyze fixtures/agent-credential/openfga
petard export -out petard.json fixtures/agent-credential/openfga
```

## The findings

Three kinds of escalation, each a relation a coalition raises on an object it did
not start out holding, through the write the row names.

| ID | Category | Decisive write | Raises |
|---|---|---|---|
| `PTD-ZAN-006` | DELEGATION-NOT-NARROWED | write `tool#caller` for a session, which anyone may do | `audit`, `caller`, `invoke` on `tool` |
| `PTD-ZAN-007` | SPLIT-GRANT | write `tool#maintainer` for itself, gated on holding `invoke` | `configure`, `maintainer` on `tool` |
| `PTD-ZAN-005` | ASSUMABLE-IDENTITY | write `tool#maintainer` for itself, gated on holding `invoke` | `read` on `credential` |

The last two share a decisive write: adding oneself as a maintainer raises
`configure` on the tool (the split grant) and, because the credential grants `read`
to the tool's maintainers, `read` on the credential (the group the coalition joins).

Each rests on the write model, which says who writes a relation. With no
`writes.yaml` the escalations are not reported at all, since who writes a relation is
nowhere in the model.

## The chain to the credential

The named assistant is a workload identity that may only audit the deploy tool. It
raises `read` on `credential:prod-api-key` in a chain of two writes: it delegates its
own session a caller of the deploy tool, which gives it `invoke`, and then writes
itself a maintainer, which gives it `configure` and the credential. A coalition
starting from nothing reaches the same credential in three writes, spawning a session
first. Either way authority accumulates across the chain, which the report names as
the delegation-chain aspect.

OpenFGA carries no expiration, so the stale-authority aspect does not apply here.

## The graph

| Edge | From | To |
|---|---|---|
| `PTD_CanEscalateTo`, `read` | the assistant's principal | `CREDENTIAL:PROD-API-KEY` |
| `PTD_CanEscalateTo`, `configure`, `maintainer` | the assistant's principal | `TOOL:DEPLOY` |
| `PTD_ActsAs` | the `AZServicePrincipal` whose `objectid` is the assistant's id | the assistant's principal |
| `PTD_ActsAs` | the `AZServicePrincipal` whose `objectid` is the releaser's id | the releaser's principal |

The attacker the analysis supposes reaches the same credential and has its own
`PTD_CanEscalateTo` and no `PTD_ActsAs`: it stands for any account and is nobody's.

## In BloodHound

Loaded into BloodHound next to a directory collection that holds the assistant's
account, the export's `PTD_ActsAs` and `PTD_CanEscalateTo` edges join the account to
the escalation by `objectid`, so pathfinding reaches the production credential from
whoever can take over that account. Petard reads only `openfga/`, never the directory
collection.

## Where this sits

The shape has a name in the agent-era lists. The OWASP Top 10 for Agentic Applications
(2026) calls it ASI03, Identity and Privilege Abuse: an agent, or a session acting for one,
ends up with authority it was never granted. That page maps ASI03 one to one to T3
Privilege Compromise in the OWASP ASI Threats and Mitigations taxonomy, and calls it the
agentic evolution of Excessive Agency (LLM06:2025). The delegation that does not narrow and
the self-granted maintainer are two ways the authority accrues.

The actor is a non-human identity, and the OWASP Non-Human Identities Top 10 (2025) names
the two concerns the fixture turns on: NHI5:2025 Overprivileged NHI, the assistant reaching
well past the audit it was given, and NHI7:2025 Long-Lived Secrets, the stored credential
the path ends on.

Petard reports the mechanism, the PTD-ZAN categories above, not these labels. The labels
say where the mechanism sits.

## How it is held

The test suite holds this file to OpenFGA v1.23.0, with a server running in the test
process and nothing reached over a network:

```
go test ./internal/zanzibar/openfga -run TestAgentCredential
```

`TestAgentCredentialFixture` asserts the three patterns above and that the named
assistant raises `read` on the credential in a chain of two writes.
`TestAgentCredentialFixtureChecksHoldOnCheck` asks `Check` for the checks of the store
file. `TestAgentCredentialFixtureWitnessHoldsOnCheck` makes the writes of every
escalation the engine finds on a real store, and `Check` does not allow the relation
before them and allows it after.
