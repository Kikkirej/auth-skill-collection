# Delegating to specialised skills

A specialised skill knows its framework's defaults and pitfalls better than a generic review. Use it where it applies, and review the rest yourself.

## Finding a specialised skill

1. List the skills your agent has loaded or installed. In this collection, reviewers have names that start with `auth-` and end in `-review` or `-check`. Skills from elsewhere can have any name. Read the `description` of each candidate.
2. A skill applies if its description names a technology you found in the review (framework, product, file type such as a realm export) and the task is a review. Skills that set something up (`-setup`) or only explain (`auth-oidc-basics`, `auth-policy`) are not reviewers: do not run them.
3. Do not guess from the name alone. If two skills fit the same part, take the one with the narrower description. Use both only if they look at different things, such as a realm export and the running server.
4. Never delegate to `auth-code-review` itself, or to another general review skill. A specialised skill does not hand work back to this one or on to a further skill: if it suggests that, take the part back and decide here.

Known specialised skills of this collection:

| Technology found | Skill | Covers |
| --- | --- | --- |
| Spring or Spring Boot with Spring Security | `auth-spring-security-review` | the Spring part of the application |
| Keycloak realm exports in the repository or from the user | `auth-keycloak-config-review` | the realm configuration |
| A running Keycloak server, if the user gives a URL and agrees to requests | `auth-keycloak-external-check` | what is visible from outside |
| Any other running OIDC provider, if the user gives its issuer URL and agrees to requests | `auth-oidc-external-check` | discovery document, keys, TLS and a client, as seen from outside |

Other skills, from this or another collection, may exist. Use the rule above, not this table alone.

### Skills from elsewhere

You do not know how carefully a skill from outside this collection was written. Before using one:

- Tell the user its name, where it comes from and which part it would review, and ask. Without a yes, review the part yourself.
- Read its instructions first. It must only review: do not use it if it changes code or configuration, or sends project content to another service. The ground rules of this review apply to it as well.
- Open the code for each error it reports, and for a sample of the rest, before you take them over. If its levels differ from the severity table in `SKILL.md`, rate the finding with that table and say so.

## Handing over

- **Per part, not per project.** A project with a Spring backend and a Node.js frontend server gets the Spring skill for the backend, and your own review for the frontend server.
- **Same policy, same report conventions.** Give the specialised skill the policy files and scopes you resolved, the output path for its report (a different file name from yours, next to yours) and, if one exists, the earlier report and `.auth-exceptions`.
- **Let it do its work in full.** Do not repeat its checks. Do not shorten them either: its report is the evidence for that part.
- **Read its report.** Take its result, counts, findings and policy entries into section 1 to 3 of your report. Keep its IDs in the form `<skill short name>:P1`, such as `spring:F2`, and refer to its report file. Do not copy findings word for word; link to the report.
- **Add what it does not see.** After the handover, check what the specialised skill leaves out: other modules and languages, code outside its framework (a hand-written token check in a utility class), gateways and infrastructure files, and how its part fits with the others (for example a service that trusts a header which the gateway does not set).
- **Correct it openly.** If your review shows that the specialised report is wrong, say so in one line and give the evidence.
- **Report what you used.** Section 1 of the report lists which skills were used for which part, with their versions, and which parts were reviewed without one.

## Merging the results

Do this after all parts are reviewed, before you count.

### Duplicates

Two findings are the same if one fix removes both. Compare your own findings with those of every specialised skill, and the specialised skills with each other: a client without required PKCE can appear in the review of the realm export and in the external check.

- Count the problem once, at the higher severity, under one ID. Name the other IDs and reports next to it. Prefer the ID of the report that shows the cause.
- It counts as accepted only if every one of these findings is accepted.
- The same mistake in two applications needs two fixes, so it is two findings.

### Policy status

An entry gets one status for the whole project, the worst of all parts it applies to: *Not met*, then *Not verifiable*, then *Met*. It is *Not applicable* only if that holds for every part. An entry that a specialised skill should have checked but does not mention is *Not verifiable*. Name the parts that cause the status, for example "Not met in `web`, met in `api`". Treat the fixed rules the same way.

If one part cannot verify an entry but another shows the effective value, use that value. Example: the code does not show the lifetime of access tokens, but the realm export does. This works only if the export is the configuration used in production.

### Accepted risks

All review skills share one `.auth-exceptions`, and each sees only its own part. Collect the keys of all reports first, then match the entries. Only this review may say that an entry has no matching finding: disregard that remark in a specialised report if the entry belongs to another part. If the responsible part was not reviewed in full, write "not checked" instead.

## Where the parts meet

No specialised skill sees both sides. Compare them yourself, and report a mismatch as your own finding:

| Compare | Look for |
| --- | --- |
| Audience of issued tokens and the audience each API accepts | an API that accepts tokens meant for another service |
| Issuer and algorithms at the provider and in each validator | different environments mixed, or a validator that accepts more than the provider uses |
| Roles, groups and scopes at the provider and in the code | names that exist on one side only, or mean something different |
| Registered redirect and logout URIs and the real callback routes | URIs of removed or foreign applications, patterns wider than the routes |
| Session and token lifetimes, and logout | a session that outlives the login at the provider, or a logout that ends only one of the two |
| What the gateway checks or sets and what the service trusts | headers that a client can set, or a service that can be reached without the gateway |

If only one side is available, the point is not verifiable. Name who can check it.

## If a skill stops halfway

A skill can fail, write no report or leave areas out. Compare its report with what you asked for:

- Keep the findings it has proven. Review the areas it left out yourself, or list them in the limits.
- Never treat an unchecked area as passed, and never read a short report as a clean result.
- If errors could be hidden in what nobody checked, say so next to the result in the summary.
- Mark the part as "incomplete" in the table of section 1, with the reason.

## If the agent cannot run another skill

If you cannot invoke it (the skill is not installed, or the agent cannot run a skill from within a skill), do not pretend it ran. Tell the user which skill would fit and offer to run it next. Review the part yourself in the meantime, using the documentation as described in the workflow, and note in the report that a specialised review is recommended.

## If there is none

Read the framework's documentation as described in the workflow. Treat the first review of an unfamiliar framework with care: say in the limits that no specialised skill exists, and which documentation pages you relied on. If you find yourself reviewing the same framework again and again, suggest to the user that a specialised skill for it would be worth writing.

## After the report

This review changes nothing. If a finding has a follow-up that another skill covers, name that skill as the next step, at most three in total. Start it only if the user asks, and give it the report.

| Finding | Skill |
| --- | --- |
| Fixes in a Spring application | `auth-spring-security-setup` |
| Permissions without a clear model, or rules that contradict each other | `auth-authz-design` |
| Weak recovery, second factor or linking of accounts | `auth-account-design` |
| Requirements that nobody has written down, or a policy value that does not fit | `auth-policy` |

Suggest only installed skills, or say that the skill has to be installed first.
