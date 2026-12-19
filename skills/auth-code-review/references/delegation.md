# Delegating to specialised skills

A specialised skill knows its framework's defaults and pitfalls better than a generic review. Use it where it applies, and review the rest yourself.

## Finding a specialised skill

1. List the skills your agent has loaded or installed. Look for names starting with `auth-` that end in `-review` or `-check`, and read their `description`.
2. A skill applies if its description names a technology you found in the review (framework, product, file type such as a realm export) and the task is a review. Skills that set something up (`-setup`) or only explain (`auth-oidc-basics`, `auth-policy`) are not reviewers: do not run them.
3. Do not guess from the name alone. If two skills fit, take the one with the narrower description.

Known specialised skills of this collection:

| Technology found | Skill | Covers |
| --- | --- | --- |
| Spring or Spring Boot with Spring Security | `auth-spring-security-review` | the Spring part of the application |
| Keycloak realm exports in the repository or from the user | `auth-keycloak-config-review` | the realm configuration |
| A running Keycloak server, if the user gives a URL and agrees to requests | `auth-keycloak-external-check` | what is visible from outside |
| Any other running OIDC provider, if the user gives its issuer URL and agrees to requests | `auth-oidc-external-check` | discovery document, keys, TLS and a client, as seen from outside |

Other skills, from this or another collection, may exist. Use the rule above, not this table alone.

## Handing over

- **Per part, not per project.** A project with a Spring backend and a Node.js frontend server gets the Spring skill for the backend, and your own review for the frontend server.
- **Same policy, same report conventions.** Give the specialised skill the policy files and scopes you resolved, the output path for its report (a different file name from yours, next to yours) and, if one exists, the earlier report and `.auth-exceptions`.
- **Let it do its work in full.** Do not repeat its checks. Do not shorten them either: its report is the evidence for that part.
- **Read its report.** Take its result, counts, findings and policy entries into section 1 to 3 of your report. Keep its IDs in the form `<skill short name>:P1`, such as `spring:F2`, and refer to its report file. Do not copy findings word for word; link to the report.
- **Add what it does not see.** After the handover, check what the specialised skill leaves out: other modules and languages, code outside its framework (a hand-written token check in a utility class), gateways and infrastructure files, and how its part fits with the others (for example a service that trusts a header which the gateway does not set).
- **Count it once.** A problem reported by the specialised skill is not reported again as your own finding. If your review shows the specialised report is wrong, say so in one line and give the evidence.
- **Report what you used.** Section 1 of the report lists which skills were used for which part, with their versions, and which parts were reviewed without one.

## If the agent cannot run another skill

If you cannot invoke it (the skill is not installed, or the agent cannot run a skill from within a skill), do not pretend it ran. Tell the user which skill would fit and offer to run it next. Review the part yourself in the meantime, using the documentation as described in the workflow, and note in the report that a specialised review is recommended.

## If there is none

Read the framework's documentation as described in the workflow. Treat the first review of an unfamiliar framework with care: say in the limits that no specialised skill exists, and which documentation pages you relied on. If you find yourself reviewing the same framework again and again, suggest to the user that a specialised skill for it would be worth writing.
