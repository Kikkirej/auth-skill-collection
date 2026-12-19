# Standard references

Use only numbers from this table, at most two per finding, and only if they fit the actual problem. If none fits, write "-". Never add numbers from memory: some well-known ones, such as CWE-613, are deprecated.

CWE is the [Common Weakness Enumeration](https://cwe.mitre.org). ASVS means the sections of the [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/) **5.0.0**; the numbers differ from version 4. A section shows where the topic belongs. It does not say that a specific requirement was tested, so do not claim ASVS compliance.

| Problem | CWE | ASVS 5.0.0 |
| --- | --- | --- |
| Endpoint without authentication | CWE-306 | V8.3 |
| Missing authorization rule or ineffective annotation | CWE-862 | V8.3 |
| Wrong authorization rule, order or matcher | CWE-863 | V8.3 |
| Missing check on the object or tenant | CWE-639 | V8.2 |
| Role or identity taken from an untrusted header or parameter | CWE-290, CWE-807 | V8.3 |
| Request sets fields such as role or owner | CWE-915 | - |
| User input in an expression or template language | CWE-917 | - |
| Token signature not verified | CWE-347 | V9.1 |
| Issuer, audience or token type not checked | - | V9.2 |
| OAuth client: PKCE, `state`, token handling | - | V10.2 |
| OIDC login: ID token, `nonce`, user matching | - | V10.5 |
| Resource server | - | V10.3 |
| Authorization server | - | V10.4 |
| CSRF protection missing | CWE-352 | V3.5 |
| CORS too open | CWE-942 | V3.4 |
| Framing not restricted | CWE-1021 | V3.4 |
| Session fixation | CWE-384 | V7.2 |
| Session timeout missing or too long | CWE-1463 | V7.3 |
| Session survives logout | CWE-1465 | V7.4 |
| Session survives a password or factor change | CWE-1466 | V7.4 |
| Withdrawn role or access still works | CWE-863 | V7.4 |
| Cookie without `Secure` | CWE-614 | V3.3 |
| Cookie without `HttpOnly` | CWE-1004 | V3.3 |
| Cookie `SameSite` | CWE-1275 | V3.3 |
| Open redirect | CWE-601 | - |
| Secret or password in the repository | CWE-798 | V13.3 |
| Signing or encryption key in the repository | CWE-321 | V13.3 |
| Secret stored unprotected elsewhere | CWE-312 | V13.3 |
| Default credentials | CWE-1392 | V6.3 |
| Password stored in plain text | CWE-256 | V11.4 |
| Password hash too fast | CWE-916 | V11.4 |
| Password rules | CWE-521 | V6.2 |
| No limit on login attempts | CWE-307 | V6.3 |
| Response reveals whether an account exists | CWE-204 | V6.3 |
| Weak recovery process | CWE-640 | V6.4 |
| Missing or weak second factor | - | V6.5 |
| Self-made authentication scheme | CWE-1390 | - |
| Secret compared in variable time | CWE-208 | V11.2 |
| Predictable key or token | CWE-338 | V11.5 |
| Request can be replayed | CWE-294 | - |
| Secret in the URL | CWE-598 | - |
| Secret in logs | CWE-532 | V16.2 |
| Security events not logged | CWE-778 | V16.3 |
| Logs can be changed | - | V16.4 |
| Error details in responses | CWE-209 | V16.5 |
| Management endpoint, version or debug information exposed | CWE-497 | V13.4 |
| Debug feature active in production | CWE-489 | V13.4 |
| Certificate check disabled | CWE-295 | V12.3 |
| Unencrypted connection | CWE-319 | V12.2 |
| Version without security fixes | CWE-1104 | - |
| Dependency with a known vulnerability | CWE-1395 | - |
