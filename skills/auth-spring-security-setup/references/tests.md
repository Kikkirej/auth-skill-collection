# Tests

## What to test

| Change | Test |
| --- | --- |
| Access rule | Anonymous, signed in without the role, and with the role. At least one unknown path is refused. |
| Object-level check | Another user with the same role gets 403 or 404 |
| Token validation | Wrong issuer, wrong audience and expired token each give 401; missing scope gives 403 |
| CSRF | POST without token gives 403, with token it works. Include uploads and scripts. |
| Login | Redirect contains `code_challenge_method=S256`, `nonce` and `state`; an ID token from another issuer is refused |
| Logout | The old session no longer works; the redirect goes to the provider |
| Session limit | A session in constant use ends as well |
| Role change | Same session: access before, 403 after the role is withdrawn |
| Session cookie | Name and attributes in `Set-Cookie` |
| Security events | An entry with event and user for login, failed login, logout and refused access |

## Tools and their limits

`oidcLogin()`, `jwt()`, `mockOidcLogin()` and `mockJwt()` put a finished user into the request. They test **access rules only**: login, token validation and authorities mapping do not run. A test with `jwt()` passes even if the audience is never checked.

For login and token validation, run the application on a random port against a small provider in the test. The JDK's `HttpServer` with Nimbus (already there through Spring Security) is enough: serve `/.well-known/openid-configuration`, `/jwks` and `/token`, and sign tokens with a generated key. Start it before the application context and pass its address with `@DynamicPropertySource`. If the project already uses Testcontainers, a container with the real provider works too.

Create test keys at runtime. Do not commit any.

## Servlet

```java
@SpringBootTest
class AccessRulesTest {

    MockMvc mvc;

    @BeforeEach
    void setUp(@Autowired WebApplicationContext context) {
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void withdrawnRoleStopsWorking() throws Exception {
        // The session still has the role from the login.
        var alice = oidcLogin().idToken(t -> t.subject("alice"))
                .authorities(new SimpleGrantedAuthority("ROLE_ADMIN"));
        roles.grant("alice", "ADMIN");
        mvc.perform(get("/admin/users").with(alice)).andExpect(status().isOk());
        roles.withdraw("alice", "ADMIN");
        mvc.perform(get("/admin/users").with(alice)).andExpect(status().isForbidden());
    }

    @Test
    void postNeedsCsrfToken() throws Exception {
        mvc.perform(post("/save").with(oidcLogin())).andExpect(status().isForbidden());
        mvc.perform(post("/save").with(oidcLogin()).with(csrf())).andExpect(status().isOk());
    }

    @Test
    void apiNeedsScope() throws Exception {
        mvc.perform(get("/api/orders")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/orders").with(jwt())).andExpect(status().isForbidden());
        mvc.perform(get("/api/orders").with(jwt().authorities(new SimpleGrantedAuthority("SCOPE_orders.read"))))
                .andExpect(status().isOk());
    }
}
```

## WebFlux

```java
@BeforeEach
void setUp(@Autowired ApplicationContext context) {
    web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).configureClient().build();
}

@Test
void postNeedsCsrfToken() {
    web.mutateWith(mockOidcLogin()).post().uri("/save").exchange().expectStatus().isForbidden();
    web.mutateWith(mockOidcLogin()).mutateWith(csrf()).post().uri("/save").exchange().expectStatus().isOk();
}
```

The other tests work in the same way with `mockOidcLogin()` and `mockJwt()`.

## Session limit

Make the limit a property so that a test can set it to a few seconds. Keep requests going during that time; otherwise the test may only prove the idle timeout.
