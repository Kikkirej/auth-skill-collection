# Recipes for servlet applications

Tested with real logins on Spring Boot 4.2, 4.1 and 3.5. Imports are left out. `SecurityAudit` and `RoleLookup` stand for the application's own code. Names, paths and scopes are examples.

## Chains

```java
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
class SecurityConfig {

    @Bean
    @Order(1)
    SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http.securityMatcher("/api/**")
                .authorizeHttpRequests(a -> a
                        .requestMatchers(HttpMethod.GET, "/api/orders/**").hasAuthority("SCOPE_orders.read")
                        .requestMatchers(HttpMethod.POST, "/api/orders/**").hasAuthority("SCOPE_orders.write")
                        .anyRequest().denyAll())
                .oauth2ResourceServer(o -> o.jwt(withDefaults()))
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain web(HttpSecurity http, ClientRegistrationRepository clients, RoleLookup roles,
            SecurityAudit audit, @Value("${app.session.max-age:PT24H}") Duration maxAge) throws Exception {
        var logout = new OidcClientInitiatedLogoutSuccessHandler(clients);
        logout.setPostLogoutRedirectUri("{baseUrl}/");
        return http
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/admin/**").access(currentRole(roles, "ADMIN"))
                        .anyRequest().authenticated())
                .oauth2Login(o -> o.failureHandler(loginFailure(audit)))
                .logout(l -> l.logoutSuccessHandler(logout))
                .addFilterBefore(new AbsoluteSessionTimeoutFilter(maxAge), SecurityContextHolderFilter.class)
                .build();
    }
}
```

- The last chain has no `securityMatcher`, so it covers everything else.
- CSRF protection stays on in the API chain as well. Requests with a bearer token are exempt automatically.
- An own chain replaces all of Spring Boot's. Add rules for actuator and static files if there are any.
- Register the address behind `{baseUrl}/` as a logout address at the provider.

## Current roles

```java
static AuthorizationManager<RequestAuthorizationContext> currentRole(RoleLookup roles, String role) {
    AuthorizationManager<RequestAuthorizationContext> lookup =
            (user, context) -> new AuthorizationDecision(roles.hasRole(user.get().getName(), role));
    return AuthorizationManagers.allOf(AuthenticatedAuthorizationManager.authenticated(), lookup);
}
```

`getName()` is the `sub` claim unless `user-name-attribute` is set. With several providers, include the issuer in the lookup. A cache may keep the answer no longer than `authorization.maxPermissionStaleness`.

## Object-level check

```java
@GetMapping("/orders/{id}")
@PreAuthorize("@orderAccess.isOwner(#id, authentication)")
Order order(@PathVariable("id") String id) { ... }
```

The method called from the expression must be `public`, otherwise the request ends with status 500. The annotation has no effect without `@EnableMethodSecurity`, on private methods and on calls within the same class.

## Maximum session lifetime

```java
/** Not a bean: Spring Boot would also register it outside the chain. */
class AbsoluteSessionTimeoutFilter extends OncePerRequestFilter {

    private final Duration maxAge;

    AbsoluteSessionTimeoutFilter(Duration maxAge) {
        this.maxAge = maxAge;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        HttpSession session = request.getSession(false);
        if (session != null
                && Instant.ofEpochMilli(session.getCreationTime()).plus(maxAge).isBefore(Instant.now())) {
            session.invalidate();
        }
        chain.doFilter(request, response);
    }
}
```

It must run before `SecurityContextHolderFilter`, so that the request continues without a user. The time counts from the creation of the session, which can be shortly before the login. The user's session at the provider may still be active; then a new login needs no password.

## CSRF protection

It is on by default. If it was disabled, remove that line and then repair the callers:

- **Thymeleaf**: forms with `th:action` get the token automatically, also uploads. No extra library is needed. Forms with a plain `action` do not.
- **Scripts in server-rendered pages**: put the token into the page (`<meta name="_csrf" th:content="${_csrf.token}">`) and send it in the `X-CSRF-TOKEN` header.
- **Single-page app**: `csrf(c -> c.spa())` from Spring Security 7. It sends the token in a cookie that scripts can read. For 6.x, follow the section about single-page applications in the reference documentation.
- **State-changing GET endpoints** are not protected. Change them to POST. This includes logout links.

## PKCE with Spring Security 6

Not needed from version 7.

```java
var resolver = new DefaultOAuth2AuthorizationRequestResolver(clients, "/oauth2/authorization");
resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
http.oauth2Login(o -> o.authorizationEndpoint(e -> e.authorizationRequestResolver(resolver)));
```

## Security events

```java
static AuthenticationFailureHandler loginFailure(SecurityAudit audit) {
    var redirect = new SimpleUrlAuthenticationFailureHandler("/login?error");
    return (request, response, exception) -> {
        audit.record("login_failure", "unknown");
        redirect.onAuthenticationFailure(request, response, exception);
    };
}

@Component
class SecurityEventListener {

    private final SecurityAudit audit;

    SecurityEventListener(SecurityAudit audit) {
        this.audit = audit;
    }

    @EventListener
    void login(InteractiveAuthenticationSuccessEvent event) {
        audit.record("login_success", event.getAuthentication().getName());
    }

    @EventListener
    void logout(LogoutSuccessEvent event) {
        audit.record("logout", event.getAuthentication().getName());
    }

    @EventListener
    void denied(AuthorizationDeniedEvent<?> event) {
        Authentication user = event.getAuthentication().get();
        if (!(user instanceof AnonymousAuthenticationToken)) {
            audit.record("access_denied", user.getName());
        }
    }
}
```

- **A failed OIDC login publishes no event**, so a listener for `AbstractAuthenticationFailureEvent` stays silent. Hence the failure handler.
- `AuthorizationDeniedEvent` is also published for each anonymous visitor who is sent to the login.
- Record role changes and administrative actions where they happen, with the person who acted. Never log tokens or the query string of the login callback.

## Signing keys

Nothing to do for `keys.jwksCacheMaxAge` of 5 minutes or more: Spring's decoder fetches the keys again after about 5 minutes. A stricter value, or an own `Cache` in the decoder, needs attention.
