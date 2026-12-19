# Recipes for WebFlux applications

Tested with real logins on Spring Boot 4.2, 4.1 and 3.5. Imports are left out. `SecurityAudit` and `RoleLookup` stand for the application's own code. Names, paths and scopes are examples.

Do not block in these callbacks. If `SecurityAudit` writes to a database, return its `Mono` as part of the chain instead of calling it in `doOnNext` or `fromRunnable`.

## Chains

```java
@Configuration
@EnableWebFluxSecurity
@EnableReactiveMethodSecurity
class SecurityConfig {

    @Bean
    @Order(1)
    SecurityWebFilterChain api(ServerHttpSecurity http) {
        return http.securityMatcher(ServerWebExchangeMatchers.pathMatchers("/api/**"))
                .authorizeExchange(a -> a
                        .pathMatchers(HttpMethod.GET, "/api/orders/**").hasAuthority("SCOPE_orders.read")
                        .pathMatchers(HttpMethod.POST, "/api/orders/**").hasAuthority("SCOPE_orders.write")
                        .anyExchange().denyAll())
                .oauth2ResourceServer(o -> o.jwt(withDefaults()))
                .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
                .build();
    }

    @Bean
    @Order(2)
    SecurityWebFilterChain web(ServerHttpSecurity http, ReactiveClientRegistrationRepository clients,
            RoleLookup roles, SecurityAudit audit, @Value("${app.session.max-age:PT24H}") Duration maxAge) {
        var oidcLogout = new OidcClientInitiatedServerLogoutSuccessHandler(clients);
        oidcLogout.setPostLogoutRedirectUri("{baseUrl}/");
        var csrfHandler = new XorServerCsrfTokenRequestAttributeHandler();
        csrfHandler.setTokenFromMultipartDataEnabled(true); // only with upload forms
        return http
                .authorizeExchange(a -> a
                        .pathMatchers("/admin/**").access(currentRole(roles, "ADMIN"))
                        .anyExchange().authenticated())
                .oauth2Login(o -> o
                        .authenticationSuccessHandler(new DelegatingServerAuthenticationSuccessHandler(
                                (exchange, user) -> Mono.fromRunnable(
                                        () -> audit.record("login_success", user.getName())),
                                new RedirectServerAuthenticationSuccessHandler()))
                        .authenticationFailureHandler((exchange, e) -> {
                            audit.record("login_failure", "unknown");
                            return new RedirectServerAuthenticationFailureHandler("/login?error")
                                    .onAuthenticationFailure(exchange, e);
                        }))
                .exceptionHandling(e -> e.accessDeniedHandler((exchange, denied) -> exchange.getPrincipal()
                        .doOnNext(user -> audit.record("access_denied", user.getName()))
                        .then(new HttpStatusServerAccessDeniedHandler(HttpStatus.FORBIDDEN)
                                .handle(exchange, denied))))
                .logout(l -> l
                        .logoutHandler(new DelegatingServerLogoutHandler(
                                new SecurityContextServerLogoutHandler(), new WebSessionServerLogoutHandler()))
                        .logoutSuccessHandler((exchange, user) -> {
                            audit.record("logout", user.getName());
                            return oidcLogout.onLogoutSuccess(exchange, user);
                        }))
                .csrf(c -> c.csrfTokenRequestHandler(csrfHandler))
                .addFilterBefore(absoluteSessionTimeout(maxAge), SecurityWebFiltersOrder.HTTP_HEADERS_WRITER)
                .build();
    }
}
```

- **Events**: WebFlux publishes no Spring events for login, failed login, logout or refused access. Listeners as in servlet applications never run. Hence the handlers.
- **Logout**: by default only the user is removed from the session, and other session data stays. `logoutHandler(...)` replaces the default handler, so name both.
- The last chain has no `securityMatcher`, so it covers everything else. Add rules for actuator and static files if there are any.
- CSRF protection stays on in the API chain. Requests with a bearer token are exempt automatically.
- Register the address behind `{baseUrl}/` as a logout address at the provider.
- Record role changes and administrative actions where they happen, with the person who acted.

## Current roles

```java
static ReactiveAuthorizationManager<AuthorizationContext> currentRole(RoleLookup roles, String role) {
    return (user, context) -> user.filter(Authentication::isAuthenticated)
            .flatMap(u -> roles.hasRole(u.getName(), role)) // Mono<Boolean>
            .defaultIfEmpty(false)
            .map(AuthorizationDecision::new);
}
```

`getName()` is the `sub` claim unless `user-name-attribute` is set. With several providers, include the issuer in the lookup. A cache may keep the answer no longer than `authorization.maxPermissionStaleness`.

## Object-level check

```java
@GetMapping("/orders/{id}")
@PreAuthorize("@orderAccess.isOwner(#id, authentication)") // returns Mono<Boolean>
Mono<Order> order(@PathVariable("id") String id) { ... }
```

The method called from the expression must be `public`. The annotated method must return a `Mono` or `Flux`. The annotation has no effect without `@EnableReactiveMethodSecurity` and on calls within the same class.

## Maximum session lifetime

```java
static WebFilter absoluteSessionTimeout(Duration maxAge) {
    return (exchange, chain) -> exchange.getSession()
            .filter(s -> s.isStarted() && s.getCreationTime().plus(maxAge).isBefore(Instant.now()))
            .flatMap(WebSession::invalidate)
            .then(Mono.defer(() -> chain.filter(exchange)));
}
```

Do not make it a bean: every `WebFilter` bean also runs outside the chain. The time counts from the creation of the session, which can be shortly before the login. The user's session at the provider may still be active; then a new login needs no password.

## CSRF protection

It is on by default. If it was disabled, remove that line and then repair the callers. Thymeleaf adds the token to each form with `th:action`, without an extra library, but WebFlux has to put it into the model first:

```java
@ControllerAdvice
class CsrfAdvice {

    @ModelAttribute
    Mono<CsrfToken> csrfToken(ServerWebExchange exchange) {
        Mono<CsrfToken> token = exchange.getAttributeOrDefault(CsrfToken.class.getName(), Mono.empty());
        return token.doOnSuccess(t -> {
            if (t != null) {
                exchange.getAttributes().put(CsrfRequestDataValueProcessor.DEFAULT_CSRF_ATTR_NAME, t);
            }
        });
    }
}
```

- **Uploads**: the token is not read from `multipart/form-data` unless `setTokenFromMultipartDataEnabled(true)` is set on the request handler, as in the chain above.
- **Scripts**: send the token in the `X-CSRF-TOKEN` header. Read it from a form or a `<meta>` element.
- **Single-page app**: there is no `spa()` shortcut as in servlet applications. Use `CookieServerCsrfTokenRepository.withHttpOnlyFalse()` and follow the reference documentation.
- **State-changing GET endpoints** are not protected. Change them to POST. This includes logout links.

## PKCE with Spring Security 6

Not needed from version 7.

```java
var resolver = new DefaultServerOAuth2AuthorizationRequestResolver(clients);
resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
http.oauth2Login(o -> o.authorizationRequestResolver(resolver));
```

## Signing keys

WebFlux keeps the provider's signing keys until a token with an unknown key ID arrives. A withdrawn key therefore stays valid. Creating the decoder anew after `keys.jwksCacheMaxAge` solves this.

ID tokens:

```java
@Bean
ReactiveJwtDecoderFactory<ClientRegistration> idTokenDecoderFactory() {
    Mono<ReactiveOidcIdTokenDecoderFactory> current =
            Mono.fromSupplier(ReactiveOidcIdTokenDecoderFactory::new).cache(Duration.ofHours(1));
    return registration -> token -> current.flatMap(f -> f.createDecoder(registration).decode(token));
}
```

Access tokens. This bean replaces Spring Boot's decoder, so it has to check issuer and audience itself:

```java
@Bean
ReactiveJwtDecoder jwtDecoder(
        @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuer,
        @Value("${spring.security.oauth2.resourceserver.jwt.audiences}") String audience) {
    Mono<ReactiveJwtDecoder> current = Mono.<ReactiveJwtDecoder>fromCallable(() -> {
                var decoder = NimbusReactiveJwtDecoder.withIssuerLocation(issuer).build();
                decoder.setJwtValidator(JwtValidators.createDefaultWithValidators(
                        new JwtIssuerValidator(issuer), new JwtAudienceValidator(audience)));
                return decoder;
            })
            .subscribeOn(Schedulers.boundedElastic())
            .cache(decoder -> Duration.ofHours(1), error -> Duration.ZERO, () -> Duration.ZERO);
    return token -> current.flatMap(decoder -> decoder.decode(token));
}
```

`createDefaultWithValidators` keeps the check of the expiry time. Errors are not cached, so that a short outage of the provider does not block the API for an hour. Both decoders accept RS256 only unless configured otherwise; compare with what the provider uses and with `keys.allowedSigningAlgorithms`.
