package com.example.iamlab.config;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.Set;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.web.AuthenticatedPrincipalOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.ClientRegistrations;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.oidc.user.OidcUserAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;

@Configuration
public class SecurityConfiguration {

    private static final RequestMatcher API_REQUEST_MATCHER =
            request -> request.getServletPath().startsWith("/api/");

    @Bean
    @ConditionalOnProperty(prefix = "iam.pingone", name = "enabled", havingValue = "true")
    ClientRegistrationRepository clientRegistrationRepository(PingOneProperties properties) {
        requireConfiguredValue(properties.getIssuerUri(), "PINGONE_ISSUER_URI");
        requireConfiguredValue(properties.getClientId(), "PINGONE_CLIENT_ID");
        requireConfiguredValue(properties.getClientSecret(), "PINGONE_CLIENT_SECRET");

        var registrationBuilder = ClientRegistrations
                .fromIssuerLocation(properties.getIssuerUri())
                .registrationId("pingone")
                .clientId(properties.getClientId())
                .clientSecret(properties.getClientSecret())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}");
        if (properties.isRequestRefreshToken()) {
            registrationBuilder.scope("openid", "profile", "email", "offline_access");
        } else {
            registrationBuilder.scope("openid", "profile", "email");
        }
        ClientRegistration registration = registrationBuilder.build();

        return new InMemoryClientRegistrationRepository(registration);
    }

    @Bean
    @ConditionalOnProperty(prefix = "iam.pingone", name = "enabled", havingValue = "true")
    JwtDecoder jwtDecoder(PingOneProperties properties) {
        requireConfiguredValue(properties.getIssuerUri(), "PINGONE_ISSUER_URI");
        return JwtDecoders.fromIssuerLocation(properties.getIssuerUri());
    }

    @Bean
    @ConditionalOnProperty(prefix = "iam.pingone", name = "enabled", havingValue = "true")
    OAuth2AuthorizedClientService authorizedClientService(
            ClientRegistrationRepository registrations) {
        return new InMemoryOAuth2AuthorizedClientService(registrations);
    }

    @Bean
    @ConditionalOnProperty(prefix = "iam.pingone", name = "enabled", havingValue = "true")
    OAuth2AuthorizedClientRepository authorizedClientRepository(
            OAuth2AuthorizedClientService authorizedClients) {
        return new AuthenticatedPrincipalOAuth2AuthorizedClientRepository(authorizedClients);
    }

    @Bean
    @ConditionalOnProperty(prefix = "iam.pingone", name = "enabled", havingValue = "true")
    OAuth2AuthorizedClientManager authorizedClientManager(
            ClientRegistrationRepository registrations,
            OAuth2AuthorizedClientService authorizedClients) {
        var manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, authorizedClients);
        manager.setAuthorizedClientProvider(
                OAuth2AuthorizedClientProviderBuilder.builder().refreshToken().build());
        return manager;
    }

    @Bean
    @ConditionalOnProperty(prefix = "iam.pingone", name = "enabled", havingValue = "true")
    SecurityFilterChain pingOneSecurityFilterChain(
            HttpSecurity http,
            ClientRegistrationRepository registrations,
            OAuth2AuthorizedClientRepository authorizedClientRepository,
            GrantedAuthoritiesMapper authoritiesMapper,
            PingOneProperties properties) throws Exception {
        http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/", "/error", "/favicon.ico").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/me").authenticated()
                        .requestMatchers("/api/step-up").access(new StepUpAuthorizationManager(properties.getStepUpAcr()))
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .requestMatchers("/api/**").authenticated()
                        .anyRequest().permitAll())
                .oauth2Login(oauth2 -> oauth2
                        .defaultSuccessUrl("/", true)
                        .authorizedClientRepository(authorizedClientRepository)
                        .authorizationEndpoint(authorization -> authorization
                                .authorizationRequestResolver(new StepUpAuthorizationRequestResolver(
                                        registrations, properties.getStepUpAcr())))
                        .userInfoEndpoint(userInfo -> userInfo.userAuthoritiesMapper(authoritiesMapper)))
                .oauth2ResourceServer(resourceServer -> resourceServer
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthenticationConverter(properties))))
                .exceptionHandling(exceptions -> exceptions
                        .defaultAuthenticationEntryPointFor(
                                new BearerTokenAuthenticationEntryPoint(),
                                API_REQUEST_MATCHER)
                        .defaultAccessDeniedHandlerFor(
                                new BearerTokenAccessDeniedHandler(),
                                API_REQUEST_MATCHER))
                .logout(logout -> logout
                        .logoutSuccessHandler(oidcLogoutSuccessHandler(registrations)));
        return http.build();
    }

    @Bean
    @ConditionalOnProperty(prefix = "iam.pingone", name = "enabled", havingValue = "false", matchIfMissing = true)
    SecurityFilterChain unconfiguredSecurityFilterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll());
        return http.build();
    }

    @Bean
    @ConditionalOnProperty(prefix = "iam.pingone", name = "enabled", havingValue = "true")
    GrantedAuthoritiesMapper authoritiesMapper(
            PingOneProperties properties) {
        return authorities -> {
            Set<GrantedAuthority> mapped = new HashSet<>(authorities);
            authorities.stream()
                    .filter(OidcUserAuthority.class::isInstance)
                    .map(OidcUserAuthority.class::cast)
                    .map(OidcUserAuthority::getAttributes)
                    .forEach(claims -> mapped.addAll(RoleAuthorities.fromClaims(
                            claims, properties.getAdminClaim(), properties.getAdminValue())));
            return mapped;
        };
    }

    private static JwtAuthenticationConverter jwtAuthenticationConverter(PingOneProperties properties) {
        JwtGrantedAuthoritiesConverter scopeAuthoritiesConverter = new JwtGrantedAuthoritiesConverter();
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            Collection<GrantedAuthority> authorities = new ArrayList<>();
            Collection<GrantedAuthority> scopes = scopeAuthoritiesConverter.convert(jwt);
            if (scopes != null) {
                authorities.addAll(scopes);
            }
            authorities.addAll(RoleAuthorities.fromClaims(
                    jwt.getClaims(), properties.getAdminClaim(), properties.getAdminValue()));
            return authorities;
        });
        return converter;
    }

    private static LogoutSuccessHandler oidcLogoutSuccessHandler(
            ClientRegistrationRepository registrations) {
        OidcClientInitiatedLogoutSuccessHandler handler =
                new OidcClientInitiatedLogoutSuccessHandler(registrations);
        handler.setPostLogoutRedirectUri("{baseUrl}/");
        return handler;
    }

    private static void requireConfiguredValue(String value, String variableName) {
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(variableName + " must be set when PINGONE_ENABLED=true");
        }
    }
}
