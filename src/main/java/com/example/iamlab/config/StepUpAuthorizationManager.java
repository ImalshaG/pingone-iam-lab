package com.example.iamlab.config;

import java.util.Map;
import java.util.function.Supplier;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

final class StepUpAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    private final String requiredAcr;

    StepUpAuthorizationManager(String requiredAcr) {
        this.requiredAcr = requiredAcr;
    }

    @Override
    @SuppressWarnings("deprecation")
    public AuthorizationDecision check(
            Supplier<Authentication> authenticationSupplier,
            RequestAuthorizationContext context) {
        return decision(authenticationSupplier);
    }

    @Override
    public AuthorizationResult authorize(
            Supplier<Authentication> authenticationSupplier,
            RequestAuthorizationContext context) {
        return decision(authenticationSupplier);
    }

    private AuthorizationDecision decision(Supplier<Authentication> authenticationSupplier) {
        Authentication authentication = authenticationSupplier.get();
        return new AuthorizationDecision(hasRequiredAcr(authentication, requiredAcr));
    }

    static boolean hasRequiredAcr(Authentication authentication, String requiredAcr) {
        if (requiredAcr == null || requiredAcr.isBlank()
                || authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return false;
        }

        Map<String, Object> claims = Map.of();
        if (authentication instanceof JwtAuthenticationToken jwtAuthentication) {
            claims = jwtAuthentication.getTokenAttributes();
        } else if (authentication instanceof OAuth2AuthenticationToken oauthAuthentication
                && oauthAuthentication.getPrincipal() instanceof OidcUser oidcUser) {
            claims = oidcUser.getIdToken().getClaims();
        }

        Object acr = claims.get("acr");
        return acr instanceof String value && value.equals(requiredAcr);
    }
}
