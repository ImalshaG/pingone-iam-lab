package com.example.iamlab.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;

class StepUpAuthorizationManagerTest {

    @Test
    void allowsOnlyTheConfiguredAuthenticationContext() {
        Jwt jwt = Jwt.withTokenValue("test-token")
                .header("alg", "RS256")
                .claim("acr", "urn:example:mfa")
                .build();

        JwtAuthenticationToken authentication = new JwtAuthenticationToken(jwt);
        authentication.setAuthenticated(true);

        assertThat(StepUpAuthorizationManager.hasRequiredAcr(
                authentication, "urn:example:mfa")).isTrue();
        assertThat(StepUpAuthorizationManager.hasRequiredAcr(
                authentication, "urn:example:password")).isFalse();
    }

    @Test
    void deniesWhenTheRequiredContextIsUnconfiguredOrMissing() {
        Jwt jwt = Jwt.withTokenValue("test-token")
                .header("alg", "RS256")
                .claim("sub", "learner")
                .build();

        JwtAuthenticationToken authentication = new JwtAuthenticationToken(jwt);
        authentication.setAuthenticated(true);

        assertThat(StepUpAuthorizationManager.hasRequiredAcr(authentication, "")).isFalse();
        assertThat(StepUpAuthorizationManager.hasRequiredAcr(
                authentication, "urn:example:mfa")).isFalse();
    }
}
