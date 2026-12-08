package com.example.iamlab.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;

class StepUpAuthorizationRequestResolverTest {

    @Test
    void addsFreshAuthenticationAndConfiguredAcrToStepUpRequest() {
        var registrations = new InMemoryClientRegistrationRepository(
                ClientRegistration.withRegistrationId("pingone")
                        .clientId("client")
                        .clientSecret("secret")
                        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                        .redirectUri("http://localhost/login/oauth2/code/pingone")
                        .authorizationUri("https://idp.example/authorize")
                        .tokenUri("https://idp.example/token")
                        .build());
        var resolver = new StepUpAuthorizationRequestResolver(registrations, "urn:example:mfa");
        var request = new MockHttpServletRequest("GET", "/oauth2/authorization/pingone");
        request.setServletPath("/oauth2/authorization/pingone");
        request.setParameter("step_up", "true");

        var authorizationRequest = resolver.resolve(request);

        assertThat(authorizationRequest).isNotNull();
        assertThat(authorizationRequest.getAdditionalParameters())
                .containsEntry("prompt", "login")
                .containsEntry("max_age", "0")
                .containsEntry("acr_values", "urn:example:mfa");
    }
}
