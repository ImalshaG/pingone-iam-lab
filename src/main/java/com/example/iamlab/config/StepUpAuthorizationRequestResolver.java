package com.example.iamlab.config;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

final class StepUpAuthorizationRequestResolver implements OAuth2AuthorizationRequestResolver {

    private static final String STEP_UP_PARAMETER = "step_up";

    private final OAuth2AuthorizationRequestResolver delegate;
    private final String requestedAcr;

    StepUpAuthorizationRequestResolver(
            ClientRegistrationRepository registrations,
            String requestedAcr) {
        DefaultOAuth2AuthorizationRequestResolver resolver =
                new DefaultOAuth2AuthorizationRequestResolver(registrations, "/oauth2/authorization");
        resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
        this.delegate = resolver;
        this.requestedAcr = requestedAcr;
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
        OAuth2AuthorizationRequest authorizationRequest = delegate.resolve(request);
        return isStepUpRequest(request) ? stepUpRequest(authorizationRequest) : authorizationRequest;
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String clientRegistrationId) {
        OAuth2AuthorizationRequest authorizationRequest = delegate.resolve(request, clientRegistrationId);
        return isStepUpRequest(request) ? stepUpRequest(authorizationRequest) : authorizationRequest;
    }

    private static boolean isStepUpRequest(HttpServletRequest request) {
        return "true".equalsIgnoreCase(request.getParameter(STEP_UP_PARAMETER));
    }

    private OAuth2AuthorizationRequest stepUpRequest(OAuth2AuthorizationRequest request) {
        if (request == null) {
            return null;
        }
        var builder = OAuth2AuthorizationRequest.from(request)
                .additionalParameters(parameters -> {
                    parameters.putAll(request.getAdditionalParameters());
                    parameters.put("prompt", "login");
                    parameters.put("max_age", "0");
                    if (requestedAcr != null && !requestedAcr.isBlank()) {
                        parameters.put("acr_values", requestedAcr);
                    }
                });
        return builder.build();
    }
}
