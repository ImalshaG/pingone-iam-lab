package com.example.iamlab.web;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

import com.example.iamlab.config.PingOneProperties;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.beans.factory.ObjectProvider;

@Controller
public class LabController {

    private final PingOneProperties properties;

    public LabController(PingOneProperties properties) {
        this.properties = properties;
    }

    @GetMapping("/")
    public String home(Model model, Authentication authentication) {
        model.addAttribute("enabled", properties.isEnabled());
        model.addAttribute("stepUpConfigured", properties.getStepUpAcr() != null
                && !properties.getStepUpAcr().isBlank());
        model.addAttribute("authenticated", authentication != null
                && !(authentication instanceof AnonymousAuthenticationToken)
                && authentication.isAuthenticated());
        return "index";
    }

    @RestController
    static class ApiController {

        private final PingOneProperties properties;
        private final ObjectProvider<OAuth2AuthorizedClientService> authorizedClientServices;
        private final ObjectProvider<OAuth2AuthorizedClientManager> authorizedClientManagers;

        ApiController(
                PingOneProperties properties,
                ObjectProvider<OAuth2AuthorizedClientService> authorizedClientServices,
                ObjectProvider<OAuth2AuthorizedClientManager> authorizedClientManagers) {
            this.properties = properties;
            this.authorizedClientServices = authorizedClientServices;
            this.authorizedClientManagers = authorizedClientManagers;
        }

        @GetMapping("/api/me")
        public Map<String, Object> currentIdentity(Authentication authentication) {
            ensureEnabled();
            return identity(authentication);
        }

        @GetMapping("/api/admin")
        public Map<String, Object> adminResource(Authentication authentication) {
            ensureEnabled();
            return Map.of(
                    "message", "You have the admin role.",
                    "identity", identity(authentication));
        }

        @GetMapping("/api/step-up")
        public Map<String, Object> stepUpResource() {
            ensureEnabled();
            return Map.of(
                    "message", "Step-up requirement satisfied.",
                    "requiredAcr", properties.getStepUpAcr());
        }

        @GetMapping("/api/token-info")
        public Map<String, Object> tokenInfo(Authentication authentication) {
            ensureEnabled();
            if (authentication instanceof JwtAuthenticationToken jwtAuthentication) {
                return jwtMetadata(jwtAuthentication);
            }
            if (authentication instanceof OAuth2AuthenticationToken oauthAuthentication) {
                OAuth2AuthorizedClientService authorizedClients = authorizedClientServices.getIfAvailable();
                if (authorizedClients == null) {
                    throw unavailable("OAuth2 authorized-client storage is not configured.");
                }
                OAuth2AuthorizedClient client = authorizedClients.loadAuthorizedClient(
                        "pingone", oauthAuthentication.getName());
                if (client == null) {
                    throw new ResponseStatusException(
                            HttpStatus.NOT_FOUND,
                            "No PingOne access token is stored for this login session.");
                }
                return accessTokenMetadata(client.getAccessToken(), client.getRefreshToken() != null);
            }
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Sign in with PingOne or use a valid bearer access token.");
        }

        @PostMapping("/api/token-info/refresh")
        public Map<String, Object> refreshToken(Authentication authentication) {
            ensureEnabled();
            if (!(authentication instanceof OAuth2AuthenticationToken oauthAuthentication)) {
                throw new ResponseStatusException(
                        HttpStatus.BAD_REQUEST,
                        "Refresh is available for a browser login session, not a bearer-token request.");
            }
            OAuth2AuthorizedClientManager manager = authorizedClientManagers.getIfAvailable();
            if (manager == null) {
                throw unavailable("OAuth2 token refresh is not configured.");
            }
            OAuth2AuthorizedClient client = manager.authorize(
                    OAuth2AuthorizeRequest.withClientRegistrationId("pingone")
                            .principal(oauthAuthentication)
                            .build());
            if (client == null) {
                throw new ResponseStatusException(
                        HttpStatus.BAD_GATEWAY,
                        "PingOne did not return an authorized client. Check refresh-token configuration.");
            }
            return accessTokenMetadata(client.getAccessToken(), client.getRefreshToken() != null);
        }

        private void ensureEnabled() {
            if (!properties.isEnabled()) {
                throw new ResponseStatusException(
                        HttpStatus.SERVICE_UNAVAILABLE,
                        "Set PINGONE_ENABLED=true and configure the PingOne environment first.");
            }
        }

        private static Map<String, Object> identity(Authentication authentication) {
            Map<String, Object> claims;
            if (authentication instanceof JwtAuthenticationToken jwtAuthentication) {
                claims = jwtAuthentication.getTokenAttributes();
            } else if (authentication instanceof OAuth2AuthenticationToken oauthAuthentication
                    && oauthAuthentication.getPrincipal() instanceof OAuth2User oauthUser) {
                claims = oauthUser.getAttributes();
            } else {
                claims = Map.of();
            }

            return Map.of(
                    "name", authentication.getName(),
                    "authorities", authentication.getAuthorities().stream()
                            .map(authority -> authority.getAuthority())
                            .sorted()
                            .toList(),
                    "claims", claims);
        }

        private static Map<String, Object> jwtMetadata(JwtAuthenticationToken authentication) {
            var token = authentication.getToken();
            Map<String, Object> metadata = new LinkedHashMap<>();
            metadata.put("authenticationType", "bearer");
            metadata.put("issuedAt", token.getIssuedAt() == null ? null : token.getIssuedAt().toString());
            metadata.put("expiresAt", token.getExpiresAt() == null ? null : token.getExpiresAt().toString());
            metadata.put("secondsUntilExpiry", secondsUntil(token.getExpiresAt()));
            metadata.put("expired", token.getExpiresAt() != null && token.getExpiresAt().isBefore(Instant.now()));
            metadata.put("scopes", scopes(token.getClaims()));
            metadata.put("refreshTokenAvailable", false);
            return metadata;
        }

        private static Map<String, Object> accessTokenMetadata(
                OAuth2AccessToken accessToken,
                boolean refreshTokenAvailable) {
            Map<String, Object> metadata = new LinkedHashMap<>();
            Instant expiresAt = accessToken.getExpiresAt();
            metadata.put("authenticationType", "browser-session");
            metadata.put("issuedAt", accessToken.getIssuedAt() == null ? null : accessToken.getIssuedAt().toString());
            metadata.put("expiresAt", expiresAt == null ? null : expiresAt.toString());
            metadata.put("secondsUntilExpiry", secondsUntil(expiresAt));
            metadata.put("expired", expiresAt != null && expiresAt.isBefore(Instant.now()));
            metadata.put("scopes", new ArrayList<>(accessToken.getScopes()));
            metadata.put("refreshTokenAvailable", refreshTokenAvailable);
            metadata.put("tokenExposed", false);
            return metadata;
        }

        private static Long secondsUntil(Instant expiresAt) {
            return expiresAt == null ? null : ChronoUnit.SECONDS.between(Instant.now(), expiresAt);
        }

        private static java.util.List<String> scopes(Map<String, Object> claims) {
            Object value = claims.containsKey("scope") ? claims.get("scope") : claims.get("scp");
            if (value instanceof String text) {
                return java.util.Arrays.stream(text.split("\\s+"))
                        .filter(scope -> !scope.isBlank())
                        .toList();
            }
            if (value instanceof java.util.Collection<?> values) {
                return values.stream()
                        .filter(String.class::isInstance)
                        .map(String.class::cast)
                        .toList();
            }
            return java.util.List.of();
        }

        private static ResponseStatusException unavailable(String message) {
            return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, message);
        }
    }
}
