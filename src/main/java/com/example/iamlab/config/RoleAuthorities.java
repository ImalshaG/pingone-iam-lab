package com.example.iamlab.config;

import java.util.Collection;
import java.util.Map;
import java.util.Set;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

final class RoleAuthorities {

    private static final String ROLE_USER = "ROLE_USER";
    private static final String ROLE_ADMIN = "ROLE_ADMIN";

    private RoleAuthorities() {
    }

    static Set<GrantedAuthority> fromClaims(
            Map<String, Object> claims,
            String adminClaim,
            String adminValue) {
        Set<GrantedAuthority> authorities = new java.util.HashSet<>();
        authorities.add(new SimpleGrantedAuthority(ROLE_USER));

        Object claimValue = claims.get(adminClaim);
        if (containsValue(claimValue, adminValue)) {
            authorities.add(new SimpleGrantedAuthority(ROLE_ADMIN));
        }
        return authorities;
    }

    private static boolean containsValue(Object claimValue, String expected) {
        if (claimValue instanceof String value) {
            return value.equalsIgnoreCase(expected);
        }
        if (claimValue instanceof Collection<?> values) {
            return values.stream().anyMatch(value -> value instanceof String text
                    && text.equalsIgnoreCase(expected));
        }
        return false;
    }
}
