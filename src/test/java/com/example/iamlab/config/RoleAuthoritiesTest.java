package com.example.iamlab.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class RoleAuthoritiesTest {

    @Test
    void alwaysGrantsUserRoleAndGrantsAdminForMatchingGroup() {
        var authorities = RoleAuthorities.fromClaims(
                Map.of("groups", List.of("employees", "Admin")),
                "groups",
                "admin");

        assertThat(authorities)
                .extracting(authority -> authority.getAuthority())
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
    }

    @Test
    void doesNotGrantAdminForAnUnmatchedOrMissingClaim() {
        var authorities = RoleAuthorities.fromClaims(Map.of("groups", List.of("employees")), "groups", "admin");

        assertThat(authorities)
                .extracting(authority -> authority.getAuthority())
                .containsExactly("ROLE_USER");
    }

    @Test
    void supportsAStringAdminClaim() {
        var authorities = RoleAuthorities.fromClaims(Map.of("role", "admin"), "role", "admin");

        assertThat(authorities)
                .extracting(authority -> authority.getAuthority())
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
    }
}
