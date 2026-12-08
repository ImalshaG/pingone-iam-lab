package com.example.iamlab.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "iam.pingone")
public class PingOneProperties {

    private boolean enabled;
    private String issuerUri = "";
    private String clientId = "";
    private String clientSecret = "";
    private String adminClaim = "groups";
    private String adminValue = "admin";
    private String stepUpAcr = "";
    private boolean requestRefreshToken;

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getIssuerUri() {
        return issuerUri;
    }

    public void setIssuerUri(String issuerUri) {
        this.issuerUri = issuerUri;
    }

    public String getClientId() {
        return clientId;
    }

    public void setClientId(String clientId) {
        this.clientId = clientId;
    }

    public String getClientSecret() {
        return clientSecret;
    }

    public void setClientSecret(String clientSecret) {
        this.clientSecret = clientSecret;
    }

    public String getAdminClaim() {
        return adminClaim;
    }

    public void setAdminClaim(String adminClaim) {
        this.adminClaim = adminClaim;
    }

    public String getAdminValue() {
        return adminValue;
    }

    public void setAdminValue(String adminValue) {
        this.adminValue = adminValue;
    }

    public String getStepUpAcr() {
        return stepUpAcr;
    }

    public void setStepUpAcr(String stepUpAcr) {
        this.stepUpAcr = stepUpAcr;
    }

    public boolean isRequestRefreshToken() {
        return requestRefreshToken;
    }

    public void setRequestRefreshToken(boolean requestRefreshToken) {
        this.requestRefreshToken = requestRefreshToken;
    }
}
