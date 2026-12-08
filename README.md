# PingOne IAM Lab

A local Spring Boot application for learning and testing PingOne sign-in and authorization flows. It starts with PingOne disabled, so the lab can run before you have configured a PingOne application.

## Requirements

- Java 21
- Maven 3.9+
- A non-production PingOne environment

## Run without PingOne

```bash
mvn spring-boot:run
```

Open [http://localhost:8080](http://localhost:8080). The page explains that PingOne is not configured; protected API examples return `503 Service Unavailable` until it is enabled.

## Configure PingOne

1. In your PingOne environment, create an OIDC application for a server-side web application.
2. Enable the **Authorization Code** grant. The application uses Spring Security's OIDC login flow with PKCE and state/nonce protections.
3. Add this redirect URI to the application:

   ```text
   http://localhost:8080/login/oauth2/code/pingone
   ```

4. Configure the OIDC issuer URI for the authorization server you want to test. For a PingOne environment, it commonly has the form `https://auth.pingone.com/<environment-id>/as`; use the issuer shown by your environment's discovery document if it differs.
5. Start the app with the OIDC client credentials in environment variables:

   ```bash
   export PINGONE_ENABLED=true
   export PINGONE_ISSUER_URI='https://auth.pingone.com/<environment-id>/as'
   export PINGONE_CLIENT_ID='<client-id>'
   export PINGONE_CLIENT_SECRET='<client-secret>'
   mvn spring-boot:run
   ```

   Keep client secrets out of source control. The provided `.gitignore` excludes `.env` files; do not commit real credentials.

## Try the flows

- Open the home page and select **Sign in with PingOne**.
- Load **Authenticated identity** to inspect the claims and authorities exposed to the app. ID/access tokens themselves are not returned.
- Try **Admin-only resource** first as a regular user, then as an admin.
- For API clients, call `GET /api/me` or `GET /api/admin` with `Authorization: Bearer <access-token>`. The access token must be issued by the configured issuer and contain the expected group/role claim to access the admin endpoint.
- Sign out using the page's form. If PingOne advertises an OIDC end-session endpoint, the app redirects there and returns to the local home page.

The browser login uses an app session. Bearer-token API requests are validated independently against the configured issuer. The lab does not store access tokens in the browser or persist user data.

## Step-up authentication

Configure the ACR value that your PingOne sign-on policy will request and return:

```bash
export PINGONE_STEP_UP_ACR='<configured-acr-value>'
```

In the lab, choose **Request step-up**, authenticate again at PingOne, then try **Try step-up protected resource**. The authorization request includes `prompt=login`, `max_age=0`, and `acr_values=<configured-acr-value>`. The protected endpoint checks that the signed-in token's `acr` claim exactly matches the configured value.

This request does not itself configure or guarantee MFA. Configure a PingOne sign-on policy to require the desired factor and to issue the corresponding ACR value. The exact ACR value and policy setup depend on the features available in your PingOne trial. Without a configured `PINGONE_STEP_UP_ACR`, the protected endpoint denies access.

## Token lifecycle

The page's **Inspect access token** action displays issue/expiry times, scopes, and whether a refresh token is available; it never returns token contents. **Refresh if expired** asks Spring Security to refresh an expired browser-session token when a refresh token is available. If the access token has not expired, the existing token is returned.

To request refresh tokens, opt in before starting the app:

```bash
export PINGONE_REQUEST_REFRESH_TOKEN=true
```

This adds the OIDC `offline_access` scope. PingOne must allow that scope and issue refresh tokens for the application; consent or policy configuration may be needed. Bearer-token API clients cannot use the browser session's refresh operation. Logout clears the application session and attempts OIDC provider logout; this lab does not directly revoke access or refresh tokens.

## Authorization mapping

By default, every authenticated identity receives `ROLE_USER`. An identity also receives `ROLE_ADMIN` when its `groups` claim contains the value `admin` (case-insensitive). Customize this mapping with:

```bash
export PINGONE_ADMIN_CLAIM='groups'
export PINGONE_ADMIN_VALUE='iam-lab-admin'
```

Configure PingOne to include the selected claim in both the ID token for browser login and the access token for API calls. Claim availability and policy configuration depend on your PingOne setup.

## Next scenarios

After the core OIDC and authorization flow, this lab can be extended with MFA/step-up authentication, external IdP federation, token refresh/revocation experiments, service-to-service client credentials, and provisioning.
