# Apple sign-in for the website

The website and installed web app use Apple's browser popup. Native iOS keeps its existing sign-in flow. Both exchange the Apple identity token at `POST /api/auth/apple` and use the existing account, onboarding, and two-factor checks.

## Activate

1. In Apple Developer > Certificates, Identifiers & Profiles, create or select a **Services ID** and enable Sign in with Apple.
2. Associate it with the existing primary App ID used by the iOS app. Register every website domain that hosts the login screen and the exact HTTPS return URL. For example, `https://ugcad.io/auth` is a possible return URL, but must first be registered in Apple Developer.
3. Set these backend environment variables to the registered values:

   ```dotenv
   APPLE_SERVICES_ID=<registered web Services ID>
   APPLE_WEB_REDIRECT_URI=<registered HTTPS return URL>
   ```

4. Redeploy the backend. The frontend reads public configuration from `GET /api/auth/apple/config`; these settings do not require frontend build variables.
5. Complete a real Apple login for an existing account, a new creator, and a new brand. Confirm private relay email, returning-user login, and two-factor login where enabled.

The browser verifies the popup state. The backend verifies Apple's signature, issuer, expiry, audience and popup nonce. Apple may return the name only on first authorization; later logins preserve the stored name. Missing configuration leaves the Apple button unavailable while email and Google login remain usable.

Reference: [Apple: Configure Sign in with Apple for the web](https://developer.apple.com/help/account/capabilities/configure-sign-in-with-apple-for-the-web).
