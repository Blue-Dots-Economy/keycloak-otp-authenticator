# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Keycloak SPI plugin that adds OTP authentication via **email** and **SMS** channels. Multi-module Maven project producing a single deployable JAR.

- **Keycloak version**: 26.7.3 — the runtime of the Blue Dots image (bluedots-automation `dockerfiles/keycloak/Dockerfile`
  `ARG KEYCLOAK_VERSION`). Compile against the version that runs: SPI interfaces gain abstract methods between minors
  (26.7 added `OAuth2GrantType.getTokenParameterNames()`), and a plugin built on an older minor fails at call time with
  `AbstractMethodError`. Bump `keycloak.version` in the parent pom and the dev `Dockerfile` together with the runtime.
- **Java**: 17
- **Build system**: Maven (multi-module)

## Project Structure

```
common/     — Shared constants, SMS SPI interfaces and default log provider (keycloak-otp-common)
otp-2fa/    — Browser flow authenticators for 2FA (keycloak-otp-2fa)
otp-login/  — Custom OAuth2 grant types for OTP login (keycloak-otp-login)
themes/     — Pure resource JAR with FreeMarker templates + messages (keycloak-otp-themes)
dist/       — Single deployable JAR via maven-shade-plugin (keycloak-otp)
```

## Build & Test Commands

```bash
mvn clean package                                              # Build all JARs
mvn test                                                       # Run all tests
mvn test -pl common                                            # Run only common tests
mvn test -pl otp-2fa                                           # Run only 2FA tests
mvn test -pl otp-login                                         # Run only login tests
mvn test -pl otp-2fa -Dtest=EmailOtpAuthenticatorTest          # Run a single test class
mvn test -pl otp-2fa -Dtest=EmailOtpAuthenticatorTest#testActionSuccess  # Single test method
```

## Docker Development

```bash
docker compose up --build -d      # Build and start Keycloak + Mailpit
docker compose down -v            # Stop and remove volumes (fresh DB on next start)
docker compose logs keycloak      # View logs (SMS OTP codes appear here)
```

- Admin console: http://localhost:8080/admin/ (admin/admin)
- Mailpit UI: http://localhost:8025/ (captures OTP emails)
- Test user: `testuser` / `password` (email: testuser@example.com, phone: +1234567890)
- Demo realm: `otp-demo` with pre-configured SMS OTP flows

## Architecture

### Module Dependencies

```
otp-2fa  ──→ common
otp-login ──→ common
themes (no Java dependencies)
```

**common** (`hr.delmisoft.keycloak.otp`) — shared infrastructure:
- `EmailOtpConst` / `SmsOtpConst` — constants (provider IDs, config keys, defaults, auth note keys, error codes)
- Custom SMS SPI: `SmsProvider` / `SmsProviderFactory` / `SmsSpi` with `LogSmsSenderFactory` default
- SMS providers: `log`, `http`, `twilio`, `sns`, `msg91`, selected at runtime by `KC_SPI_SMS_PROVIDER`
- Custom email SPI `otp-email`: `OtpEmailSender` / `OtpEmailSenderFactory` / `OtpEmailSenderSpi`, selected by
  `KC_SPI_OTP_EMAIL__PROVIDER` (double underscore) / `--spi-otp-email--provider`. The SPI id has a dash, so use the
  Keycloak 26.3+ `--` separator form; single-underscore `KC_SPI_OTP_EMAIL_PROVIDER` also works under `start`/`start-dev`
  with a legacy-format warning at boot. With `start --optimized`, either form must be set at `kc.sh build` (a runtime-only
  value exits 2, "build time options ... differ from what is persisted"). Verified on Keycloak 26.5.5 and 26.7.3.
  Send failures in the grants and the channel-choice form log `transport=<id> error=<class>` only, never the cause chain.
  `smtp` (`SmtpOtpEmailSenderFactory`, `order()` 100, the default) sends the theme template `email-otp-code.ftl` through Keycloak SMTP.
  `http` (`HttpOtpEmailSenderFactory`, `order()` 0) posts `template_key: login_otp`, `channel: email` to notification-service
  `/v1/notify` through the shared `NsNotifyClient` (same `SMS_HTTP_*` settings). A missing/blank email fails before any request.
  `OtpEmailException` messages and logs carry the transport and HTTP status only — never the address or the code
  (`OtpEmailException.transport()` names the provider for logging).
  Every email OTP call site (`EmailOtpAuthenticator`, `OtpChannelChoiceAuthenticator`, `EmailOtpGrantType`) goes through `OtpEmailSender`.
- SPI registrations: `org.keycloak.provider.Spi`, `hr.delmisoft.keycloak.otp.sms.SmsProviderFactory`, `hr.delmisoft.keycloak.otp.email.OtpEmailSenderFactory`

**Prefer `http` (`HttpSmsProviderFactory`) for new vendors.** Every other provider hardcodes
one vendor, so each new one costs a Java change → jar rebuild → Keycloak image → tag pin →
chart change. `http` delegates to notification-service, which owns vendor selection, so that
chain runs once rather than per vendor.

Two things about it are easy to get wrong:

- `SmsProvider.send(phone, message)` receives a **rendered** body, but the `http` provider
  forwards only the extracted OTP code. Under Indian DLT the delivered text must match the
  template registered with the operator, so notification-service holds the authoritative copy.
  Do not "fix" this by sending the body. The discarded string is the Java literal
  `"Your verification code is: " + code` in `SmsOtpAuthenticator` / `SmsOtpGrantType` — it
  does **not** come from `themes/`, and `extractOtp` takes the first 4-10 digit run, so
  localising it must not put a digit ahead of the code.
- The `http` provider posts to notification-service `/v1/notify`, signed with HMAC v2:
  `X-NS-Signature: v2=<hex>` over `METHOD\npath\ntimestamp\nnonce\nsha256hex(body)`, where
  path is the request target *including any query string* (notification-service signs over
  `req.url`) and the digest covers the exact body bytes sent. The nonce is single-use for 60s
  server-side, so each request carries a fresh random nonce, and the timestamp is unix
  seconds within a ±30s window.

**otp-2fa** — browser flow authenticators (2FA after password):
- `EmailOtpAuthenticator` / `EmailOtpAuthenticatorFactory` — email OTP form
- `SmsOtpAuthenticator` / `SmsOtpAuthenticatorFactory` — SMS OTP form
- `OtpChannelChoiceAuthenticator` / `OtpChannelChoiceAuthenticatorFactory` — combined channel selection + OTP form (user picks email or SMS); users with attribute `decision_made=invited` are always sent an email code
- Stores OTP state in `AuthenticationSessionModel` auth notes

**otp-login** — custom OAuth2 grant types for OTP login:
- `EmailOtpGrantType` / `SmsOtpGrantType` (`urn:otp:email`, `urn:otp:sms`)
  - Self-contained two-phase OTP flow at the token endpoint
  - Optional password validation (MFA when password present, passwordless when absent)
  - Registered via `META-INF/services/org.keycloak.protocol.oidc.grants.OAuth2GrantTypeFactory`
- Uses `SingleUseObjectProvider` for stateless token-based OTP sessions

**themes** — pure resources, no Java code:
- `theme/otp/login/` — login form templates (`login-email-otp.ftl`, `login-sms-otp.ftl`, `login-otp-channel-select.ftl`) + messages
  - Extends `keycloak.v2` theme (PatternFly v5, uses `field.ftl`/`buttons.ftl` macros)
- `theme/otp/email/` — email templates for OTP codes (html + text) + messages
  - Extends `base` theme
- Registered via `META-INF/keycloak-themes.json` as theme name `otp`

### Key Design Patterns

- OTP codes use constant-time comparison (`MessageDigest.isEqual`) to prevent timing attacks
- Codes are generated with `SecureRandom`
- All authenticators are configurable (code length, TTL, max retries) via Keycloak's authenticator config

### Testing

**Unit tests** live alongside each module (`common/src/test/`, `otp-2fa/src/test/`, `otp-login/src/test/`). JUnit 5 + Mockito mocking Keycloak's session/realm/user model interfaces.

**E2E tests** in `e2e/` use Playwright (Chromium) against a running Docker instance:

```bash
cd e2e && npm test                           # Run all E2E tests
cd e2e && npm run test:sms                   # SMS OTP tests only
cd e2e && npm run test:headed                # Run with visible browser
```

E2E tests extract SMS OTP codes from Docker logs (`LogSmsSenderFactory` output) and email OTP codes from Mailpit API.

## CI Pipeline

GitHub Actions workflow (`.github/workflows/ci.yml`):
- **build**: `mvn clean verify`, uploads `dist/target/keycloak-otp-*.jar` as artifact
- **security**: SpotBugs + Find Security Bugs, OWASP Dependency-Check
- **release**: on `v*` tag push, creates GitHub Release with the single JAR

Security plugins configured in parent `pom.xml` (`pluginManagement`):
- `spotbugs-maven-plugin` with `findsecbugs-plugin` — run via `mvn compile spotbugs:check`
- `dependency-check-maven` — run via `mvn dependency-check:aggregate`
- SpotBugs exclusion filter: `spotbugs-exclude.xml`
- Suppressions file: `dependency-check-suppressions.xml`
