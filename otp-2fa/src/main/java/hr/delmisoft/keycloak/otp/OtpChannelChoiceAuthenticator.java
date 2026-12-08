package hr.delmisoft.keycloak.otp;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.common.util.Time;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import org.jboss.logging.Logger;

import hr.delmisoft.keycloak.otp.email.OtpEmailException;
import hr.delmisoft.keycloak.otp.email.OtpEmailSender;
import hr.delmisoft.keycloak.otp.identifier.IdentifierFormConst;
import hr.delmisoft.keycloak.otp.identifier.IdentifierUtil;
import hr.delmisoft.keycloak.otp.sms.SmsContexts;
import hr.delmisoft.keycloak.otp.sms.SmsException;
import hr.delmisoft.keycloak.otp.sms.SmsOtpConst;
import hr.delmisoft.keycloak.otp.sms.SmsProvider;
import hr.delmisoft.keycloak.otp.verify.OtpVerificationRecorder;

/**
 * Combined OTP authenticator that lets the user choose between Email and SMS
 * on a single selection screen before sending the code.
 *
 * Flow: selection screen → send OTP via chosen channel → OTP input form → verify.
 */
public class OtpChannelChoiceAuthenticator implements Authenticator {

    private static final Logger LOG = Logger.getLogger(OtpChannelChoiceAuthenticator.class);

    static final String TEMPLATE_CHANNEL_SELECT = "login-otp-channel-select.ftl";

    static final String AUTH_NOTE_CHANNEL = "otpChannel";
    static final String AUTH_NOTE_CODE = "otpChoiceCode";
    static final String AUTH_NOTE_EXPIRY = "otpChoiceExpiry";
    static final String AUTH_NOTE_ATTEMPTS = "otpChoiceAttempts";
    static final String AUTH_NOTE_TARGET = "otpChoiceTarget";

    static final String PARAM_CHANNEL = "channel";
    static final String PARAM_OTP = "otp";

    static final String CHANNEL_EMAIL = "email";
    static final String CHANNEL_SMS = "sms";

    static final String ATTR_SENT_TO = "otpSentTo";
    static final String ATTR_VALID_MINUTES = "otpValidMinutes";

    private static final SecureRandom RANDOM = new SecureRandom();

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        // Auto-route if upstream IdentifierFormAuthenticator captured a typed identifier.
        // EMAIL → email channel, PHONE → sms channel, USERNAME/null → show picker.
        String preselected = resolvePreselectedChannel(context);
        if (preselected != null) {
            sendCodeAndChallenge(context, preselected);
            return;
        }
        context.challenge(context.form().createForm(TEMPLATE_CHANNEL_SELECT));
    }

    private static String resolvePreselectedChannel(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if (authSession == null) return null;
        if (isInvited(context.getUser())) return CHANNEL_EMAIL;

        // Re-entry from browser back / resend on the OTP form: a channel was already chosen.
        String existing = authSession.getAuthNote(AUTH_NOTE_CHANNEL);
        if (CHANNEL_EMAIL.equals(existing) || CHANNEL_SMS.equals(existing)) {
            return existing;
        }

        String type = authSession.getAuthNote(IdentifierFormConst.AUTH_NOTE_IDENTIFIER_TYPE);
        if (type == null) return null;
        if (IdentifierUtil.IdentifierType.EMAIL.name().equals(type)) return CHANNEL_EMAIL;
        if (IdentifierUtil.IdentifierType.PHONE.name().equals(type)) return CHANNEL_SMS;
        return null;
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        String channelParam = context.getHttpRequest().getDecodedFormParameters().getFirst(PARAM_CHANNEL);

        if (channelParam != null) {
            // User is selecting (or re-selecting) a channel — handles browser back + resubmit
            handleChannelSelection(context);
        } else {
            AuthenticationSessionModel authSession = context.getAuthenticationSession();
            String selectedChannel = authSession.getAuthNote(AUTH_NOTE_CHANNEL);
            if (selectedChannel == null) {
                // No channel in session and no channel param — restart selection
                authenticate(context);
            } else {
                // Phase 2: user is submitting an OTP code
                handleOtpVerification(context, selectedChannel);
            }
        }
    }

    private void handleChannelSelection(AuthenticationFlowContext context) {
        if (isInvited(context.getUser())) {
            sendCodeAndChallenge(context, CHANNEL_EMAIL);
            return;
        }
        String channel = context.getHttpRequest().getDecodedFormParameters().getFirst(PARAM_CHANNEL);
        if (channel == null || (!CHANNEL_EMAIL.equals(channel) && !CHANNEL_SMS.equals(channel))) {
            context.challenge(context.form().setError("otpChannelInvalid").createForm(TEMPLATE_CHANNEL_SELECT));
            return;
        }
        sendCodeAndChallenge(context, channel);
    }

    /**
     * Generates an OTP, persists code/expiry/attempts/channel auth notes, sends via the
     * chosen channel, and renders the OTP entry form. Used by both the picker
     * (handleChannelSelection) and the auto-route path (authenticate).
     */
    private void sendCodeAndChallenge(AuthenticationFlowContext context, String channel) {
        int codeLength = getConfigInt(context, OtpChannelChoiceConst.CONFIG_CODE_LENGTH, OtpChannelChoiceConst.DEFAULT_CODE_LENGTH);
        int ttl = getConfigInt(context, OtpChannelChoiceConst.CONFIG_TTL, OtpChannelChoiceConst.DEFAULT_TTL);
        String code = generateCode(codeLength);

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        authSession.removeAuthNote(AUTH_NOTE_CODE);
        authSession.removeAuthNote(AUTH_NOTE_EXPIRY);
        authSession.removeAuthNote(AUTH_NOTE_ATTEMPTS);
        authSession.removeAuthNote(AUTH_NOTE_TARGET);
        authSession.setAuthNote(AUTH_NOTE_CHANNEL, channel);
        authSession.setAuthNote(AUTH_NOTE_CODE, code);
        authSession.setAuthNote(AUTH_NOTE_EXPIRY, String.valueOf(Time.currentTime() + ttl));
        authSession.setAuthNote(AUTH_NOTE_ATTEMPTS, "0");

        boolean sent;
        String template;
        if (CHANNEL_EMAIL.equals(channel)) {
            sent = sendEmail(context, code);
            template = EmailOtpConst.LOGIN_TEMPLATE;
        } else {
            sent = sendSms(context, code);
            template = SmsOtpConst.LOGIN_TEMPLATE;
        }

        if (sent) {
            context.challenge(codeForm(context, channel).createForm(template));
        }
    }

    private void handleOtpVerification(AuthenticationFlowContext context, String channel) {
        String enteredOtp = context.getHttpRequest().getDecodedFormParameters().getFirst(PARAM_OTP);
        String template = CHANNEL_EMAIL.equals(channel) ? EmailOtpConst.LOGIN_TEMPLATE : SmsOtpConst.LOGIN_TEMPLATE;
        String errorInvalid = CHANNEL_EMAIL.equals(channel) ? EmailOtpConst.ERROR_OTP_INVALID : SmsOtpConst.ERROR_OTP_INVALID;
        String errorExpired = CHANNEL_EMAIL.equals(channel) ? EmailOtpConst.ERROR_OTP_EXPIRED : SmsOtpConst.ERROR_OTP_EXPIRED;
        String errorMaxRetries = CHANNEL_EMAIL.equals(channel) ? EmailOtpConst.ERROR_OTP_MAX_RETRIES : SmsOtpConst.ERROR_OTP_MAX_RETRIES;

        if (enteredOtp == null || enteredOtp.isBlank()) {
            context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS,
                    codeForm(context, channel).setError(errorInvalid).createForm(template));
            return;
        }

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        String storedCode = authSession.getAuthNote(AUTH_NOTE_CODE);
        String expiryStr = authSession.getAuthNote(AUTH_NOTE_EXPIRY);
        String attemptsStr = authSession.getAuthNote(AUTH_NOTE_ATTEMPTS);

        if (storedCode == null || expiryStr == null || attemptsStr == null) {
            // Session state is missing — restart from channel selection. Clear both the
            // selected channel and the upstream identifier type so the user re-picks
            // (rather than silently re-sending a code via an auto-routed channel).
            authSession.removeAuthNote(AUTH_NOTE_CHANNEL);
            authSession.removeAuthNote(IdentifierFormConst.AUTH_NOTE_IDENTIFIER_TYPE);
            if (isInvited(context.getUser())) {
                sendCodeAndChallenge(context, CHANNEL_EMAIL);
                return;
            }
            context.challenge(context.form().createForm(TEMPLATE_CHANNEL_SELECT));
            return;
        }

        int expiry = Integer.parseInt(expiryStr);
        int attempts = Integer.parseInt(attemptsStr);
        int maxRetries = getConfigInt(context, OtpChannelChoiceConst.CONFIG_MAX_RETRIES, OtpChannelChoiceConst.DEFAULT_MAX_RETRIES);

        if (Time.currentTime() > expiry) {
            int codeLength = getConfigInt(context, OtpChannelChoiceConst.CONFIG_CODE_LENGTH, OtpChannelChoiceConst.DEFAULT_CODE_LENGTH);
            int ttl = getConfigInt(context, OtpChannelChoiceConst.CONFIG_TTL, OtpChannelChoiceConst.DEFAULT_TTL);
            String newCode = generateCode(codeLength);
            authSession.setAuthNote(AUTH_NOTE_CODE, newCode);
            authSession.setAuthNote(AUTH_NOTE_EXPIRY, String.valueOf(Time.currentTime() + ttl));
            authSession.setAuthNote(AUTH_NOTE_ATTEMPTS, "0");
            if (CHANNEL_EMAIL.equals(channel)) {
                sendEmail(context, newCode);
            } else {
                sendSms(context, newCode);
            }
            context.failureChallenge(AuthenticationFlowError.EXPIRED_CODE,
                    codeForm(context, channel).setError(errorExpired).createForm(template));
            return;
        }

        if (attempts >= maxRetries) {
            context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS,
                    codeForm(context, channel).setError(errorMaxRetries).createForm(template));
            return;
        }

        if (MessageDigest.isEqual(storedCode.getBytes(StandardCharsets.UTF_8), enteredOtp.getBytes(StandardCharsets.UTF_8))) {
            markChannelVerified(context, channel, authSession.getAuthNote(AUTH_NOTE_TARGET));
            context.success();
        } else {
            authSession.setAuthNote(AUTH_NOTE_ATTEMPTS, String.valueOf(attempts + 1));
            context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS,
                    codeForm(context, channel).setError(errorInvalid).createForm(template));
        }
    }

    /**
     * Starts the code-entry form with how long the code is valid and, when the user typed an email,
     * the masked address the code went to.
     */
    private LoginFormsProvider codeForm(AuthenticationFlowContext context, String channel) {
        LoginFormsProvider form = context.form();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        String typed = authSession.getAuthNote(IdentifierFormConst.AUTH_NOTE_IDENTIFIER_TYPE);
        if (CHANNEL_EMAIL.equals(channel) && IdentifierUtil.IdentifierType.EMAIL.name().equals(typed)) {
            String sentTo = OtpTargetMask.email(authSession.getAuthNote(AUTH_NOTE_TARGET));
            if (sentTo != null) {
                form.setAttribute(ATTR_SENT_TO, sentTo);
            }
        }
        int ttl = getConfigInt(context, OtpChannelChoiceConst.CONFIG_TTL, OtpChannelChoiceConst.DEFAULT_TTL);
        return form.setAttribute(ATTR_VALID_MINUTES, Math.max(1, (ttl + 59) / 60));
    }

    /**
     * Records the successful challenge on the user profile for the channel that was used —
     * without this, {@code email_verified} / the phone-verified attribute stay false forever
     * even though the user just proved control of the address or number.
     */
    private void markChannelVerified(AuthenticationFlowContext context, String channel, String target) {
        if (!getConfigBoolean(context, OtpChannelChoiceConst.CONFIG_MARK_VERIFIED, OtpChannelChoiceConst.DEFAULT_MARK_VERIFIED)) {
            return;
        }
        if (CHANNEL_EMAIL.equals(channel)) {
            OtpVerificationRecorder.markEmailVerified(context.getUser(), target);
        } else {
            OtpVerificationRecorder.markPhoneVerified(context.getUser(),
                    getConfigString(context, OtpChannelChoiceConst.CONFIG_PHONE_ATTRIBUTE, SmsOtpConst.DEFAULT_PHONE_ATTRIBUTE),
                    getConfigString(context, OtpChannelChoiceConst.CONFIG_PHONE_VERIFIED_ATTRIBUTE, SmsOtpConst.DEFAULT_PHONE_VERIFIED_ATTRIBUTE),
                    target);
        }
    }

    private static boolean isInvited(UserModel user) {
        return user != null && OtpChannelChoiceConst.INVITED_VALUE.equals(
                user.getFirstAttribute(OtpChannelChoiceConst.INVITED_ATTRIBUTE));
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        // Configured if user has email or phone
        return user.getEmail() != null || user.getFirstAttribute(SmsOtpConst.DEFAULT_PHONE_ATTRIBUTE) != null;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }

    private boolean sendEmail(AuthenticationFlowContext context, String code) {
        try {
            context.getSession().getProvider(OtpEmailSender.class)
                    .send(context.getRealm(), context.getUser(), code);
            // Remember the delivery target so verification can only mark that address verified
            context.getAuthenticationSession().setAuthNote(AUTH_NOTE_TARGET, context.getUser().getEmail());
            return true;
        } catch (OtpEmailException e) {
            // The cause chain can name the recipient (e.g. a mail server rejecting an address), so log types only
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            LOG.errorf("OTP email not sent: transport=%s error=%s", e.transport(), cause.getClass().getSimpleName());
            context.failureChallenge(AuthenticationFlowError.INTERNAL_ERROR,
                    context.form().setError("emailSendError")
                            .createErrorPage(jakarta.ws.rs.core.Response.Status.INTERNAL_SERVER_ERROR));
            return false;
        }
    }

    private boolean sendSms(AuthenticationFlowContext context, String code) {
        String phoneAttr = getConfigString(context, OtpChannelChoiceConst.CONFIG_PHONE_ATTRIBUTE, SmsOtpConst.DEFAULT_PHONE_ATTRIBUTE);
        String phoneNumber = context.getUser().getFirstAttribute(phoneAttr);
        if (phoneNumber == null || phoneNumber.isBlank()) {
            context.failureChallenge(AuthenticationFlowError.INTERNAL_ERROR,
                    context.form().setError("smsSendError")
                            .createErrorPage(jakarta.ws.rs.core.Response.Status.INTERNAL_SERVER_ERROR));
            return false;
        }
        try {
            String message = "Your verification code is: " + code;
            context.getSession().getProvider(SmsProvider.class)
                    .send(phoneNumber, message, SmsContexts.build(context, getConfigString(context,
                            OtpChannelChoiceConst.CONFIG_PHONE_VERIFIED_ATTRIBUTE, SmsOtpConst.DEFAULT_PHONE_VERIFIED_ATTRIBUTE)));
            // Remember the delivery target so verification can only mark that number verified
            context.getAuthenticationSession().setAuthNote(AUTH_NOTE_TARGET, phoneNumber);
            return true;
        } catch (SmsException e) {
            context.failureChallenge(AuthenticationFlowError.INTERNAL_ERROR,
                    context.form().setError("smsSendError")
                            .createErrorPage(jakarta.ws.rs.core.Response.Status.INTERNAL_SERVER_ERROR));
            return false;
        }
    }

    static String generateCode(int length) {
        int bound = (int) Math.pow(10, length);
        int code = RANDOM.nextInt(bound);
        return String.format("%0" + length + "d", code);
    }

    static int getConfigInt(AuthenticationFlowContext context, String key, int defaultValue) {
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        if (config == null || config.getConfig() == null) return defaultValue;
        String value = config.getConfig().get(key);
        if (value == null || value.isBlank()) return defaultValue;
        try {
            int parsed = Integer.parseInt(value);
            return parsed > 0 ? parsed : defaultValue;
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    static boolean getConfigBoolean(AuthenticationFlowContext context, String key, boolean defaultValue) {
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        if (config == null || config.getConfig() == null) return defaultValue;
        String value = config.getConfig().get(key);
        return (value == null || value.isBlank()) ? defaultValue : Boolean.parseBoolean(value);
    }

    static String getConfigString(AuthenticationFlowContext context, String key, String defaultValue) {
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        if (config == null || config.getConfig() == null) return defaultValue;
        String value = config.getConfig().get(key);
        return (value == null || value.isBlank()) ? defaultValue : value;
    }
}
