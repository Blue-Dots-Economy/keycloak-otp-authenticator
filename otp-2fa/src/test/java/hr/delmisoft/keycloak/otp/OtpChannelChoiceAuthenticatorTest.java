package hr.delmisoft.keycloak.otp;

import java.util.HashMap;
import java.util.Map;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import hr.delmisoft.keycloak.otp.email.OtpEmailException;
import hr.delmisoft.keycloak.otp.email.OtpEmailSender;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.common.util.Time;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.Answers;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import hr.delmisoft.keycloak.otp.identifier.IdentifierFormConst;
import hr.delmisoft.keycloak.otp.identifier.IdentifierUtil;
import hr.delmisoft.keycloak.otp.sms.SmsException;
import hr.delmisoft.keycloak.otp.sms.SmsOtpConst;
import hr.delmisoft.keycloak.otp.sms.SmsProvider;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class OtpChannelChoiceAuthenticatorTest {

    private OtpChannelChoiceAuthenticator authenticator;

    @Mock private AuthenticationFlowContext context;
    @Mock private KeycloakSession session;
    @Mock private RealmModel realm;
    @Mock private UserModel user;
    @Mock private AuthenticationSessionModel authSession;
    @Mock private OtpEmailSender emailSender;
    @Mock private SmsProvider smsProvider;
    @Mock(answer = Answers.RETURNS_SELF) private LoginFormsProvider form;
    @Mock private HttpRequest httpRequest;
    @Mock private AuthenticatorConfigModel authenticatorConfig;
    @Mock private Response formResponse;

    @BeforeEach
    void setUp() {
        authenticator = new OtpChannelChoiceAuthenticator();
    }

    private void setupCommonMocks() {
        when(context.getSession()).thenReturn(session);
        when(context.getRealm()).thenReturn(realm);
        when(context.getUser()).thenReturn(user);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getAuthenticatorConfig()).thenReturn(null);
        when(session.getProvider(OtpEmailSender.class)).thenReturn(emailSender);
        when(session.getProvider(SmsProvider.class)).thenReturn(smsProvider);
        when(user.getFirstAttribute(SmsOtpConst.DEFAULT_PHONE_ATTRIBUTE)).thenReturn("+1234567890");
    }

    // --- authenticate() ---

    @Test
    void authenticate_showsChannelSelectionForm() {
        when(context.form()).thenReturn(form);
        when(form.createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT)).thenReturn(formResponse);

        authenticator.authenticate(context);

        verify(context).challenge(formResponse);
    }

    // --- Channel selection (phase 1) ---

    @Test
    void action_selectEmail_sendsEmailAndShowsOtpForm() throws Exception {
        setupCommonMocks();
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, "email");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.action(context);

        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL), eq("email"));
        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE), anyString());
        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_EXPIRY), anyString());
        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS), eq("0"));
        verifyEmailSentWithStoredCode();
        verify(context).challenge(formResponse);
    }

    @Test
    void action_selectSms_sendsSmsAndShowsOtpForm() throws Exception {
        setupCommonMocks();
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, "sms");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.form()).thenReturn(form);
        when(form.createForm(SmsOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.action(context);

        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL), eq("sms"));
        verify(smsProvider).send(eq("+1234567890"), anyString(), any());
        verify(context).challenge(formResponse);
    }

    @Test
    void action_selectEmail_showsMaskedAddressAndValidity() throws Exception {
        setupCommonMocks();
        postChannel("email");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_TARGET)).thenReturn("testuser@example.com");
        when(authSession.getAuthNote(IdentifierFormConst.AUTH_NOTE_IDENTIFIER_TYPE))
                .thenReturn(IdentifierUtil.IdentifierType.EMAIL.name());
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.action(context);

        verify(form).setAttribute(OtpChannelChoiceAuthenticator.ATTR_SENT_TO, "te***@example.com");
        verify(form).setAttribute(OtpChannelChoiceAuthenticator.ATTR_VALID_MINUTES, 5);
        verify(context).challenge(formResponse);
    }

    @Test
    void action_selectEmailAfterTypingAUsername_doesNotNameTheAddress() throws Exception {
        setupCommonMocks();
        postChannel("email");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_TARGET)).thenReturn("testuser@example.com");
        when(authSession.getAuthNote(IdentifierFormConst.AUTH_NOTE_IDENTIFIER_TYPE))
                .thenReturn(IdentifierUtil.IdentifierType.USERNAME.name());
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.action(context);

        verify(form, never()).setAttribute(eq(OtpChannelChoiceAuthenticator.ATTR_SENT_TO), any());
        verify(form).setAttribute(OtpChannelChoiceAuthenticator.ATTR_VALID_MINUTES, 5);
    }

    @Test
    void action_selectSms_doesNotNameAnEmailAddress() throws Exception {
        setupCommonMocks();
        postChannel("sms");
        when(context.form()).thenReturn(form);
        when(form.createForm(SmsOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.action(context);

        verify(form, never()).setAttribute(eq(OtpChannelChoiceAuthenticator.ATTR_SENT_TO), any());
        verify(context).challenge(formResponse);
    }

    @Test
    void action_invalidChannel_showsSelectionWithError() {
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, "invalid");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.form()).thenReturn(form);
        when(form.setError(anyString())).thenReturn(form);
        when(form.createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT)).thenReturn(formResponse);

        authenticator.action(context);

        verify(form).setError("otpChannelInvalid");
        verify(context).challenge(formResponse);
    }

    @Test
    void action_emailSendFailure_returnsError() throws Exception {
        setupCommonMocks();
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, "email");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.form()).thenReturn(form);
        when(form.setError(anyString())).thenReturn(form);
        when(form.createErrorPage(any())).thenReturn(formResponse);
        doThrow(new OtpEmailException("x")).when(emailSender).send(any(), any(), anyString());

        authenticator.action(context);

        verify(form).setError("emailSendError");
        verify(context).failureChallenge(eq(AuthenticationFlowError.INTERNAL_ERROR), any());
        verify(authSession, never()).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_TARGET), any());
    }

    @Test
    void action_selectEmail_successRecordsUserEmailAsTarget() throws Exception {
        setupCommonMocks();
        when(user.getEmail()).thenReturn("user@example.com");
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, "email");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.action(context);

        verifyEmailSentWithStoredCode();
        verify(authSession).setAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_TARGET, "user@example.com");
    }

    @Test
    void action_smsSendFailure_returnsError() throws Exception {
        setupCommonMocks();
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, "sms");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.form()).thenReturn(form);
        when(form.setError(anyString())).thenReturn(form);
        when(form.createErrorPage(any())).thenReturn(formResponse);
        doThrow(new SmsException("fail")).when(smsProvider).send(anyString(), anyString(), any());

        authenticator.action(context);

        verify(context).failureChallenge(eq(AuthenticationFlowError.INTERNAL_ERROR), any());
    }

    @Test
    void action_smsNoPhoneNumber_returnsError() {
        setupCommonMocks();
        when(user.getFirstAttribute(SmsOtpConst.DEFAULT_PHONE_ATTRIBUTE)).thenReturn(null);
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, "sms");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.form()).thenReturn(form);
        when(form.setError(anyString())).thenReturn(form);
        when(form.createErrorPage(any())).thenReturn(formResponse);

        authenticator.action(context);

        verify(context).failureChallenge(eq(AuthenticationFlowError.INTERNAL_ERROR), any());
    }

    // --- OTP verification (phase 2) ---

    @Test
    void action_validEmailOtp_succeeds() {
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_OTP, "123456");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getAuthenticatorConfig()).thenReturn(null);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("email");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE)).thenReturn("123456");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_EXPIRY)).thenReturn(String.valueOf(Time.currentTime() + 300));
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS)).thenReturn("0");

        authenticator.action(context);

        verify(context).success();
    }

    @Test
    void action_validSmsOtp_succeeds() {
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_OTP, "654321");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getAuthenticatorConfig()).thenReturn(null);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("sms");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE)).thenReturn("654321");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_EXPIRY)).thenReturn(String.valueOf(Time.currentTime() + 300));
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS)).thenReturn("0");

        authenticator.action(context);

        verify(context).success();
    }

    @Test
    void action_validEmailOtp_marksEmailVerified() {
        setupCommonMocks();
        stubValidOtpSubmission("email", "123456");
        when(user.getEmail()).thenReturn("user@example.com");
        when(user.isEmailVerified()).thenReturn(false);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_TARGET)).thenReturn("user@example.com");

        authenticator.action(context);

        verify(user).setEmailVerified(true);
        verify(user, never()).setSingleAttribute(eq(SmsOtpConst.DEFAULT_PHONE_VERIFIED_ATTRIBUTE), anyString());
        verify(context).success();
    }

    @Test
    void action_validSmsOtp_marksPhoneVerified() {
        setupCommonMocks();
        stubValidOtpSubmission("sms", "654321");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_TARGET)).thenReturn("+1234567890");

        authenticator.action(context);

        verify(user).setSingleAttribute(SmsOtpConst.DEFAULT_PHONE_VERIFIED_ATTRIBUTE, "true");
        verify(user, never()).setEmailVerified(true);
        verify(context).success();
    }

    @Test
    void action_validOtp_markVerifiedDisabled_doesNotMarkAnything() {
        setupCommonMocks();
        stubValidOtpSubmission("sms", "654321");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_TARGET)).thenReturn("+1234567890");
        when(context.getAuthenticatorConfig()).thenReturn(authenticatorConfig);
        Map<String, String> config = new HashMap<>();
        config.put(OtpChannelChoiceConst.CONFIG_MARK_VERIFIED, "false");
        when(authenticatorConfig.getConfig()).thenReturn(config);

        authenticator.action(context);

        verify(user, never()).setSingleAttribute(eq(SmsOtpConst.DEFAULT_PHONE_VERIFIED_ATTRIBUTE), anyString());
        verify(user, never()).setEmailVerified(true);
        verify(context).success();
    }

    private void stubValidOtpSubmission(String channel, String code) {
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_OTP, code);
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getAuthenticatorConfig()).thenReturn(null);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn(channel);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE)).thenReturn(code);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_EXPIRY)).thenReturn(String.valueOf(Time.currentTime() + 300));
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS)).thenReturn("0");
    }

    @Test
    void action_invalidOtp_incrementsAttemptsAndFails() {
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_OTP, "999999");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getAuthenticatorConfig()).thenReturn(null);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("email");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE)).thenReturn("123456");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_EXPIRY)).thenReturn(String.valueOf(Time.currentTime() + 300));
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS)).thenReturn("0");
        when(context.form()).thenReturn(form);
        when(form.setError(anyString())).thenReturn(form);
        when(form.createForm(anyString())).thenReturn(formResponse);

        authenticator.action(context);

        verify(authSession).setAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS, "1");
        verify(context).failureChallenge(eq(AuthenticationFlowError.INVALID_CREDENTIALS), any());
        verify(context, never()).success();
    }

    @Test
    void action_emptyOtp_fails() {
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_OTP, "");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("email");
        when(context.form()).thenReturn(form);
        when(form.setError(anyString())).thenReturn(form);
        when(form.createForm(anyString())).thenReturn(formResponse);

        authenticator.action(context);

        verify(context).failureChallenge(eq(AuthenticationFlowError.INVALID_CREDENTIALS), any());
        verify(context, never()).success();
    }

    @Test
    void action_expiredOtp_resendsCodeViaEmail() throws Exception {
        setupCommonMocks();
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_OTP, "123456");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("email");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE)).thenReturn("123456");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_EXPIRY)).thenReturn(String.valueOf(Time.currentTime() - 10));
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS)).thenReturn("0");
        when(context.form()).thenReturn(form);
        when(form.setError(anyString())).thenReturn(form);
        when(form.createForm(anyString())).thenReturn(formResponse);

        authenticator.action(context);

        verifyEmailSentWithStoredCode();
        verify(context).failureChallenge(eq(AuthenticationFlowError.EXPIRED_CODE), any());
    }

    @Test
    void action_expiredOtp_resendsCodeViaSms() throws Exception {
        setupCommonMocks();
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_OTP, "123456");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("sms");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE)).thenReturn("123456");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_EXPIRY)).thenReturn(String.valueOf(Time.currentTime() - 10));
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS)).thenReturn("0");
        when(context.form()).thenReturn(form);
        when(form.setError(anyString())).thenReturn(form);
        when(form.createForm(anyString())).thenReturn(formResponse);

        authenticator.action(context);

        verify(smsProvider).send(eq("+1234567890"), anyString(), any());
        verify(context).failureChallenge(eq(AuthenticationFlowError.EXPIRED_CODE), any());
    }

    @Test
    void action_maxRetriesExceeded_fails() {
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_OTP, "999999");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getAuthenticatorConfig()).thenReturn(null);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("sms");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE)).thenReturn("123456");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_EXPIRY)).thenReturn(String.valueOf(Time.currentTime() + 300));
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS)).thenReturn("3");
        when(context.form()).thenReturn(form);
        when(form.setError(anyString())).thenReturn(form);
        when(form.createForm(anyString())).thenReturn(formResponse);

        authenticator.action(context);

        verify(context).failureChallenge(eq(AuthenticationFlowError.INVALID_CREDENTIALS), any());
        verify(form).setError(SmsOtpConst.ERROR_OTP_MAX_RETRIES);
    }

    @Test
    void action_missingSessionState_restartsChannelSelection() {
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_OTP, "123456");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("email");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE)).thenReturn(null);
        when(context.form()).thenReturn(form);
        when(form.createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT)).thenReturn(formResponse);

        authenticator.action(context);

        verify(authSession).removeAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL);
        verify(context).challenge(formResponse);
    }

    // --- Browser back button scenarios ---

    @Test
    void action_browserBack_reselectDifferentChannel_sendsNewOtp() throws Exception {
        // User selected email, got OTP form, pressed back, now selects SMS
        setupCommonMocks();
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, "sms");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.form()).thenReturn(form);
        when(form.createForm(SmsOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);
        // Existing channel note from previous selection
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("email");

        authenticator.action(context);

        // Old state should be cleared
        verify(authSession).removeAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE);
        verify(authSession).removeAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_EXPIRY);
        verify(authSession).removeAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS);
        // New channel should be set
        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL), eq("sms"));
        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE), anyString());
        // SMS should be sent (not email)
        verify(smsProvider).send(eq("+1234567890"), anyString(), any());
        verify(context).challenge(formResponse);
    }

    @Test
    void action_browserBack_reselectSameChannel_sendsNewOtp() throws Exception {
        // User selected email, got OTP form, pressed back, selects email again
        setupCommonMocks();
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, "email");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);
        // Existing channel note from previous selection
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("email");

        authenticator.action(context);

        // Old state should be cleared and new code generated
        verify(authSession).removeAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE);
        verify(authSession).removeAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_EXPIRY);
        verify(authSession).removeAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_ATTEMPTS);
        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL), eq("email"));
        verifyEmailSentWithStoredCode();
        verify(context).challenge(formResponse);
    }

    // --- No channel param and no session state ---

    @Test
    void action_noChannelParamNoSessionState_restartsSelection() {
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn(null);
        when(context.form()).thenReturn(form);
        when(form.createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT)).thenReturn(formResponse);

        authenticator.action(context);

        verify(context).challenge(formResponse);
    }

    // --- Custom config ---

    @Test
    void action_selectEmailWithCustomConfig_usesConfiguredCodeLength() throws Exception {
        setupCommonMocks();
        Map<String, String> config = new HashMap<>();
        config.put(OtpChannelChoiceConst.CONFIG_CODE_LENGTH, "8");
        config.put(OtpChannelChoiceConst.CONFIG_TTL, "600");
        when(authenticatorConfig.getConfig()).thenReturn(config);
        when(context.getAuthenticatorConfig()).thenReturn(authenticatorConfig);
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, "email");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.action(context);

        ArgumentCaptor<String> codeCaptor = ArgumentCaptor.forClass(String.class);
        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE), codeCaptor.capture());
        assertThat(codeCaptor.getValue().length(), equalTo(8));
    }

    // --- configuredFor / requiresUser ---

    @Test
    void requiresUser_returnsTrue() {
        assertThat(authenticator.requiresUser(), equalTo(true));
    }

    @Test
    void configuredFor_userWithEmail_returnsTrue() {
        when(user.getEmail()).thenReturn("test@example.com");
        assertThat(authenticator.configuredFor(session, realm, user), equalTo(true));
    }

    @Test
    void configuredFor_userWithPhone_returnsTrue() {
        when(user.getEmail()).thenReturn(null);
        when(user.getFirstAttribute(SmsOtpConst.DEFAULT_PHONE_ATTRIBUTE)).thenReturn("+1234567890");
        assertThat(authenticator.configuredFor(session, realm, user), equalTo(true));
    }

    @Test
    void configuredFor_userWithNeither_returnsFalse() {
        when(user.getEmail()).thenReturn(null);
        when(user.getFirstAttribute(SmsOtpConst.DEFAULT_PHONE_ATTRIBUTE)).thenReturn(null);
        assertThat(authenticator.configuredFor(session, realm, user), equalTo(false));
    }

    // --- Auto-route from upstream IdentifierFormAuthenticator ---

    @Test
    void authenticate_identifierTypeEmail_autoSendsEmailAndShowsOtpForm() throws Exception {
        setupCommonMocks();
        when(authSession.getAuthNote(IdentifierFormConst.AUTH_NOTE_IDENTIFIER_TYPE))
                .thenReturn(IdentifierUtil.IdentifierType.EMAIL.name());
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.authenticate(context);

        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL), eq("email"));
        verifyEmailSentWithStoredCode();
        verify(context).challenge(formResponse);
        verify(form, never()).createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT);
    }

    @Test
    void authenticate_identifierTypePhone_autoSendsSmsAndShowsOtpForm() throws Exception {
        setupCommonMocks();
        when(authSession.getAuthNote(IdentifierFormConst.AUTH_NOTE_IDENTIFIER_TYPE))
                .thenReturn(IdentifierUtil.IdentifierType.PHONE.name());
        when(context.form()).thenReturn(form);
        when(form.createForm(SmsOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.authenticate(context);

        verify(authSession).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL), eq("sms"));
        verify(smsProvider).send(eq("+1234567890"), anyString(), any());
        verify(context).challenge(formResponse);
        verify(form, never()).createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT);
    }

    @Test
    void authenticate_identifierTypeUsername_showsPicker() {
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(authSession.getAuthNote(IdentifierFormConst.AUTH_NOTE_IDENTIFIER_TYPE))
                .thenReturn(IdentifierUtil.IdentifierType.USERNAME.name());
        when(context.form()).thenReturn(form);
        when(form.createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT)).thenReturn(formResponse);

        authenticator.authenticate(context);

        verify(context).challenge(formResponse);
        verify(form).createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT);
    }

    @Test
    void authenticate_existingChannelNoteEmail_resendsViaEmail() throws Exception {
        setupCommonMocks();
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("email");
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.authenticate(context);

        verifyEmailSentWithStoredCode();
        verify(context).challenge(formResponse);
    }

    private void markInvited(String decision) {
        when(user.getFirstAttribute(OtpChannelChoiceConst.INVITED_ATTRIBUTE)).thenReturn(decision);
    }

    private void postChannel(String channel) {
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_CHANNEL, channel);
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
    }

    @Test
    void authenticate_invitedUser_sendsEmailWithoutPicker() throws Exception {
        setupCommonMocks();
        markInvited("invited");
        when(authSession.getAuthNote(IdentifierFormConst.AUTH_NOTE_IDENTIFIER_TYPE))
                .thenReturn(IdentifierUtil.IdentifierType.PHONE.name());
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.authenticate(context);

        verify(authSession).setAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL, "email");
        verify(emailSender).send(eq(realm), eq(user), anyString());
        verify(smsProvider, never()).send(anyString(), anyString(), any());
        verify(form, never()).createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT);
        verify(context).challenge(formResponse);
    }

    @Test
    void action_invitedUserPostsSms_sendsEmailInstead() throws Exception {
        setupCommonMocks();
        markInvited("invited");
        postChannel("sms");
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.action(context);

        verify(authSession).setAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL, "email");
        verify(authSession, never()).setAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL, "sms");
        verify(smsProvider, never()).send(anyString(), anyString(), any());
        verify(emailSender).send(eq(realm), eq(user), anyString());
        verify(context).challenge(formResponse);
    }

    @Test
    void action_invitedUserMissingSessionState_sendsEmailWithoutPicker() throws Exception {
        setupCommonMocks();
        markInvited("invited");
        MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
        formParams.putSingle(OtpChannelChoiceAuthenticator.PARAM_OTP, "123456");
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL)).thenReturn("email");
        when(authSession.getAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE)).thenReturn(null);
        when(context.form()).thenReturn(form);
        when(form.createForm(EmailOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.action(context);

        verify(emailSender).send(eq(realm), eq(user), anyString());
        verify(form, never()).createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT);
        verify(context).challenge(formResponse);
    }

    @Test
    void authenticate_otherDecision_showsPicker() {
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getUser()).thenReturn(user);
        markInvited("approved");
        when(context.form()).thenReturn(form);
        when(form.createForm(OtpChannelChoiceAuthenticator.TEMPLATE_CHANNEL_SELECT)).thenReturn(formResponse);

        authenticator.authenticate(context);

        verify(context).challenge(formResponse);
    }

    @Test
    void action_otherDecisionPostsSms_sendsSms() throws Exception {
        setupCommonMocks();
        markInvited("approved");
        postChannel("sms");
        when(context.form()).thenReturn(form);
        when(form.createForm(SmsOtpConst.LOGIN_TEMPLATE)).thenReturn(formResponse);

        authenticator.action(context);

        verify(authSession).setAuthNote(OtpChannelChoiceAuthenticator.AUTH_NOTE_CHANNEL, "sms");
        verify(smsProvider).send(eq("+1234567890"), anyString(), any());
        verify(emailSender, never()).send(any(), any(), anyString());
    }

    /** The sender received this realm, this user and exactly the code stored in the auth session. */
    private void verifyEmailSentWithStoredCode() throws Exception {
        ArgumentCaptor<String> stored = ArgumentCaptor.forClass(String.class);
        verify(authSession, atLeastOnce()).setAuthNote(eq(OtpChannelChoiceAuthenticator.AUTH_NOTE_CODE), stored.capture());
        verify(emailSender).send(realm, user, stored.getValue());
    }
}
