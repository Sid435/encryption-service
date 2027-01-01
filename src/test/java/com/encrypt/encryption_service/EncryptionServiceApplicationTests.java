package com.encrypt.encryption_service;

import com.encrypt.encryption_service.db.Role;
import com.encrypt.encryption_service.db.UserEntity;
import com.encrypt.encryption_service.repository.KeysRepository;
import com.encrypt.encryption_service.repository.UserDeviceDetailsRepository;
import com.encrypt.encryption_service.repository.UserRepository;
import com.jayway.jsonpath.JsonPath;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mail.MailSendException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Runs the whole application against an in-memory database, with keys generated per run. */
@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:test;MODE=MySQL;NON_KEYWORDS=USER",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.mail.username=sender@example.com",
        "spring.mail.password=unused",
        "application.security.cors.allowed-origins=https://app.example.com"
})
@AutoConfigureMockMvc
class EncryptionServiceApplicationTests {

    private static final String PASSWORD = "correct horse battery";

    @TempDir
    static Path keysDir;

    @Autowired
    MockMvc mvc;
    @Autowired
    UserRepository users;
    @Autowired
    KeysRepository keys;
    @Autowired
    UserDeviceDetailsRepository sessions;
    @MockitoBean
    JavaMailSender mailSender;

    record Account(String userId, String email, String accessToken, String refreshToken) {
    }

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        for (String name : new String[]{"access", "refresh"}) {
            KeyPair pair = generator.generateKeyPair();
            writePem(name + "-private.pem", "PRIVATE KEY", pair.getPrivate().getEncoded());
            writePem(name + "-public.pem", "PUBLIC KEY", pair.getPublic().getEncoded());
        }
        Files.writeString(keysDir.resolve("aes-key.key"), Base64.getEncoder().encodeToString(new byte[32]) + "\n");
        registry.add("KEYS_DIR", () -> "file:" + keysDir);
    }

    private static void writePem(String file, String type, byte[] der) throws Exception {
        Files.writeString(keysDir.resolve(file), "-----BEGIN " + type + "-----\n"
                + Base64.getMimeEncoder().encodeToString(der) + "\n-----END " + type + "-----\n");
    }

    @BeforeEach
    void mail() {
        when(mailSender.createMimeMessage()).thenAnswer(i -> new MimeMessage((Session) null));
    }

    @Test
    void encryptedFileCanOnlyBeDecryptedByItsReceiver() throws Exception {
        Account sender = signUp();
        Account receiver = signUp();
        byte[] encrypted = encrypt(sender, receiver, "top secret");

        mvc.perform(decrypt(receiver, encrypted)).andExpect(status().isOk())
                .andExpect(jsonPath("$.data.decodeFile")
                        .value(Base64.getEncoder().encodeToString("top secret".getBytes())));
        mvc.perform(decrypt(sender, encrypted)).andExpect(status().isBadRequest());
        mvc.perform(multipart("/file/decrypt").file(new MockMultipartFile("file", encrypted))
                        .param("userId", receiver.userId()).header("Authorization", bearer(sender.accessToken())))
                .andExpect(status().isForbidden());
    }

    @Test
    void oversizedKeyLengthIsRejected() throws Exception {
        mvc.perform(decrypt(signUp(), new byte[]{0x7f, -1, -1, -1, 1, 2, 3, 4})).andExpect(status().isBadRequest());
    }

    @Test
    void encodeReportsErrorsAndMailFailures() throws Exception {
        Account user = signUp();
        mvc.perform(encode(user, "nobody@example.com", "x")).andExpect(status().isNotFound());
        mvc.perform(encode(user, user.email(), "")).andExpect(status().isBadRequest());

        mvc.perform(encode(user, user.email(), "x")).andExpect(jsonPath("$.data.emailSent").value(true));
        doThrow(new MailSendException("down")).when(mailSender).send(any(MimeMessage.class));
        mvc.perform(encode(user, user.email(), "x")).andExpect(status().isOk())
                .andExpect(jsonPath("$.data.emailSent").value(false));
    }

    @Test
    void signUpCannotTakeOverAnExistingAccount() throws Exception {
        Account victim = signUp();
        mvc.perform(credentials("/user/signup", victim.email().toUpperCase(), "another password"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.data").isEmpty());
    }

    @Test
    void signUpValidatesInput() throws Exception {
        mvc.perform(credentials("/user/signup", "not-an-email", PASSWORD)).andExpect(status().isBadRequest());
        mvc.perform(credentials("/user/signup", newEmail(), "short")).andExpect(status().isBadRequest());
        // 72 characters, but more than the 72 bytes BCrypt can use
        mvc.perform(credentials("/user/signup", newEmail(), "é".repeat(72))).andExpect(status().isBadRequest());
        mvc.perform(post("/user/signup").contentType(MediaType.APPLICATION_JSON).content("{bad"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void loginRequiresTheRightPassword() throws Exception {
        Account user = signUp();
        mvc.perform(credentials("/user/login", user.email(), PASSWORD)).andExpect(status().isOk())
                .andExpect(jsonPath("$.data.userId").value(user.userId()));
        mvc.perform(credentials("/user/login", user.email(), "wrong password"))
                .andExpect(status().isUnauthorized());
        mvc.perform(credentials("/user/login", newEmail(), PASSWORD)).andExpect(status().isUnauthorized());
    }

    @Test
    void protectedEndpointsRequireAnAccessToken() throws Exception {
        Account user = signUp();
        mvc.perform(delete("/user/delete")).andExpect(status().isUnauthorized());
        mvc.perform(post("/user/logout").header("Authorization", "Bearer garbage"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/user/logout").header("Authorization", bearer(user.refreshToken())))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/no/such/path")).andExpect(status().isUnauthorized());
    }

    @Test
    void refreshTokensWorkOnceAndReplaceTheSession() throws Exception {
        Account user = signUp();
        String body = mvc.perform(token("/user/refresh", user.refreshToken())).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        mvc.perform(token("/user/refresh", user.refreshToken())).andExpect(status().isUnauthorized());
        mvc.perform(token("/user/refresh", user.accessToken())).andExpect(status().isUnauthorized());
        assertFalse(isValid(JsonPath.read(body, "$.data.accessToken"), user.accessToken()));
    }

    @Test
    void logoutRevokesOnlyThatSession() throws Exception {
        Account first = signUp();
        String body = mvc.perform(credentials("/user/login", first.email(), PASSWORD))
                .andReturn().getResponse().getContentAsString();
        String second = JsonPath.read(body, "$.data.accessToken");
        assertTrue(isValid(second, first.accessToken()));

        mvc.perform(post("/user/logout").header("Authorization", bearer(first.accessToken())))
                .andExpect(status().isOk());
        assertFalse(isValid(second, first.accessToken()));
        mvc.perform(token("/user/refresh", first.refreshToken())).andExpect(status().isUnauthorized());
        assertTrue(isValid(second, second));
    }

    @Test
    void usersCanOnlyDeleteThemselves() throws Exception {
        Account attacker = signUp();
        Account victim = signUp();
        mvc.perform(delete("/user/delete").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"userId\":\"" + victim.userId() + "\"}")
                        .header("Authorization", bearer(attacker.accessToken())))
                .andExpect(status().isForbidden());

        long keysBefore = keys.count();
        long sessionsBefore = sessions.count();
        mvc.perform(delete("/user/delete").header("Authorization", bearer(victim.accessToken())))
                .andExpect(status().isOk());
        assertTrue(users.getUserByEmail(victim.email()).isEmpty());
        assertEquals(keysBefore - 1, keys.count());
        assertEquals(sessionsBefore - 1, sessions.count());
    }

    @Test
    void onlyAdminsCanListUsers() throws Exception {
        Account account = signUp();
        mvc.perform(get("/user/").header("Authorization", bearer(account.accessToken())))
                .andExpect(status().isForbidden());

        UserEntity user = users.getUserByUserId(account.userId());
        user.setRole(Role.ADMIN);
        users.save(user);
        mvc.perform(get("/user/").header("Authorization", bearer(account.accessToken())))
                .andExpect(status().isOk());
    }

    @Test
    void corsAllowsOnlyConfiguredOrigins() throws Exception {
        mvc.perform(preflight("https://app.example.com")).andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "https://app.example.com"));
        mvc.perform(preflight("https://evil.example.com")).andExpect(status().isForbidden());
    }

    @Test
    void secretsAreNotInToString() throws Exception {
        UserEntity user = users.getUserByUserId(signUp().userId());
        assertFalse(user.toString().contains(user.getPassword()));
    }

    private static MockHttpServletRequestBuilder preflight(String origin) {
        return options("/file/decrypt").header("Origin", origin)
                .header("Access-Control-Request-Method", "POST")
                .header("Access-Control-Request-Headers", "authorization");
    }

    private Account signUp() throws Exception {
        String email = newEmail();
        String body = mvc.perform(credentials("/user/signup", email, PASSWORD)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return new Account(JsonPath.read(body, "$.data.userId"), email,
                JsonPath.read(body, "$.data.accessToken"), JsonPath.read(body, "$.data.refreshToken"));
    }

    private byte[] encrypt(Account sender, Account receiver, String content) throws Exception {
        String body = mvc.perform(encode(sender, receiver.email(), content)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return Base64.getDecoder().decode(JsonPath.<String>read(body, "$.data.fileEncode"));
    }

    private boolean isValid(String callerToken, String token) throws Exception {
        String body = mvc.perform(token("/user/token/validate", token).header("Authorization", bearer(callerToken)))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.data");
    }

    private static MockHttpServletRequestBuilder encode(Account sender, String receiverEmail, String content) {
        return multipart("/file/encode")
                .file(new MockMultipartFile("file", "../notes.txt", "text/plain", content.getBytes()))
                .param("receiverEmail", receiverEmail)
                .header("Authorization", bearer(sender.accessToken()));
    }

    private static MockHttpServletRequestBuilder decrypt(Account user, byte[] encrypted) {
        return multipart("/file/decrypt").file(new MockMultipartFile("file", encrypted))
                .header("Authorization", bearer(user.accessToken()));
    }

    private static MockHttpServletRequestBuilder credentials(String path, String email, String password) {
        return post(path).contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\",\"name\":\"Test\"}");
    }

    private static MockHttpServletRequestBuilder token(String path, String token) {
        return post(path).contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"" + token + "\"}");
    }

    private static String bearer(String token) {
        return "Bearer " + token;
    }

    private static String newEmail() {
        return UUID.randomUUID() + "@example.com";
    }
}
