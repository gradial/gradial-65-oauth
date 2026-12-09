package com.gradial.core.oauth.username;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

import javax.jcr.Session;
import javax.security.auth.spi.LoginModule;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.apache.felix.jaas.LoginModuleFactory;
import org.apache.jackrabbit.api.security.user.UserManager;
import org.apache.sling.auth.core.spi.AuthenticationInfo;
import org.apache.sling.auth.core.spi.AuthenticationInfoPostProcessor;
import org.apache.sling.jcr.api.SlingRepository;
import org.apache.sling.jcr.api.SlingRepositoryInitializer;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.ConfigurationPolicy;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.metatype.annotations.Designate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.adobe.granite.oauth.server.OAuth2ResourceServer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Off without a configuration. Adobe's handler runs first and unchanged: it checks the token's signature, expiry, type
 * and revocation, creates the per-token user and grants it the token's scopes. Only then does this swap the
 * credentials, so {@link UsernameLoginModule} opens the session with that per-token user's principals (its exact
 * permissions) under the configured user ID. A setup problem refuses the sign-in; it never falls back to the long ID.
 */
@Component(service = {AuthenticationInfoPostProcessor.class, LoginModuleFactory.class}, immediate = true,
        configurationPolicy = ConfigurationPolicy.REQUIRE,
        property = {"jaas.controlFlag=sufficient", "jaas.ranking:Integer=1100", "jaas.realmName=jackrabbit.oak"})
@Designate(ocd = UsernameConfiguration.class)
public class OAuthUsername implements AuthenticationInfoPostProcessor, LoginModuleFactory {
    private static final Logger LOG = LoggerFactory.getLogger(OAuthUsername.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String PREFIX = "oauth-";
    private static final String CREDENTIALS = "user.jcr.credentials";
    private static final long RETRY_MS = 10_000;
    private static final int MAX_ENTRIES = 20;
    private static final Pattern USERNAME = Pattern.compile("[a-z0-9][a-z0-9._-]{0,63}");
    private static final Pattern DISPLAY_NAME = Pattern.compile("[^\\p{Cntrl}]+");
    static final Pattern CLIENT_ID = Pattern.compile("[A-Za-z0-9._:-]{1,128}");
    static final Pattern SCOPE = Pattern.compile("[A-Za-z0-9._:-]{1,64}");

    @Reference
    OAuth2ResourceServer server;

    private String username;
    private String displayName;
    private Set<String> clientIds;
    private Set<String> scopes;
    private BundleContext context;
    private ServiceRegistration<SlingRepositoryInitializer> initializer;
    private long lastSetup;

    @Activate
    void activate(BundleContext bundleContext, UsernameConfiguration config) {
        // Normalized once here; every later use reads these fields. Oak matches user IDs without regard to case.
        username = config.username() == null ? "" : config.username().trim().toLowerCase(Locale.ROOT);
        displayName = config.displayName() == null ? "" : config.displayName().trim();
        clientIds = clean(config.clientIds(), CLIENT_ID);
        scopes = clean(config.scopes(), SCOPE);
        if (!USERNAME.matcher(username).matches() || username.startsWith(PREFIX)) {
            throw new IllegalArgumentException("Gradial OAuth username must be 1 to 64 letters, digits, '.', '_' or '-', start with a letter or digit, and not start with oauth-");
        }
        if (displayName.isEmpty() || displayName.length() > 100 || !DISPLAY_NAME.matcher(displayName).matches()) {
            throw new IllegalArgumentException("Gradial OAuth display name must be 1 to 100 characters without control characters");
        }
        context = bundleContext;
        setUp();
    }

    @Deactivate
    synchronized void deactivate() {
        if (initializer != null) initializer.unregister();
        initializer = null;
        context = null;
    }

    /** Trimmed, de-duplicated and sorted; refuses an empty list, more than {@value #MAX_ENTRIES} entries or an odd value. */
    static Set<String> clean(String[] values, Pattern allowed) {
        Set<String> out = new TreeSet<>();
        if (values != null) for (String value : values) {
            String trimmed = value == null ? "" : value.trim();
            if (trimmed.isEmpty()) continue;
            if (!allowed.matcher(trimmed).matches()) throw new IllegalArgumentException("Gradial OAuth username setting has an invalid entry");
            out.add(trimmed);
        }
        if (out.isEmpty() || out.size() > MAX_ENTRIES) {
            throw new IllegalArgumentException("Gradial OAuth username needs 1 to " + MAX_ENTRIES + " client IDs and 1 to " + MAX_ENTRIES + " scopes");
        }
        return Collections.unmodifiableSet(out);
    }

    @Override
    public void postProcess(AuthenticationInfo info, HttpServletRequest request, HttpServletResponse response) {
        if (info == null || !"OAUTH2SERVER".equals(info.getAuthType())) return;
        String tokenUserId = info.getUser();
        // A token with Adobe's "replicate" scope runs as replication-receiver and is left alone.
        if (tokenUserId == null || !tokenUserId.startsWith(PREFIX)) return;
        JsonNode claims = claims(tokenUserId);
        if (claims == null || !clientIds.contains(claims.path("aud").asText())) return;
        info.setUser(username);
        Set<String> granted = new HashSet<>();
        for (String scope : claims.path("scope").asText().split(",")) granted.add(scope.trim());
        info.put(CREDENTIALS, new TokenCredentials(tokenUserId, granted));
    }

    /** The claims of the token Granite accepted, read back from the user ID it built, not from the request. */
    static JsonNode claims(String tokenUserId) {
        try {
            String[] parts = new StringBuilder(tokenUserId.substring(PREFIX.length())).reverse().toString().split("\\.");
            return JSON.readTree(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
        } catch (java.io.IOException | RuntimeException e) {
            return null;
        }
    }

    @Override
    public LoginModule createLoginModule() { return new UsernameLoginModule(this); }

    String username() { return username; }

    /** Null when the token carries every configured scope. Checked before the account, and never triggers a resync. */
    String tokenRefusal(TokenCredentials token) {
        return token.scopes.containsAll(scopes) ? null : "the token lacks a configured scope";
    }

    /** Null when the configured user is ours and holds exactly the configured scopes, else the reason. */
    String accountRefusal(UserManager users) throws javax.jcr.RepositoryException {
        try {
            return UsernameAccount.problem(users.getAuthorizable(username), UsernameAccount.grants(server, scopes));
        } catch (IllegalStateException e) {
            return e.getMessage();
        }
    }

    /**
     * Creates the user and its permissions. jcr.base runs a newly registered initializer at once with its own
     * repository, so no service user with rights over users and permissions is left behind.
     */
    final synchronized void setUp() {
        long now = System.currentTimeMillis();
        if (context == null || now - lastSetup < RETRY_MS) return;
        lastSetup = now;
        if (initializer != null) initializer.unregister();
        initializer = context.registerService(SlingRepositoryInitializer.class, this::process, null);
    }

    private void process(SlingRepository repository) {
        try {
            List<String> grants = UsernameAccount.grants(server, scopes);
            @SuppressWarnings("deprecation")
            Session session = repository.loginAdministrative(null);
            try {
                UsernameAccount.apply(session, username, displayName, grants);
            } finally {
                session.logout();
            }
        } catch (Exception | LinkageError e) {
            // Never throw: an exception here at startup would stop AEM's repository from registering.
            LOG.error("Gradial OAuth username {} is not ready, so its OAuth clients cannot sign in: {}", username, e.toString());
        }
    }
}
