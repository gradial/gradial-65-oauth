package com.gradial.core.oauth.username;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import javax.jcr.Credentials;
import javax.jcr.LoginException;
import javax.jcr.Node;
import javax.jcr.Repository;
import javax.jcr.RepositoryException;
import javax.jcr.Session;
import javax.jcr.SimpleCredentials;
import javax.jcr.security.Privilege;
import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.login.AppConfigurationEntry;
import javax.security.auth.login.Configuration;
import javax.security.auth.spi.LoginModule;

import org.apache.jackrabbit.api.JackrabbitSession;
import org.apache.jackrabbit.api.security.user.Group;
import org.apache.jackrabbit.api.security.user.User;
import org.apache.jackrabbit.api.security.user.UserManager;
import org.apache.jackrabbit.commons.jackrabbit.authorization.AccessControlUtils;
import org.apache.jackrabbit.oak.Oak;
import org.apache.jackrabbit.oak.jcr.Jcr;
import org.apache.jackrabbit.oak.security.authentication.user.LoginModuleImpl;
import org.apache.jackrabbit.oak.security.internal.SecurityProviderBuilder;
import org.apache.jackrabbit.oak.spi.security.ConfigurationParameters;
import org.apache.jackrabbit.oak.spi.security.user.UserConfiguration;
import org.apache.sling.auth.core.spi.AuthenticationInfo;
import org.apache.sling.jcr.api.SlingRepository;
import org.apache.sling.jcr.api.SlingRepositoryInitializer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;

import com.adobe.granite.oauth.server.OAuth2ResourceServer;
import com.adobe.granite.oauth.server.Scope;
import com.adobe.granite.oauth.server.ScopeWithPrivileges;

/** Real Oak sessions through real JAAS, with the per-token users Granite would create. */
class OAuthUsernameTest {
    private static OAuthUsername current;
    private final Map<String, Scope> registered = new HashMap<>();
    private final OAuth2ResourceServer server = mock(OAuth2ResourceServer.class);
    private Configuration previous;
    private Repository repository;
    private Session admin;
    private OAuthUsername subject;

    /** Stands in for Felix JAAS, which creates modules through the factory. */
    public static class Bridge implements LoginModule {
        private final LoginModule delegate = current.createLoginModule();
        @Override public void initialize(Subject s, CallbackHandler h, Map<String, ?> shared, Map<String, ?> options) { delegate.initialize(s, h, shared, options); }
        @Override public boolean login() throws javax.security.auth.login.LoginException { return delegate.login(); }
        @Override public boolean commit() throws javax.security.auth.login.LoginException { return delegate.commit(); }
        @Override public boolean abort() throws javax.security.auth.login.LoginException { return delegate.abort(); }
        @Override public boolean logout() throws javax.security.auth.login.LoginException { return delegate.logout(); }
    }

    @BeforeEach
    void start() throws Exception {
        try { previous = Configuration.getConfiguration(); } catch (SecurityException none) { previous = null; }
        Configuration.setConfiguration(new Configuration() {
            @Override public AppConfigurationEntry[] getAppConfigurationEntry(String name) {
                return new AppConfigurationEntry[] {
                    new AppConfigurationEntry(Bridge.class.getName(), AppConfigurationEntry.LoginModuleControlFlag.SUFFICIENT, Collections.emptyMap()),
                    new AppConfigurationEntry(LoginModuleImpl.class.getName(), AppConfigurationEntry.LoginModuleControlFlag.REQUIRED, Collections.emptyMap())};
            }
        });
        when(server.getScope(anyString())).thenAnswer(call -> registered.get(call.<String>getArgument(0)));
        scope("site", "/content/site", "jcr:read", "rep:write");
        scope("dam", "/content/dam", "jcr:read", "rep:write");
        subject = new OAuthUsername();
        subject.server = server;
        current = subject;
        Map<String, Object> paths = new HashMap<>();
        paths.put("usersPath", "/home/users");
        paths.put("groupsPath", "/home/groups");
        repository = new Jcr(new Oak()).with(SecurityProviderBuilder.newBuilder()
                .with(ConfigurationParameters.of(UserConfiguration.NAME, ConfigurationParameters.of(paths))).build()).createRepository();
        admin = adminSession();
        Node content = admin.getRootNode().addNode("content");
        content.addNode("site");
        content.addNode("dam");
        content.addNode("secret");
        admin.save();
    }

    @AfterEach
    void stop() {
        admin.logout();
        Configuration.setConfiguration(previous);
    }

    @Test
    void eachTokenKeepsItsOwnPermissionsInEitherOrder() throws Exception {
        activate("site");
        String narrow = token("client", "site");
        String wide = token("client", "site,dam");
        for (String[] order : new String[][] {{narrow, wide}, {wide, narrow}}) {
            Session first = open(order[0]);
            Session second = open(order[1]);
            for (Session session : new Session[] {first, second}) {
                boolean isWide = (session == first ? order[0] : order[1]).equals(wide);
                assertEquals("gradial", session.getUserID());
                assertTrue(session.hasPermission("/content/site/x", Session.ACTION_ADD_NODE));
                assertEquals(isWide, session.nodeExists("/content/dam"));
                assertEquals(isWide, session.hasPermission("/content/dam/x", Session.ACTION_ADD_NODE));
                assertFalse(session.nodeExists("/content/secret"));
            }
            first.logout();
            second.logout();
        }
    }

    @Test
    void createdByIsTheUsernameAndClonesKeepTheTokensPermissions() throws Exception {
        activate("site");
        Session session = open(token("client", "site,dam"));
        session.getNode("/content/dam").addNode("page").addMixin("mix:created");
        session.save();
        assertEquals("gradial", admin.getProperty("/content/dam/page/jcr:createdBy").getString());
        Session clone = session.impersonate(new SimpleCredentials("gradial", new char[0]));
        assertEquals("gradial", clone.getUserID());
        assertTrue(clone.nodeExists("/content/dam"));
        assertFalse(clone.nodeExists("/content/secret"));
        assertThrows(LoginException.class, () -> session.impersonate(new SimpleCredentials("admin", new char[0])));
    }

    @Test
    void backgroundJobsGetOnlyTheConfiguredScopes() throws Exception {
        activate("site");
        Session job = admin.impersonate(new SimpleCredentials("gradial", new char[0]));
        assertTrue(job.hasPermission("/content/site/x", Session.ACTION_ADD_NODE));
        assertFalse(job.nodeExists("/content/dam"));
        String home = users().getAuthorizable("gradial").getPath();
        assertTrue(job.nodeExists(home));
        assertFalse(job.hasPermission(home + "/x", Session.ACTION_ADD_NODE));
        assertFalse(job.hasPermission(home + "/gradialOauthGrants", Session.ACTION_SET_PROPERTY));
        // Cloning a background session must not turn it into a token session.
        assertFalse(job.impersonate(new SimpleCredentials("gradial", new char[0])).nodeExists("/content/dam"));
    }

    @Test
    void refusesATokenThatLacksAConfiguredScopeOrWhoseUserIsGone() throws Exception {
        activate("site");
        assertThrows(LoginException.class, () -> open(token("client", "dam")));
        String removed = token("client", "site");
        users().getAuthorizable(removed).remove();
        admin.save();
        assertThrows(LoginException.class, () -> open(removed));
    }

    @Test
    void refusesWhenTheUserJoinsAGroupOrIsNotOurs() throws Exception {
        activate("site");
        String token = token("client", "site");
        Group group = users().createGroup("authors");
        group.addMember(users().getAuthorizable("gradial"));
        admin.save();
        assertThrows(LoginException.class, () -> open(token));
        group.removeMember(users().getAuthorizable("gradial"));
        users().getAuthorizable("gradial").remove();
        users().createUser("gradial", "secret");
        admin.save();
        assertThrows(LoginException.class, () -> open(token));
    }

    @Test
    void anAccountThatExistedBeforeTheConfigIsNeverReusedOrChanged() throws Exception {
        User mine = users().createUser("gradial", "secret");
        AccessControlUtils.addAccessControlEntry(admin, "/content/secret", mine.getPrincipal(), new String[] {"jcr:all"}, true);
        admin.save();
        uk.org.lidalia.slf4jtest.TestLoggerFactory.clearAll();
        activate(false, "site");
        String token = token("client", "site,dam");
        assertThrows(LoginException.class, () -> open(token));
        assertRefusalLogged();
        User after = (User) users().getAuthorizable("gradial");
        assertFalse(after.hasProperty("gradialOauthGrants"));
        assertFalse(after.hasProperty("profile/givenName"));
        assertNull(entry("/", "gradial"));
        assertNull(entry("/content/site", "gradial"));
        assertNotNull(entry("/content/secret", "gradial"));
        // Its own sign-in still works and it keeps exactly its own permissions.
        Session own = repository.login(new SimpleCredentials("gradial", "secret".toCharArray()));
        assertTrue(own.hasPermission("/content/secret/x", Session.ACTION_ADD_NODE));
        assertFalse(own.nodeExists("/content/site"));
        // Removal refuses to touch it as well.
        OAuthUsernameRemoval.run(sling(), "gradial", new String[] {"/content/secret"});
        admin.refresh(false);
        assertNotNull(users().getAuthorizable("gradial"));
        assertNotNull(entry("/content/secret", "gradial"));
    }

    @Test
    void anAccountCreatedAfterTheConfigIsRefusedAndTokensNeverGetItsPermissions() throws Exception {
        activate("site");
        String token = token("client", "site");
        Session before = open(token);
        assertFalse(before.nodeExists("/content/secret"));
        users().getAuthorizable("gradial").remove();
        User other = users().createUser("gradial", "secret");
        AccessControlUtils.addAccessControlEntry(admin, "/content/secret", other.getPrincipal(), new String[] {"jcr:all"}, true);
        admin.save();
        uk.org.lidalia.slf4jtest.TestLoggerFactory.clearAll();
        assertThrows(LoginException.class, () -> open(token));
        assertRefusalLogged();
        // A session opened before the swap still holds only the token's principals.
        before.refresh(false);
        assertFalse(before.nodeExists("/content/secret"));
        assertFalse(before.impersonate(new SimpleCredentials("gradial", new char[0])).nodeExists("/content/secret"));
        assertFalse(((User) users().getAuthorizable("gradial")).hasProperty("gradialOauthGrants"));
    }

    @Test
    void removalDeletesOnlyWhatThisAddOnCreated() throws Exception {
        activate("site");
        assertNotNull(entry("/content/site", "gradial"));
        OAuthUsernameRemoval.run(sling(), "gradial", new String[] {"/"});
        admin.refresh(false);
        assertNull(users().getAuthorizable("gradial"));
        assertNull(entry("/", "gradial"));
        assertNull(entry("/content/site", "gradial"));
    }

    private void assertRefusalLogged() {
        assertTrue(uk.org.lidalia.slf4jtest.TestLoggerFactory.getAllLoggingEvents().stream().anyMatch(e -> e.getArguments().stream()
                .anyMatch(a -> String.valueOf(a).contains("belongs to an existing account that this add-on did not create"))),
                "the refusal names the existing account");
    }

    private javax.jcr.security.AccessControlEntry entry(String path, String principal) throws RepositoryException {
        for (javax.jcr.security.AccessControlPolicy policy : admin.getAccessControlManager().getPolicies(path)) {
            if (policy instanceof javax.jcr.security.AccessControlList) {
                for (javax.jcr.security.AccessControlEntry ace : ((javax.jcr.security.AccessControlList) policy).getAccessControlEntries()) {
                    if (principal.equals(ace.getPrincipal().getName())) return ace;
                }
            }
        }
        return null;
    }

    private SlingRepository sling() throws RepositoryException {
        SlingRepository sling = mock(SlingRepository.class);
        when(sling.loginAdministrative(any())).thenAnswer(login -> adminSession());
        return sling;
    }

    @Test
    void scopeChangeReplacesTheBackgroundPermissions() throws Exception {
        activate("site");
        scope("site", "/content/dam", "jcr:read");
        assertThrows(LoginException.class, () -> open(token("client", "site")), "a retry runs at most every ten seconds");
        activate("site");
        open(token("client", "site")).logout();
        Session job = admin.impersonate(new SimpleCredentials("gradial", new char[0]));
        assertFalse(job.nodeExists("/content/site"));
        assertTrue(job.nodeExists("/content/dam"));
        assertFalse(job.hasPermission("/content/dam/x", Session.ACTION_ADD_NODE));
    }

    @Test
    void nobodyCanSignInAsTheUserWithAPassword() throws Exception {
        activate("site");
        for (String password : new String[] {"", "gradial", "null"}) {
            assertThrows(LoginException.class, () -> repository.login(new SimpleCredentials("gradial", password.toCharArray())));
        }
    }

    @Test
    void leavesOtherClientsAndSignInTypesAlone() throws Exception {
        activate("site");
        String other = id("someone-else", "site");
        for (AuthenticationInfo info : new AuthenticationInfo[] {new AuthenticationInfo("OAUTH2SERVER", other),
                new AuthenticationInfo("OAUTH2SERVER", "replication-receiver"), new AuthenticationInfo("OAUTH2SERVER", "oauth-broken"),
                new AuthenticationInfo("TOKEN", id("client", "site"))}) {
            String before = info.getUser();
            subject.postProcess(info, null, null);
            assertEquals(before, info.getUser());
            assertNull(info.get("user.jcr.credentials"));
        }
        subject.postProcess(null, null, null);
        subject.postProcess(AuthenticationInfo.FAIL_AUTH, null, null);
    }

    @Test
    void refusesOutOfBoundsSettingsAndNormalizesTheUsernameOnce() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> configure(" ", "Gradial", new String[] {"client"}, new String[] {"site"}));
        assertThrows(IllegalArgumentException.class, () -> configure("oauth-gradial", "Gradial", new String[] {"client"}, new String[] {"site"}));
        assertThrows(IllegalArgumentException.class, () -> configure("gr adial", "Gradial", new String[] {"client"}, new String[] {"site"}));
        assertThrows(IllegalArgumentException.class, () -> configure(repeat('a', 65), "Gradial", new String[] {"client"}, new String[] {"site"}));
        assertThrows(IllegalArgumentException.class, () -> configure("gradial", repeat('G', 101), new String[] {"client"}, new String[] {"site"}));
        assertThrows(IllegalArgumentException.class, () -> configure("gradial", "Gra\ndial", new String[] {"client"}, new String[] {"site"}));
        assertThrows(IllegalArgumentException.class, () -> configure("gradial", "Gradial", new String[] {" "}, new String[] {"site"}));
        assertThrows(IllegalArgumentException.class, () -> configure("gradial", "Gradial", new String[] {"client"}, new String[0]));
        assertThrows(IllegalArgumentException.class, () -> configure("gradial", "Gradial", new String[] {"cli ent"}, new String[] {"site"}));
        String[] many = new String[21];
        for (int i = 0; i < many.length; i++) many[i] = "c" + i;
        assertThrows(IllegalArgumentException.class, () -> configure("gradial", "Gradial", many, new String[] {"site"}));
        assertNull(users().getAuthorizable("gradial"));
        configure(" Gradial ", "Gradial", new String[] {" client ", "client"}, new String[] {"site"});
        admin.refresh(false);
        assertEquals("gradial", users().getAuthorizable("gradial").getID());
        Session session = open(token("client", "site"));
        assertEquals("gradial", session.getUserID());
        session.logout();
    }

    @Test
    void anAccountWhoseIdDiffersOnlyInCaseIsAlsoNeverReused() throws Exception {
        users().createUser("Gradial", "secret");
        admin.save();
        uk.org.lidalia.slf4jtest.TestLoggerFactory.clearAll();
        activate(false, "site");
        assertThrows(LoginException.class, () -> open(token("client", "site")));
        assertFalse(users().getAuthorizable("Gradial").hasProperty("gradialOauthGrants"));
        assertRefusalLogged();
    }

    @Test
    void aTokenThatLacksAScopeIsRefusedWithoutResyncingTheAccount() throws Exception {
        activate("site");
        int before = registrations;
        assertThrows(LoginException.class, () -> open(token("client", "dam")));
        assertEquals(before, registrations);
    }

    private static String repeat(char c, int n) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < n; i++) out.append(c);
        return out.toString();
    }

    private void activate(String... scopes) throws Exception { activate(true, scopes); }

    private void activate(boolean expectOurs, String... scopes) throws Exception {
        configure("gradial", "Gradial", new String[] {"client"}, scopes);
        admin.refresh(false);
        if (expectOurs) assertTrue(users().getAuthorizable("gradial").hasProperty("gradialOauthGrants"));
    }

    private int registrations;

    private void configure(String username, String displayName, String[] clientIds, String[] scopes) throws Exception {
        BundleContext context = mock(BundleContext.class);
        when(context.registerService(eq(SlingRepositoryInitializer.class), any(SlingRepositoryInitializer.class), any())).thenAnswer(call -> {
            registrations++;
            SlingRepository sling = mock(SlingRepository.class);
            when(sling.loginAdministrative(any())).thenAnswer(login -> adminSession());
            call.<SlingRepositoryInitializer>getArgument(1).processRepository(sling);
            return mock(ServiceRegistration.class);
        });
        UsernameConfiguration config = mock(UsernameConfiguration.class);
        when(config.username()).thenReturn(username);
        when(config.displayName()).thenReturn(displayName);
        when(config.clientIds()).thenReturn(clientIds);
        when(config.scopes()).thenReturn(scopes);
        OAuthUsername next = new OAuthUsername();
        next.server = server;
        next.activate(context, config);
        subject = next;
        current = next;
    }

    private Session open(String tokenUserId) throws RepositoryException {
        AuthenticationInfo info = new AuthenticationInfo("OAUTH2SERVER", tokenUserId);
        subject.postProcess(info, null, null);
        assertEquals("gradial", info.getUser());
        return repository.login((Credentials) info.get("user.jcr.credentials"));
    }

    private int serial;

    private String id(String client, String scopes) {
        String claims = "{\"aud\":\"" + client + "\",\"scope\":\"" + scopes + "\",\"n\":" + serial++ + "}";
        String jwt = "aa." + Base64.getUrlEncoder().withoutPadding().encodeToString(claims.getBytes(StandardCharsets.UTF_8)) + ".bb";
        return "oauth-" + new StringBuilder(jwt).reverse();
    }

    /** What Granite's handler does: one user per token, with an ACE per scope. */
    private String token(String client, String scopes) throws RepositoryException {
        String id = id(client, scopes);
        User user = users().createUser(id, null);
        for (String name : scopes.split(",")) {
            ScopeWithPrivileges scope = (ScopeWithPrivileges) registered.get(name);
            Privilege[] privileges = AccessControlUtils.privilegesFromNames(admin, scope.getPrivileges());
            AccessControlUtils.addAccessControlEntry(admin, scope.getResourcePath(null), user.getPrincipal(), privileges, true);
        }
        admin.save();
        return id;
    }

    private void scope(String name, String path, String... privileges) {
        ScopeWithPrivileges scope = mock(ScopeWithPrivileges.class);
        when(scope.getResourcePath(any())).thenReturn(path);
        when(scope.getPrivileges()).thenReturn(privileges);
        registered.put(name, scope);
    }

    private UserManager users() throws RepositoryException { return ((JackrabbitSession) admin).getUserManager(); }

    private Session adminSession() throws RepositoryException { return repository.login(new SimpleCredentials("admin", "admin".toCharArray())); }
}
