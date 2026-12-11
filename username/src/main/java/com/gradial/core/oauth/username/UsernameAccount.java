package com.gradial.core.oauth.username;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import javax.jcr.RepositoryException;
import javax.jcr.Session;
import javax.jcr.Value;
import javax.jcr.security.AccessControlEntry;
import javax.jcr.security.AccessControlManager;
import javax.jcr.security.AccessControlPolicy;
import javax.jcr.security.AccessControlPolicyIterator;
import javax.jcr.security.Privilege;

import org.apache.jackrabbit.api.JackrabbitSession;
import org.apache.jackrabbit.api.security.JackrabbitAccessControlList;
import org.apache.jackrabbit.api.security.user.Authorizable;
import org.apache.jackrabbit.api.security.user.Group;
import org.apache.jackrabbit.api.security.user.User;
import org.apache.jackrabbit.api.security.user.UserManager;

import com.adobe.granite.oauth.server.OAuth2ResourceServer;
import com.adobe.granite.oauth.server.Scope;
import com.adobe.granite.oauth.server.ScopeWithPrivileges;

/**
 * The configured user. Requests never use its permissions. AEM's background jobs do, because they reopen a session
 * from the stored user ID, so it holds exactly the configured scopes, which every accepted token also has.
 */
final class UsernameAccount {
    private static final String FOLDER = "gradial-oauth";
    /** One "path|privilege,privilege" per scope, as last applied. Also marks the user as created here. */
    private static final String GRANTS = "gradialOauthGrants";

    private UsernameAccount() { }

    /** What Granite would grant a token for these scopes now; throws when one is missing or has no fixed path. */
    static List<String> grants(OAuth2ResourceServer server, Iterable<String> scopes) {
        List<String> grants = new ArrayList<>();
        for (String name : scopes) {
            Scope scope = server.getScope(name);
            if (!(scope instanceof ScopeWithPrivileges)) throw new IllegalStateException("Scope " + name + " is not registered with privileges");
            String path;
            try {
                path = scope.getResourcePath(null);
            } catch (RuntimeException e) {
                throw new IllegalStateException("Scope " + name + " depends on the user; leave it out of the scopes setting");
            }
            if (path == null || !path.startsWith("/")) throw new IllegalStateException("Scope " + name + " has no fixed path");
            grants.add(path + "|" + String.join(",", new TreeSet<>(Arrays.asList(((ScopeWithPrivileges) scope).getPrivileges()))));
        }
        Collections.sort(grants);
        return grants;
    }

    /** Null when usable, else the reason it is not. */
    static String problem(Authorizable account, List<String> grants) throws RepositoryException {
        if (account == null) return "the user does not exist";
        if (!ours(account)) return foreign(account.getID());
        if (!applied(account).equals(grants)) return "its permissions do not match the scopes";
        for (Iterator<Group> groups = account.memberOf(); groups.hasNext();) {
            String id = groups.next().getID();
            if (!"everyone".equals(id)) return "it was added to the group " + id;
        }
        return null;
    }

    static void apply(Session session, String username, String displayName, List<String> grants) throws RepositoryException {
        UserManager users = ((JackrabbitSession) session).getUserManager();
        Authorizable account = users.getAuthorizable(username);
        if (account == null) {
            account = users.createUser(username, null, () -> username, FOLDER);
        } else if (!ours(account)) {
            throw new RepositoryException(foreign(username));
        }
        Map<String, List<String>> wanted = new TreeMap<>();
        for (String old : applied(account)) wanted.put(old.substring(0, old.indexOf('|')), new ArrayList<>());
        for (String grant : grants) {
            int bar = grant.indexOf('|');
            wanted.computeIfAbsent(grant.substring(0, bar), p -> new ArrayList<>()).addAll(Arrays.asList(grant.substring(bar + 1).split(",")));
        }
        AccessControlManager acm = session.getAccessControlManager();
        for (Map.Entry<String, List<String>> entry : wanted.entrySet()) {
            String path = entry.getKey();
            if (!session.nodeExists(path)) {
                if (entry.getValue().isEmpty()) continue;
                throw new RepositoryException("Scope path " + path + " does not exist");
            }
            JackrabbitAccessControlList acl = acl(acm, path);
            for (AccessControlEntry ace : acl.getAccessControlEntries()) {
                if (username.equals(ace.getPrincipal().getName())) acl.removeAccessControlEntry(ace);
            }
            if (!entry.getValue().isEmpty()) {
                List<Privilege> privileges = new ArrayList<>();
                for (String name : entry.getValue()) privileges.add(acm.privilegeFromName(name));
                acl.addEntry(account.getPrincipal(), privileges.toArray(new Privilege[0]), true);
            }
            acm.setPolicy(path, acl);
        }
        // Oak's default user action gives a new user jcr:all on its own home; background jobs only need to read it.
        JackrabbitAccessControlList home = acl(acm, account.getPath());
        for (AccessControlEntry ace : home.getAccessControlEntries()) {
            if (username.equals(ace.getPrincipal().getName())) home.removeAccessControlEntry(ace);
        }
        home.addEntry(account.getPrincipal(), new Privilege[] {acm.privilegeFromName(Privilege.JCR_READ)}, true);
        acm.setPolicy(account.getPath(), home);
        Value[] values = new Value[grants.size()];
        for (int i = 0; i < values.length; i++) values[i] = session.getValueFactory().createValue(grants.get(i));
        account.setProperty(GRANTS, values);
        account.setProperty("profile/givenName", session.getValueFactory().createValue(displayName));
        session.save();
    }

    /** The one wording for an ID that is taken, so the refusal is easy to find in error.log. */
    static String foreign(String id) {
        return "the username " + id + " belongs to an existing account that this add-on did not create, so it is refused and never reused";
    }

    /**
     * Uninstall: removes the user's entries at the given paths and at every path it was granted, then the user.
     * Touches nothing when the ID belongs to an account this add-on did not create.
     */
    static String remove(Session session, String username, Iterable<String> paths) throws RepositoryException {
        UserManager users = ((JackrabbitSession) session).getUserManager();
        Authorizable account = users.getAuthorizable(username);
        if (account != null && !ours(account)) return foreign(username) + "; nothing was removed";
        java.util.Set<String> all = new TreeSet<>();
        for (String path : paths) all.add(path);
        if (account != null) for (String grant : applied(account)) all.add(grant.substring(0, grant.indexOf('|')));
        AccessControlManager acm = session.getAccessControlManager();
        int removed = 0;
        for (String path : all) {
            if (!session.nodeExists(path)) continue;
            for (AccessControlPolicy policy : acm.getPolicies(path)) {
                if (!(policy instanceof JackrabbitAccessControlList)) continue;
                JackrabbitAccessControlList acl = (JackrabbitAccessControlList) policy;
                boolean changed = false;
                for (AccessControlEntry ace : acl.getAccessControlEntries()) {
                    if (username.equals(ace.getPrincipal().getName())) {
                        acl.removeAccessControlEntry(ace);
                        changed = true;
                        removed++;
                    }
                }
                if (changed) acm.setPolicy(path, acl);
            }
        }
        if (account != null) account.remove();
        session.save();
        return "removed " + removed + " entries" + (account != null ? " and the user" : "");
    }

    private static boolean ours(Authorizable account) throws RepositoryException {
        return !account.isGroup() && !((User) account).isSystemUser() && !((User) account).isAdmin()
                && account.getPath().contains("/" + FOLDER + "/") && account.hasProperty(GRANTS);
    }

    private static List<String> applied(Authorizable account) throws RepositoryException {
        List<String> out = new ArrayList<>();
        Value[] values = account.getProperty(GRANTS);
        if (values != null) for (Value value : values) out.add(value.getString());
        return out;
    }

    private static JackrabbitAccessControlList acl(AccessControlManager acm, String path) throws RepositoryException {
        for (AccessControlPolicy policy : acm.getPolicies(path)) {
            if (policy instanceof JackrabbitAccessControlList) return (JackrabbitAccessControlList) policy;
        }
        for (AccessControlPolicyIterator it = acm.getApplicablePolicies(path); it.hasNext();) {
            AccessControlPolicy policy = it.nextAccessControlPolicy();
            if (policy instanceof JackrabbitAccessControlList) return (JackrabbitAccessControlList) policy;
        }
        throw new RepositoryException("No access control list can be set on " + path);
    }
}
