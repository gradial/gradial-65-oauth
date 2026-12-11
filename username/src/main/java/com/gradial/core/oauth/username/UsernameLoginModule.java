package com.gradial.core.oauth.username;

import java.security.Principal;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import javax.jcr.Credentials;
import javax.jcr.RepositoryException;
import javax.jcr.SimpleCredentials;
import javax.security.auth.login.LoginException;

import org.apache.jackrabbit.api.security.user.UserManager;
import org.apache.jackrabbit.oak.api.AuthInfo;
import org.apache.jackrabbit.oak.spi.security.authentication.AbstractLoginModule;
import org.apache.jackrabbit.oak.spi.security.authentication.AuthInfoImpl;
import org.apache.jackrabbit.oak.spi.security.authentication.ImpersonationCredentials;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Opens the session: the per-token user's principals, the configured user ID. */
final class UsernameLoginModule extends AbstractLoginModule {
    private static final Logger LOG = LoggerFactory.getLogger(UsernameLoginModule.class);
    /** Session attribute that marks a session opened from a token. */
    static final String MARK = "gradial.oauth.username";
    private static final Set<Class> SUPPORTED = Collections.unmodifiableSet(
            new HashSet<Class>(Arrays.asList(TokenCredentials.class, ImpersonationCredentials.class)));

    private final OAuthUsername owner;
    private Set<Principal> principals;
    private AuthInfo info;

    UsernameLoginModule(OAuthUsername owner) { this.owner = owner; }

    @Override
    protected Set<Class> getSupportedCredentials() { return SUPPORTED; }

    @Override
    public boolean login() throws LoginException {
        Credentials candidate = getCredentials();
        if (candidate instanceof TokenCredentials) {
            principals = fromToken((TokenCredentials) candidate);
            return true;
        }
        if (candidate instanceof ImpersonationCredentials) {
            principals = fromClone((ImpersonationCredentials) candidate);
            return principals != null;
        }
        return false;
    }

    private Set<Principal> fromToken(TokenCredentials token) throws LoginException {
        String tokenRefusal = owner.tokenRefusal(token);
        if (tokenRefusal != null) {
            LOG.warn("Refused an OAuth sign-in as {}: {}", owner.username(), tokenRefusal);
            throw new LoginException("Gradial OAuth username is not usable");
        }
        try {
            String refusal = check();
            if (refusal != null) {
                // Scopes may have changed, or not all been registered yet at startup.
                owner.setUp();
                closeSystemSession();
                refusal = check();
            }
            if (refusal != null) {
                LOG.warn("Refused an OAuth sign-in as {}: {}", owner.username(), refusal);
                throw new LoginException("Gradial OAuth username is not usable");
            }
            Set<? extends Principal> resolved = getPrincipals(token.tokenUserId);
            if (resolved == null || resolved.isEmpty()) throw new LoginException("The token's user no longer exists");
            return new HashSet<Principal>(resolved);
        } catch (RepositoryException e) {
            throw new LoginException("Gradial OAuth username lookup failed");
        } finally {
            closeSystemSession();
        }
    }

    private String check() throws RepositoryException, LoginException {
        UserManager users = getUserManager();
        if (users == null) throw new LoginException("User lookup unavailable");
        return owner.accountRefusal(users);
    }

    /** A token session cloning itself keeps its own principals. Every other impersonation is left to Oak. */
    private Set<Principal> fromClone(ImpersonationCredentials credentials) {
        AuthInfo source = credentials.getImpersonatorInfo();
        Credentials base = credentials.getBaseCredentials();
        if (!(base instanceof SimpleCredentials) || !owner.username().equals(((SimpleCredentials) base).getUserID())
                || !owner.username().equals(source.getUserID()) || source.getAttribute(MARK) == null) return null;
        return new HashSet<>(source.getPrincipals());
    }

    @Override
    public boolean commit() throws LoginException {
        if (principals == null) {
            clearState();
            return false;
        }
        if (subject.isReadOnly() || !subject.getPublicCredentials(AuthInfo.class).isEmpty()) {
            throw new LoginException("Authentication subject already has an identity");
        }
        info = new AuthInfoImpl(owner.username(), Collections.singletonMap(MARK, Boolean.TRUE), principals);
        subject.getPrincipals().addAll(principals);
        setAuthInfo(info, subject);
        return true;
    }

    @Override
    public boolean logout() {
        if (info == null) return false;
        if (!subject.isReadOnly()) {
            subject.getPublicCredentials().remove(info);
            subject.getPrincipals().removeAll(principals);
        }
        clearState();
        return true;
    }

    @Override
    protected void clearState() {
        super.clearState();
        principals = null;
        info = null;
    }
}
