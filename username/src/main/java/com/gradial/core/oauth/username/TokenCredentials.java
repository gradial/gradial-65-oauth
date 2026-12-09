package com.gradial.core.oauth.username;

import java.util.Set;

import javax.jcr.Credentials;

/** A token Granite already accepted. Package-private, so only {@link OAuthUsername} can make one. Never serialized or logged. */
final class TokenCredentials implements Credentials {
    final transient String tokenUserId;
    final transient Set<String> scopes;

    TokenCredentials(String tokenUserId, Set<String> scopes) {
        this.tokenUserId = tokenUserId;
        this.scopes = scopes;
    }

    @Override
    public String toString() { return "TokenCredentials"; }
}
