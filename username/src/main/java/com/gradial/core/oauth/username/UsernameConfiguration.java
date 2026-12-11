package com.gradial.core.oauth.username;

import org.osgi.service.metatype.annotations.AttributeDefinition;
import org.osgi.service.metatype.annotations.ObjectClassDefinition;

@ObjectClassDefinition(name = "Gradial OAuth Username",
        description = "Shows a chosen username, instead of oauth-<token>, for requests from the listed OAuth clients. Author only.")
public @interface UsernameConfiguration {
    @AttributeDefinition(name = "Username", description = "1 to 64 letters, digits, '.', '_' or '-', stored in lower case. Must not exist yet: this bundle creates it, without a password.")
    String username() default "gradial";

    @AttributeDefinition(name = "Display name", description = "1 to 100 characters.")
    String displayName() default "Gradial";

    @AttributeDefinition(name = "OAuth client IDs", description = "1 to 20. Only tokens issued to these clients are affected.")
    String[] clientIds();

    @AttributeDefinition(name = "Scopes", description = "1 to 20. Scopes every token from these clients carries. The username gets "
            + "exactly these for AEM's background jobs, and a token that lacks one is refused.")
    String[] scopes();
}
