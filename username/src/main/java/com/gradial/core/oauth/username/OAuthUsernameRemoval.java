package com.gradial.core.oauth.username;

import java.util.Arrays;

import javax.jcr.Session;

import org.apache.sling.jcr.api.SlingRepository;
import org.apache.sling.jcr.api.SlingRepositoryInitializer;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.ConfigurationPolicy;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.metatype.annotations.AttributeDefinition;
import org.osgi.service.metatype.annotations.Designate;
import org.osgi.service.metatype.annotations.ObjectClassDefinition;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Uninstall step, off without a configuration. Delete the username configuration first, then add this one: it
 * removes the user this add-on created and its permission entries, and refuses to touch an account it did not create.
 */
@Component(service = {}, immediate = true, configurationPolicy = ConfigurationPolicy.REQUIRE)
@Designate(ocd = OAuthUsernameRemoval.Config.class)
public class OAuthUsernameRemoval {
    private static final Logger LOG = LoggerFactory.getLogger(OAuthUsernameRemoval.class);

    @ObjectClassDefinition(name = "Gradial OAuth Username Removal")
    public @interface Config {
        @AttributeDefinition(name = "Username")
        String username();

        @AttributeDefinition(name = "Extra paths", description = "Also remove the user's entries here, if its record is gone.")
        String[] paths() default {};
    }

    private ServiceRegistration<SlingRepositoryInitializer> registration;

    @Activate
    void activate(BundleContext context, Config config) {
        String username = config.username().trim();
        registration = context.registerService(SlingRepositoryInitializer.class, repository -> run(repository, username, config.paths()), null);
    }

    @Deactivate
    void deactivate() {
        if (registration != null) registration.unregister();
    }

    static void run(SlingRepository repository, String username, String[] paths) {
        try {
            @SuppressWarnings("deprecation")
            Session session = repository.loginAdministrative(null);
            try {
                LOG.warn("Gradial OAuth username removal for {}: {}", username, UsernameAccount.remove(session, username, Arrays.asList(paths)));
            } finally {
                session.logout();
            }
        } catch (Exception | LinkageError e) {
            LOG.error("Gradial OAuth username removal for {} failed: {}", username, e.toString());
        }
    }
}
