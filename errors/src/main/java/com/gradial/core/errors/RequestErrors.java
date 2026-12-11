package com.gradial.core.errors;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Dictionary;
import java.util.Hashtable;
import java.util.List;
import java.util.concurrent.Semaphore;
import java.util.regex.Pattern;

import javax.jcr.RepositoryException;
import javax.jcr.Session;
import javax.jcr.security.AccessControlManager;
import javax.jcr.security.Privilege;
import javax.servlet.Filter;
import javax.servlet.Servlet;

import org.apache.sling.api.SlingHttpServletRequest;
import org.apache.sling.api.resource.LoginException;
import org.apache.sling.api.resource.ResourceResolver;
import org.apache.sling.settings.SlingSettingsService;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.ConfigurationPolicy;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.metatype.annotations.Designate;
import org.osgi.service.metatype.annotations.ObjectClassDefinition;

import ch.qos.logback.classic.turbo.TurboFilter;

/**
 * Opt-in switch. Without an OSGi configuration, or on Publish, no request filter, servlet or logging filter is
 * registered.
 *
 * <p>Permission is an ACL on {@link #MARKER}, evaluated by Oak for the request's own session, so it works for a
 * group member, a Connect AEM session and a Granite OAuth scope alike. The privilege is jcr:retentionManagement:
 * Oak does nothing with it, and broad grants (read_all, rep:write) do not include it. Sessions holding jcr:all there
 * (admin) are refused: they were never given this permission, and they can read the log files anyway.
 */
@Component(service = RequestErrors.class, immediate = true, configurationPolicy = ConfigurationPolicy.REQUIRE)
@Designate(ocd = RequestErrors.Config.class)
public class RequestErrors {
    static final String HEADER = "X-Gradial-Request-Id";
    static final String PATH = "/bin/gradial/errors";
    static final String MARKER = "/var/gradial/errors";
    static final String CAPABILITY = "{http://www.jcp.org/jcr/1.0}retentionManagement";
    private static final Pattern ID = Pattern.compile("[0-9a-f]{32}");
    /** Bounds concurrent fresh sessions. Captures and lookups have separate permits so one cannot starve the other. */
    private static final Semaphore CAPTURE_CHECKS = new Semaphore(8);
    static final Semaphore LOOKUP_CHECKS = new Semaphore(4);

    @ObjectClassDefinition(name = "Gradial Request Errors (Author, opt-in)")
    public @interface Config {
        boolean enabled() default false;
    }

    @Reference
    private SlingSettingsService settings;

    private final List<ServiceRegistration<?>> registrations = new ArrayList<>();
    private ErrorBuffer buffer;

    @Activate
    protected void activate(BundleContext context, Config config) {
        if (!config.enabled() || !settings.getRunModes().contains("author")) return;
        buffer = new ErrorBuffer();
        try {
            registrations.add(context.registerService(TurboFilter.class, new CaptureLoggingFilter(), null));
            Dictionary<String, Object> filter = new Hashtable<>();
            filter.put("sling.filter.scope", "REQUEST");
            filter.put("service.ranking", 9000); // after the delegation filter (10000) has accepted the session
            registrations.add(context.registerService(Filter.class, new CaptureFilter(buffer), filter));
            Dictionary<String, Object> servlet = new Hashtable<>();
            servlet.put("sling.servlet.paths", PATH);
            servlet.put("sling.servlet.paths.strict", true);
            servlet.put("sling.auth.requirements", "+" + PATH);
            registrations.add(context.registerService(Servlet.class, new ErrorsServlet(buffer), servlet));
        } catch (RuntimeException e) {
            deactivate(); // activation failed, so DS will not call deactivate for the services registered so far
            throw e;
        }
    }

    @Deactivate
    protected void deactivate() {
        if (buffer != null) buffer.close();
        buffer = null;
        for (ServiceRegistration<?> registration : registrations) registration.unregister();
        registrations.clear();
    }

    static boolean validId(String id) {
        return id != null && ID.matcher(id).matches();
    }

    /** The caller's identity if it holds the dedicated permission, else null. Never throws. */
    static String permittedOwner(SlingHttpServletRequest request) {
        try {
            return permittedOwner(request.getResourceResolver(), request.getRemoteUser());
        } catch (RepositoryException | RuntimeException e) {
            return null;
        }
    }

    /** Capture-time check: fails closed, so an event is dropped when no permit is free. */
    static boolean freshPermission(SlingHttpServletRequest request, String owner) {
        if (owner == null || !CAPTURE_CHECKS.tryAcquire()) return false;
        try {
            return freshCheck(request, owner);
        } finally {
            CAPTURE_CHECKS.release();
        }
    }

    /**
     * True only if the request's session and a distinct fresh same-user session on the same workspace both still
     * hold the permission. Callers bound concurrency.
     */
    static boolean freshCheck(SlingHttpServletRequest request, String owner) {
        if (owner == null) return false;
        try {
            ResourceResolver original = request.getResourceResolver();
            String user = request.getRemoteUser();
            Session previous = original.adaptTo(Session.class);
            if (previous == null || !owner.equals(permittedOwner(original, user))) return false;
            ResourceResolver fresh = original.clone(null);
            if (fresh == null || fresh == original) return false;
            try (ResourceResolver resolver = fresh) {
                Session current = resolver.adaptTo(Session.class);
                return current != null && current != previous
                        && previous.getWorkspace().getName().equals(current.getWorkspace().getName())
                        && owner.equals(permittedOwner(resolver, user));
            }
        } catch (LoginException | RepositoryException | RuntimeException e) {
            return false;
        }
    }

    private static String permittedOwner(ResourceResolver resolver, String user) throws RepositoryException {
        Session session = resolver.adaptTo(Session.class);
        if (session == null || resolver.getAttribute("user.impersonator") != null) return null;
        String userId = session.getUserID();
        if (userId == null || userId.isEmpty() || userId.length() > 8192
                || "anonymous".equals(userId) || !userId.equals(user)) return null;
        AccessControlManager acl = session.getAccessControlManager();
        if (!acl.hasPrivileges(MARKER, new Privilege[] {acl.privilegeFromName(Privilege.JCR_READ),
                acl.privilegeFromName(CAPABILITY)})
                || acl.hasPrivileges(MARKER, new Privilege[] {acl.privilegeFromName(Privilege.JCR_ALL)})) return null;
        return hash(userId);
    }

    private static String hash(String userId) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(userId.getBytes(StandardCharsets.UTF_8));
            return new java.math.BigInteger(1, digest).toString(16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
