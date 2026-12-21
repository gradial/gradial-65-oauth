package com.gradial.core.errors;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

import javax.jcr.PathNotFoundException;
import javax.jcr.Session;
import javax.jcr.Workspace;
import javax.jcr.security.AccessControlManager;
import javax.jcr.security.Privilege;

import org.apache.sling.api.SlingHttpServletRequest;
import org.apache.sling.api.SlingHttpServletResponse;
import org.apache.sling.api.resource.LoginException;
import org.apache.sling.api.resource.ResourceResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;

import ch.qos.logback.classic.Logger;

class RequestErrorsTest {
    private static final String ID = "0123456789abcdef0123456789abcdef";
    private final Logger log = (Logger) LoggerFactory.getLogger("test");
    private final ErrorBuffer buffer = new ErrorBuffer();
    private final CaptureFilter filter = new CaptureFilter(buffer);
    private final CaptureLoggingFilter loggingFilter = new CaptureLoggingFilter();

    @BeforeEach
    void attach() {
        log.getLoggerContext().addTurboFilter(loggingFilter);
    }

    @AfterEach
    void detach() {
        log.getLoggerContext().getTurboFilterList().remove(loggingFilter);
        assertNull(CaptureFilter.CURRENT.get());
        assertNull(MDC.get(CaptureFilter.MDC_KEY));
    }

    /** member: holds the dedicated privilege. all: holds jcr:all (an administrator). */
    private static SlingHttpServletRequest request(String user, boolean member, boolean all, String... ids) throws Exception {
        return request(user, new AtomicBoolean(member), all, ids);
    }

    private static SlingHttpServletRequest request(String user, AtomicBoolean member, boolean all, String... ids)
            throws Exception {
        return request(user, member, member, all, ids);
    }

    private static SlingHttpServletRequest request(String user, AtomicBoolean originalMember, AtomicBoolean freshMember,
            boolean all, String... ids) throws Exception {
        ResourceResolver original = resolver(user, originalMember, all);
        when(original.clone(null)).thenAnswer(call -> resolver(user, freshMember, all));
        SlingHttpServletRequest request = mock(SlingHttpServletRequest.class);
        when(request.getResourceResolver()).thenReturn(original);
        when(request.getRemoteUser()).thenReturn(user);
        when(request.getHeaders(RequestErrors.HEADER)).thenReturn(Collections.enumeration(Arrays.asList(ids)));
        return request;
    }

    private static final Set<String> BOTH = new HashSet<>(Arrays.asList(Privilege.JCR_READ, RequestErrors.CAPABILITY));

    private static ResourceResolver resolver(String user, AtomicBoolean member, boolean all) throws Exception {
        return resolver(user, () -> member.get() ? BOTH : Collections.<String>emptySet(), all);
    }

    /** Oak-like: privileges count only on the marker itself, and each requested privilege must be granted. */
    private static ResourceResolver resolver(String user, Supplier<Set<String>> granted, boolean all) throws Exception {
        AccessControlManager acl = mock(AccessControlManager.class);
        for (String name : Arrays.asList(Privilege.JCR_READ, RequestErrors.CAPABILITY, Privilege.JCR_ALL)) {
            Privilege privilege = mock(Privilege.class);
            when(privilege.getName()).thenReturn(name);
            when(acl.privilegeFromName(name)).thenReturn(privilege);
        }
        when(acl.hasPrivileges(anyString(), any())).thenAnswer(call -> {
            if (!RequestErrors.MARKER.equals(call.getArgument(0))) return false;
            for (Privilege privilege : (Privilege[]) call.getArgument(1)) {
                boolean held = Privilege.JCR_ALL.equals(privilege.getName()) ? all
                        : all || granted.get().contains(privilege.getName());
                if (!held) return false;
            }
            return true;
        });
        Session session = mock(Session.class);
        when(session.getAccessControlManager()).thenReturn(acl);
        when(session.getUserID()).thenReturn(user);
        Workspace workspace = mock(Workspace.class);
        when(workspace.getName()).thenReturn("default");
        when(session.getWorkspace()).thenReturn(workspace);
        ResourceResolver resolver = mock(ResourceResolver.class);
        when(resolver.adaptTo(Session.class)).thenReturn(session);
        return resolver;
    }

    private String lookup(String user) throws Exception {
        return buffer.lookup(ID, RequestErrors.permittedOwner(request(user, true, false)));
    }

    private static boolean empty(String json) {
        return json.contains("\"events\":[]");
    }

    @Test
    void ownerSeesItsEventsDuringAndAfterTheRequestAndNobodyElseDoes() throws Exception {
        assertTrue(empty(lookup("alice")), "lookup before the error");
        filter.doFilter(request("alice", true, false, ID), null, (a, b) -> {
            assertEquals(ID, MDC.get(CaptureFilter.MDC_KEY));
            log.info("quiet");
            log.error("boom", new IllegalStateException("outer", new RuntimeException("the cause")));
            try {
                assertFalse(empty(lookup("alice")), "lookup while the request runs");
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
        log.error("after the request");
        assertFalse(empty(lookup("alice")));
        assertFalse(lookup("alice").contains("boom"));
        assertFalse(lookup("alice").contains("the cause"));
        assertFalse(lookup("alice").contains("quiet"));
        assertFalse(lookup("alice").contains("after the request"));
        assertTrue(empty(lookup("bob")));
    }

    @Test
    void reusedIdKeepsOwnersApart() throws Exception {
        filter.doFilter(request("alice", true, false, ID), null, (a, b) -> log.error("from alice"));
        filter.doFilter(request("bob", true, false, ID), null, (a, b) -> log.warn("from bob"));
        assertTrue(lookup("alice").contains("\"level\":\"ERROR\""));
        assertTrue(lookup("bob").contains("\"level\":\"WARN\""));
        assertFalse(lookup("alice").contains("\"level\":\"WARN\""));
        assertFalse(lookup("bob").contains("\"level\":\"ERROR\""));
    }

    @Test
    void nothingIsCapturedWithoutPermissionOrWithABadId() throws Exception {
        for (SlingHttpServletRequest refused : Arrays.asList(request("alice", false, false, ID), request("alice", true, true, ID),
                request("alice", true, false), request("alice", true, false, ID, ID), request("alice", true, false, ID + "0"),
                request("alice", true, false, ID.toUpperCase()), request("alice", true, false, ID + "\n"))) {
            filter.doFilter(refused, null, (a, b) -> log.error("boom"));
        }
        assertTrue(empty(lookup("alice")));
    }

    @Test
    void uncaughtExceptionIsKeptAndRethrownUnchanged() throws Exception {
        IllegalStateException thrown = new IllegalStateException("nobody caught this");
        assertSame(thrown, assertThrows(IllegalStateException.class,
                () -> filter.doFilter(request("alice", true, false, ID), null, (a, b) -> { throw thrown; })));
        assertTrue(lookup("alice").contains("Uncaught exception"));
        assertFalse(lookup("alice").contains("nobody caught this"));
    }

    @Test
    void subRequestIsNotExposedToEitherCaller() throws Exception {
        SlingHttpServletRequest inner = request("service", true, false, ID);
        filter.doFilter(request("alice", true, false, ID), null, (a, b) -> {
            filter.doFilter(inner, null, (c, d) -> log.warn("inner"));
            log.error("outer");
        });
        assertTrue(lookup("alice").contains("\"level\":\"ERROR\""));
        assertFalse(lookup("alice").contains("\"level\":\"WARN\""));
        assertTrue(empty(lookup("service")));
    }

    @Test
    void floodKeepsTheFirstAndLastRenderedEventsAndStaysSmall() throws Exception {
        filter.doFilter(request("alice", true, false, ID), null, (a, b) -> {
            for (int i = 0; i < 100; i++) log.error("event-{}-", i);
        });
        String json = lookup("alice");
        assertFalse(json.contains("event-"));
        assertTrue(json.contains("\"omitted\":40"));
        for (int i = 0; i < ErrorBuffer.REQUESTS; i++) {
            filter.doFilter(request("bob", true, false, ID), null, (a, b) -> log.error("newer"));
        }
        assertTrue(empty(lookup("alice")), "the oldest request is overwritten");
    }

    @Test
    void aHostileArgumentCannotRecurseOrFailTheRequest() throws Exception {
        Object hostile = new Object() {
            @Override
            public String toString() {
                log.error("nested");
                throw new IllegalStateException("toString");
            }
        };
        filter.doFilter(request("alice", true, false, ID), null, (a, b) -> {
            log.error("value {}", hostile);
            log.error("still works");
        });
        assertFalse(empty(lookup("alice")));
        assertFalse(lookup("alice").contains("still works"));
    }

    @Test
    void captureDropsAnEventRevokedInAnAlreadyActiveSession() throws Exception {
        AtomicBoolean member = new AtomicBoolean(true);
        SlingHttpServletRequest request = request("alice", new AtomicBoolean(true), member, false, ID);
        filter.doFilter(request, null, (incoming, response) -> {
            member.set(false);
            log.warn("revoked before capture");
            member.set(true);
            log.error("permitted capture");
        });
        assertTrue(lookup("alice").contains("\"level\":\"ERROR\""));
        assertFalse(lookup("alice").contains("\"level\":\"WARN\""));
    }

    @Test
    void lookupRevokedAfterReadingNeverWritesTheBody() throws Exception {
        AtomicBoolean freshMember = new AtomicBoolean(true);
        SlingHttpServletRequest request = request("alice", new AtomicBoolean(true), freshMember, false, ID);
        when(request.getParameterValues("id")).thenReturn(new String[] {ID});
        ErrorBuffer reading = mock(ErrorBuffer.class);
        when(reading.lookup(anyString(), anyString())).thenAnswer(call -> {
            freshMember.set(false);
            return "{\"events\":[{}]}";
        });
        SlingHttpServletResponse response = mock(SlingHttpServletResponse.class);
        StringWriter body = new StringWriter();
        when(response.getWriter()).thenReturn(new PrintWriter(body));
        new ErrorsServlet(reading).doGet(request, response);
        verify(reading).lookup(anyString(), anyString());
        assertEquals("", body.toString());
        verify(response).setStatus(403);
        verify(response, never()).getWriter();
    }

    @Test
    void aCloneThatReusesTheOriginalSessionDoesNotAuthorizeCapture() throws Exception {
        SlingHttpServletRequest request = request("alice", true, false, ID);
        ResourceResolver original = request.getResourceResolver();
        ResourceResolver wrapped = mock(ResourceResolver.class);
        Session session = original.adaptTo(Session.class);
        when(wrapped.adaptTo(Session.class)).thenReturn(session);
        when(original.clone(null)).thenReturn(wrapped);
        filter.doFilter(request, null, (incoming, response) -> log.error("must not be captured"));
        assertTrue(empty(lookup("alice")));
        verify(wrapped).close();
    }

    @Test
    void nonAdditiveLoggerIsCapturedAndClosingDropsResults() throws Exception {
        Logger project = (Logger) LoggerFactory.getLogger("isolated.project");
        project.setAdditive(false);
        filter.doFilter(request("alice", true, false, ID), null, (incoming, response) -> project.warn("private"));
        assertFalse(empty(lookup("alice")));
        buffer.close();
        assertTrue(empty(lookup("alice")));
    }

    @Test
    void knownPostLoggerReturnsOnlyTheFixedDiagnostic() throws Exception {
        Logger sling = (Logger) LoggerFactory.getLogger("org.apache.sling.servlets.post.impl.SlingPostServlet");
        filter.doFilter(request("alice", true, false, ID), null,
                (incoming, response) -> sling.error("Private POST details"));
        assertTrue(lookup("alice").contains("Sling POST failed"));
        assertFalse(lookup("alice").contains("Private POST details"));
    }

    @Test
    void writesAreCapturedLikeReads() throws Exception {
        Logger sling = (Logger) LoggerFactory.getLogger("org.apache.sling.servlets.post.impl.SlingPostServlet");
        for (String method : new String[] {"POST", "PUT", "DELETE", "MOVE", "GET"}) {
            ErrorBuffer own = new ErrorBuffer();
            CaptureFilter filter = new CaptureFilter(own);
            SlingHttpServletRequest request = request("alice", true, false, ID);
            when(request.getMethod()).thenReturn(method);
            filter.doFilter(request, null, (incoming, response) -> sling.error("Private " + method + " details"));
            String json = own.lookup(ID, RequestErrors.permittedOwner(request("alice", true, false)));
            assertTrue(json.contains("Sling POST failed"), method);
            assertFalse(json.contains("Private"), method);
        }
    }

    @Test
    void wrappedRepositoryCausesGetTheirSpecificLabel() throws Exception {
        Logger project = (Logger) LoggerFactory.getLogger("test.wrapped");
        Object[][] cases = {
            {new javax.jcr.ItemExistsException("secret"), "Repository item exists"},
            {new PathNotFoundException("secret"), "Repository path not found"},
            {new javax.jcr.InvalidItemStateException("secret"), "Repository state conflict"},
            {new javax.jcr.version.VersionException("secret"), "Repository version conflict"},
            {new javax.jcr.nodetype.NoSuchNodeTypeException("secret"), "Repository node type error"},
            {new javax.jcr.ReferentialIntegrityException("secret"), "Repository referential integrity"},
            {new org.apache.sling.api.resource.PersistenceException("secret"), "Repository persistence failed"},
            {new javax.jcr.RepositoryException("secret"), "Repository exception"},
        };
        for (Object[] row : cases) {
            ErrorBuffer own = new ErrorBuffer();
            Throwable wrapped = new IllegalStateException("outer secret", new RuntimeException("mid secret", (Throwable) row[0]));
            new CaptureFilter(own).doFilter(request("alice", true, false, ID), null,
                    (incoming, response) -> project.error("Private {}", "arg", wrapped));
            String json = own.lookup(ID, RequestErrors.permittedOwner(request("alice", true, false)));
            assertTrue(json.contains((String) row[1]), (String) row[1]);
            assertFalse(json.contains("secret"), (String) row[1]);
        }
    }

    @Test
    void aSpecificCauseBeatsTheGenericRepositoryLabelAndACauseLoopTerminates() throws Exception {
        Logger project = (Logger) LoggerFactory.getLogger("test.loop");
        RuntimeException loop = new RuntimeException("loop");
        loop.initCause(new javax.jcr.RepositoryException("generic", new javax.jcr.lock.LockException("secret")));
        filter.doFilter(request("alice", true, false, ID), null, (incoming, response) -> project.error("x", loop));
        assertTrue(lookup("alice").contains("Repository lock"));
        assertFalse(lookup("alice").contains("secret"));
    }

    private static SlingHttpServletRequest withGrants(String user, Set<String> granted) throws Exception {
        SlingHttpServletRequest request = request(user, true, false, ID);
        ResourceResolver original = resolver(user, () -> granted, false);
        when(original.clone(null)).thenAnswer(call -> resolver(user, () -> granted, false));
        when(request.getResourceResolver()).thenReturn(original);
        return request;
    }

    @Test
    void eachPrivilegeAloneIsRefused() throws Exception {
        assertNotNull(RequestErrors.permittedOwner(withGrants("alice", BOTH)));
        for (String only : Arrays.asList(Privilege.JCR_READ, RequestErrors.CAPABILITY)) {
            SlingHttpServletRequest request = withGrants("alice", Collections.singleton(only));
            assertNull(RequestErrors.permittedOwner(request), only);
            filter.doFilter(request, null, (a, b) -> log.error("boom"));
        }
        assertTrue(empty(lookup("alice")));
    }

    @Test
    void anonymousMismatchedOrImpersonatedCallersAreRefused() throws Exception {
        SlingHttpServletRequest anonymous = request("anonymous", true, false, ID);
        SlingHttpServletRequest mismatched = request("alice", true, false, ID);
        when(mismatched.getRemoteUser()).thenReturn("bob");
        SlingHttpServletRequest impersonated = request("alice", true, false, ID);
        when(impersonated.getResourceResolver().getAttribute("user.impersonator")).thenReturn("admin");
        for (SlingHttpServletRequest refused : Arrays.asList(anonymous, mismatched, impersonated)) {
            assertNull(RequestErrors.permittedOwner(refused));
            filter.doFilter(refused, null, (a, b) -> log.error("boom"));
        }
        assertTrue(empty(lookup("alice")));
        assertTrue(empty(lookup("bob")));
    }

    @Test
    void missingMarkerOrFailedCloneFailsClosed() throws Exception {
        SlingHttpServletRequest missing = request("alice", true, false, ID);
        AccessControlManager acl = missing.getResourceResolver().adaptTo(Session.class).getAccessControlManager();
        when(acl.hasPrivileges(anyString(), any())).thenThrow(new PathNotFoundException());
        assertNull(RequestErrors.permittedOwner(missing));

        SlingHttpServletRequest loginFails = request("alice", true, false, ID);
        when(loginFails.getResourceResolver().clone(null)).thenThrow(new LoginException("no"));
        SlingHttpServletRequest otherWorkspace = request("alice", true, false, ID);
        ResourceResolver elsewhere = resolver("alice", new AtomicBoolean(true), false);
        when(elsewhere.adaptTo(Session.class).getWorkspace().getName()).thenReturn("other");
        when(otherWorkspace.getResourceResolver().clone(null)).thenReturn(elsewhere);
        for (SlingHttpServletRequest refused : Arrays.asList(missing, loginFails, otherWorkspace)) {
            filter.doFilter(refused, null, (a, b) -> log.error("boom"));
        }
        assertTrue(empty(lookup("alice")));
    }

    @Test
    void revokedOnlyInTheOriginalSessionIsRefused() throws Exception {
        AtomicBoolean originalMember = new AtomicBoolean(true);
        SlingHttpServletRequest request = request("alice", originalMember, new AtomicBoolean(true), false, ID);
        filter.doFilter(request, null, (incoming, response) -> {
            originalMember.set(false);
            log.error("revoked in the request session");
        });
        assertTrue(empty(lookup("alice")));
    }

    private static final class Reply {
        final SlingHttpServletResponse response = mock(SlingHttpServletResponse.class);
        final StringWriter body = new StringWriter();

        Reply() throws Exception {
            when(response.getWriter()).thenReturn(new PrintWriter(body, true));
        }
    }

    private Reply get(SlingHttpServletRequest request, String... ids) throws Exception {
        when(request.getMethod()).thenReturn("GET");
        when(request.getParameterValues("id")).thenReturn(ids.length == 0 ? null : ids);
        Reply reply = new Reply();
        new ErrorsServlet(buffer).doGet(request, reply.response);
        return reply;
    }

    @Test
    void servletRefusesUnpermittedCallersAndBadIds() throws Exception {
        filter.doFilter(request("alice", true, false, ID), null, (a, b) -> log.error("boom"));
        for (SlingHttpServletRequest refused : Arrays.asList(request("alice", false, false), request("alice", true, true),
                request("anonymous", true, false), withGrants("alice", Collections.singleton(Privilege.JCR_READ)))) {
            Reply reply = get(refused, ID);
            verify(reply.response).setStatus(403);
            assertEquals("", reply.body.toString());
        }
        for (String[] ids : Arrays.asList(new String[0], new String[] {ID, ID}, new String[] {"x"},
                new String[] {ID.toUpperCase()})) {
            Reply reply = get(request("alice", true, false), ids);
            verify(reply.response).setStatus(400);
            assertEquals("", reply.body.toString());
        }
        Reply reply = get(request("alice", true, false), ID);
        verify(reply.response, never()).setStatus(anyInt());
        assertTrue(reply.body.toString().contains("\"level\":\"ERROR\""));
    }

    @Test
    void servletAnswersOnlyGet() throws Exception {
        for (String method : Arrays.asList("HEAD", "POST", "OPTIONS", "TRACE", "PUT", "DELETE")) {
            SlingHttpServletRequest request = request("alice", true, false);
            when(request.getMethod()).thenReturn(method);
            Reply reply = new Reply();
            new ErrorsServlet(buffer).service(request, reply.response);
            verify(reply.response).setStatus(405);
            verify(reply.response).setHeader("Allow", "GET");
            assertEquals("", reply.body.toString());
        }
    }

    @Test
    void busyLookupIsRetryableNotForbidden() throws Exception {
        int permits = RequestErrors.LOOKUP_CHECKS.drainPermits();
        try {
            Reply reply = get(request("alice", true, false), ID);
            verify(reply.response).setStatus(503);
            verify(reply.response).setHeader("Retry-After", "1");
            assertEquals("", reply.body.toString());
        } finally {
            RequestErrors.LOOKUP_CHECKS.release(permits);
        }
        verify(get(request("alice", true, false), ID).response, never()).setStatus(anyInt());
    }
}
