package com.gradial.core.errors;

import java.io.IOException;
import java.util.Enumeration;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;

import org.apache.sling.api.SlingHttpServletRequest;
import org.slf4j.MDC;
import ch.qos.logback.classic.Level;

/**
 * Marks the thread while it serves a permitted request that carries a Gradial request id. The MDC entry lets a
 * customer print the id in their own log pattern. Capture itself follows {@link #CURRENT}, which other code cannot
 * set, copy to a pooled thread or clear.
 */
class CaptureFilter implements Filter {
    static final String MDC_KEY = "gradial.requestId";
    static final ThreadLocal<Capture> CURRENT = new ThreadLocal<>();
    private static final ThreadLocal<SlingHttpServletRequest> CALLER = new ThreadLocal<>();
    private final ErrorBuffer buffer;

    CaptureFilter(ErrorBuffer buffer) {
        this.buffer = buffer;
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        Capture outer = CURRENT.get();
        if (outer != null) {
            CURRENT.remove();
            String previousId = MDC.get(MDC_KEY);
            MDC.remove(MDC_KEY);
            try {
                chain.doFilter(request, response);
            } finally {
                if (previousId != null) MDC.put(MDC_KEY, previousId);
                CURRENT.set(outer);
            }
            return;
        }
        Capture capture = begin(request);
        if (capture == null) {
            chain.doFilter(request, response);
            return;
        }
        CURRENT.set(capture);
        CALLER.set((SlingHttpServletRequest) request);
        MDC.put(MDC_KEY, capture.id);
        try {
            chain.doFilter(request, response);
        } catch (Throwable t) {
            // Sling logs an uncaught exception only after its filters have returned, so keep it here.
            capture.add(Level.ERROR, null, null, t);
            throw t;
        } finally {
            CALLER.remove();
            MDC.remove(MDC_KEY);
            CURRENT.remove();
        }
    }

    private Capture begin(ServletRequest request) {
        if (!(request instanceof SlingHttpServletRequest)) return null;
        SlingHttpServletRequest sling = (SlingHttpServletRequest) request;
        Enumeration<String> ids = sling.getHeaders(RequestErrors.HEADER);
        if (ids == null || !ids.hasMoreElements()) return null;
        String id = ids.nextElement();
        if (ids.hasMoreElements() || !RequestErrors.validId(id)) return null;
        String owner = RequestErrors.permittedOwner(sling);
        return owner == null ? null : new Capture(buffer, id, owner);
    }

    static boolean permitted(Capture capture) {
        SlingHttpServletRequest request = CALLER.get();
        return CURRENT.get() == capture && request != null && RequestErrors.freshPermission(request, capture.owner);
    }

    @Override
    public void init(FilterConfig config) { }

    @Override
    public void destroy() { }
}
