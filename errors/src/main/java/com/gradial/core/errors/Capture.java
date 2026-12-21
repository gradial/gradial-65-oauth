package com.gradial.core.errors;

import java.util.List;
import java.util.concurrent.atomic.AtomicReferenceArray;

import ch.qos.logback.classic.Level;

class Capture {
    static final int EDGE = 5;
    static final int MAX_EVENTS = 50;

    final String id;
    final String owner;
    final long created = System.nanoTime();
    private final ErrorBuffer buffer;
    private final AtomicReferenceArray<String> slots = new AtomicReferenceArray<>(2 * EDGE);
    private volatile int total;
    private int attempts;
    private boolean busy;

    Capture(ErrorBuffer buffer, String id, String owner) {
        this.buffer = buffer;
        this.id = id;
        this.owner = owner;
    }

    int total() {
        return total;
    }

    void add(Level level, String logger, String format, Throwable thrown) {
        if (busy || attempts >= MAX_EVENTS) return;
        attempts++;
        busy = true;
        try {
            if (!CaptureFilter.permitted(this)) return;
            int index = total;
            String severity = level.isGreaterOrEqual(Level.ERROR) ? "ERROR" : "WARN";
            slots.set(index < EDGE ? index : EDGE + (index - EDGE) % EDGE,
                    "{\"time\":" + System.currentTimeMillis() + ",\"level\":\"" + severity
                            + "\",\"message\":\"" + diagnostic(logger, format, thrown) + "\"}");
            total = index + 1;
            if (index == 0) buffer.publish(this);
        } catch (RuntimeException ignored) {
        } finally {
            busy = false;
        }
    }

    void copyTo(List<String> events) {
        int count = total;
        for (int index = 0; index < Math.min(count, EDGE); index++) events.add(slots.get(index));
        for (int index = Math.max(EDGE, count - EDGE); index < count; index++) {
            events.add(slots.get(EDGE + (index - EDGE) % EDGE));
        }
    }

    private static final int MAX_CAUSES = 8;

    /**
     * A fixed label chosen by exception class only, never by message or argument. The cause chain is walked (bounded,
     * cycle-safe) because Sling and the servlet engine usually wrap the repository exception that explains a failure.
     * A specific class anywhere in the chain beats the generic repository label.
     */
    private static String diagnostic(String logger, String format, Throwable thrown) {
        String generic = null;
        Throwable current = thrown;
        for (int depth = 0; current != null && depth < MAX_CAUSES; depth++) {
            String specific = specific(current);
            if (specific != null) return specific;
            if (generic == null && current instanceof javax.jcr.RepositoryException) generic = "Repository exception";
            Throwable cause = current.getCause();
            current = cause == current ? null : cause;
        }
        if (generic != null) return generic;
        if ("org.apache.sling.servlets.post.impl.SlingPostServlet".equals(logger)) return "Sling POST failed";
        return format == null ? "Uncaught exception" : "AEM diagnostic details withheld";
    }

    private static String specific(Throwable thrown) {
        if (thrown instanceof javax.jcr.lock.LockException) return "Repository lock";
        if (thrown instanceof javax.jcr.AccessDeniedException) return "Repository access denied";
        if (thrown instanceof javax.jcr.nodetype.ConstraintViolationException) return "Repository constraint violation";
        if (thrown instanceof javax.jcr.ItemExistsException) return "Repository item exists";
        if (thrown instanceof javax.jcr.PathNotFoundException || thrown instanceof javax.jcr.ItemNotFoundException) {
            return "Repository path not found";
        }
        if (thrown instanceof javax.jcr.InvalidItemStateException) return "Repository state conflict";
        if (thrown instanceof javax.jcr.version.VersionException) return "Repository version conflict";
        if (thrown instanceof javax.jcr.nodetype.NoSuchNodeTypeException) return "Repository node type error";
        if (thrown instanceof javax.jcr.ReferentialIntegrityException) return "Repository referential integrity";
        if (thrown instanceof org.apache.sling.api.resource.PersistenceException) return "Repository persistence failed";
        return null;
    }
}
