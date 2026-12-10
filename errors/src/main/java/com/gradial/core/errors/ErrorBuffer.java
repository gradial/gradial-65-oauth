package com.gradial.core.errors;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReferenceArray;

/** The last {@value #REQUESTS} requests that logged something, for at most ten minutes. Lock-free; the oldest is overwritten. */
class ErrorBuffer {
    static final int REQUESTS = 128;
    static final int MAX_EVENTS = 20;
    static final long TTL_NANOS = TimeUnit.MINUTES.toNanos(10);
    private final AtomicReferenceArray<Capture> ring = new AtomicReferenceArray<>(REQUESTS);
    private final AtomicInteger next = new AtomicInteger();
    private boolean closed;

    synchronized void publish(Capture capture) {
        if (closed) return;
        expire();
        ring.set(next.getAndIncrement() & (REQUESTS - 1), capture);
    }

    /** JSON for one id and one owner. An unknown id and another owner's id look the same: no events. */
    synchronized String lookup(String id, String owner) {
        expire();
        List<String> events = new ArrayList<>();
        int total = 0;
        for (int i = 0; i < REQUESTS; i++) {
            Capture capture = ring.get(i);
            if (capture == null || !capture.id.equals(id) || !capture.owner.equals(owner)) continue;
            capture.copyTo(events);
            total += capture.total();
        }
        if (events.size() > MAX_EVENTS) events = events.subList(0, MAX_EVENTS);
        return "{\"requestId\":\"" + id + "\",\"untrusted\":true,\"omitted\":" + Math.max(0, total - events.size())
                + ",\"events\":[" + String.join(",", events) + "]}";
    }

    synchronized void close() {
        closed = true;
        for (int index = 0; index < REQUESTS; index++) ring.set(index, null);
    }

    private void expire() {
        long now = System.nanoTime();
        for (int i = 0; i < REQUESTS; i++) {
            Capture capture = ring.get(i);
            if (capture != null && now - capture.created > TTL_NANOS) ring.compareAndSet(i, capture, null);
        }
    }
}
