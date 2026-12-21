package com.gradial.core.errors;

import org.slf4j.Marker;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.turbo.TurboFilter;
import ch.qos.logback.core.spi.FilterReply;

class CaptureLoggingFilter extends TurboFilter {
    @Override
    public FilterReply decide(Marker marker, Logger logger, Level level, String format, Object[] parameters,
            Throwable thrown) {
        Capture capture = CaptureFilter.CURRENT.get();
        if (capture != null && format != null && level.isGreaterOrEqual(Level.WARN)
                && level.isGreaterOrEqual(logger.getEffectiveLevel())) {
            // log.error("text {}", arg, e) arrives with the exception as the last argument, not as thrown.
            Object last = thrown == null && parameters != null && parameters.length > 0
                    ? parameters[parameters.length - 1] : null;
            capture.add(level, logger.getName(), format, last instanceof Throwable ? (Throwable) last : thrown);
        }
        return FilterReply.NEUTRAL;
    }
}
