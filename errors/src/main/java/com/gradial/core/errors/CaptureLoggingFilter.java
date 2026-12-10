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
            capture.add(level, logger.getName(), format, thrown);
        }
        return FilterReply.NEUTRAL;
    }
}
