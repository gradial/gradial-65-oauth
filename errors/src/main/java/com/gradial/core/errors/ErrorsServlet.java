package com.gradial.core.errors;

import java.io.IOException;

import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;

import org.apache.sling.api.SlingHttpServletRequest;
import org.apache.sling.api.SlingHttpServletResponse;
import org.apache.sling.api.servlets.SlingSafeMethodsServlet;

/** GET /bin/gradial/errors?id=&lt;request id&gt;. The permission is checked again on every read. */
class ErrorsServlet extends SlingSafeMethodsServlet {
    private static final long serialVersionUID = 1L;
    private final transient ErrorBuffer buffer;

    ErrorsServlet(ErrorBuffer buffer) {
        this.buffer = buffer;
    }

    /** GET only: the base class would also answer HEAD, OPTIONS and TRACE. */
    @Override
    public void service(ServletRequest request, ServletResponse response) throws ServletException, IOException {
        if (!"GET".equals(((SlingHttpServletRequest) request).getMethod())) {
            ((SlingHttpServletResponse) response).setHeader("Allow", "GET");
            ((SlingHttpServletResponse) response).setStatus(405);
            return;
        }
        super.service(request, response);
    }

    @Override
    protected void doGet(SlingHttpServletRequest request, SlingHttpServletResponse response) throws IOException {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-Content-Type-Options", "nosniff");
        String owner = RequestErrors.permittedOwner(request);
        String[] ids = request.getParameterValues("id");
        if (owner == null) {
            response.setStatus(403);
        } else if (ids == null || ids.length != 1 || !RequestErrors.validId(ids[0])) {
            response.setStatus(400);
        } else if (!RequestErrors.LOOKUP_CHECKS.tryAcquire()) {
            response.setHeader("Retry-After", "1");
            response.setStatus(503);
        } else {
            try {
                String result = buffer.lookup(ids[0], owner);
                if (!RequestErrors.freshCheck(request, owner)) {
                    response.setStatus(403);
                    return;
                }
                response.setContentType("application/json;charset=UTF-8");
                response.getWriter().write(result);
            } finally {
                RequestErrors.LOOKUP_CHECKS.release();
            }
        }
    }
}
