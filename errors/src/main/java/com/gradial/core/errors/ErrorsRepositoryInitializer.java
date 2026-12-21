package com.gradial.core.errors;

import javax.jcr.Node;
import javax.jcr.RepositoryException;
import javax.jcr.Session;
import javax.jcr.security.AccessControlList;
import javax.jcr.security.AccessControlManager;
import javax.jcr.security.AccessControlPolicy;
import javax.jcr.security.AccessControlPolicyIterator;
import javax.jcr.security.Privilege;

import org.apache.jackrabbit.api.JackrabbitSession;
import org.apache.jackrabbit.api.security.user.Group;
import org.apache.jackrabbit.api.security.user.UserManager;
import org.apache.sling.jcr.api.SlingRepository;
import org.apache.sling.jcr.api.SlingRepositoryInitializer;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.ConfigurationPolicy;
import org.slf4j.LoggerFactory;

@Component(service = SlingRepositoryInitializer.class, configurationPolicy = ConfigurationPolicy.REQUIRE)
public class ErrorsRepositoryInitializer implements SlingRepositoryInitializer {
    static final String GROUP = "gradial-error-readers";
    private static final String PARENT = "/var/gradial";

    @Override
    public void processRepository(SlingRepository repository) {
        try {
            Session session = repository.loginAdministrative(null);
            try {
                UserManager users = ((JackrabbitSession) session).getUserManager();
                if (session.nodeExists(RequestErrors.MARKER) || users.getAuthorizable(GROUP) != null) return;
                Group group = users.createGroup(GROUP);
                Node parent = session.nodeExists(PARENT) ? session.getNode(PARENT)
                        : session.getNode("/var").addNode("gradial", "sling:Folder");
                parent.addNode("errors", "sling:Folder");
                AccessControlManager access = session.getAccessControlManager();
                AccessControlPolicyIterator policies = access.getApplicablePolicies(RequestErrors.MARKER);
                while (policies.hasNext()) {
                    AccessControlPolicy policy = policies.nextAccessControlPolicy();
                    if (!(policy instanceof AccessControlList)) continue;
                    AccessControlList acl = (AccessControlList) policy;
                    acl.addAccessControlEntry(group.getPrincipal(), new Privilege[] {
                            access.privilegeFromName(Privilege.JCR_READ),
                            access.privilegeFromName(RequestErrors.CAPABILITY)
                    });
                    access.setPolicy(RequestErrors.MARKER, acl);
                    session.save();
                    return;
                }
                throw new RepositoryException("No applicable access control list");
            } finally {
                session.logout();
            }
        } catch (Exception | LinkageError ignored) {
            LoggerFactory.getLogger(ErrorsRepositoryInitializer.class).warn("Gradial request diagnostics ACL not initialized");
        }
    }
}
