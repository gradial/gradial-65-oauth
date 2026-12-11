# AEM request diagnostics add-on

This optional Author add-on targets AEM 6.5 and 6.5 LTS. It is not included in the main Gradial package.

Build with `mvn -pl errors.package -am package`. The output is the ZIP under `errors.package/target/`. The bundle targets Java 8 bytecode; the tests use a newer JDK.

## Access and use

- The optional package ships `com.gradial.core.errors.RequestErrors` disabled. To turn it on, set `enabled=true` on that Author configuration (for example in the Web Console). It never registers on Publish. Its separate Author repository initializer provisions the `gradial-error-readers` group and ACL at `/var/gradial/errors` if neither object exists. It does not repair existing objects or grant group membership. Inspect the repository after installation; if initialization must be rerun, do so through the repository startup lifecycle.
- Grant access only to intended callers. The caller session must hold both `jcr:read` and `jcr:retentionManagement` at the marker. Sessions with `jcr:all` there cannot use this endpoint.
- At event capture and just before sending a lookup response, the add-on checks the permission again in a fresh Sling resolver using the same caller authentication. If Sling cannot establish a distinct same-user session on the same workspace, the check fails closed: no event is stored or returned. Background execution identities do not stand in for the original user.
- Reinstalling or upgrading the package puts `enabled=false` back (the Sling installer rewrites the shipped file), so set it again afterwards. With the feature enabled, set `X-Gradial-Request-Id` to a fresh 32-character lowercase hex ID on the request to diagnose. The same effective AEM user can then send `GET /bin/gradial/errors?id=<id>`. A missing or other user's ID returns an empty event list to authorized callers; callers without the capability receive 403. Lookups are rate-limited per node; when all slots are busy the reply is 503 with `Retry-After: 1`, so retry.
- Only fixed diagnostic labels (for example, `Sling POST failed`), times, and severity are returned. Raw logger names, arguments, messages, OAuth user IDs, stack frames and exception messages are not returned. A neutral logging filter observes synchronous logging independently of the destination file; it does not change where a logger writes.
- The in-memory buffer is **per node**. Route the original request and lookup to the same Author node. Entries can be overwritten or age out after ten minutes. At most 50 eligible logging attempts per request are inspected; only the first and last five recorded events can be retained. Node restarts and disabling the feature discard captures.
- Background workflow, replication, and Guides jobs are not captured. A thread name does not prove who started work or provide a current permission decision for that user.

### Revoking a Granite OAuth caller

Granite OAuth grants a token's scope privileges by writing ACL entries for the token's OAuth user, and it writes them again each time the token signs in. Removing only the ACL entry is undone on the next request. Deleting the OAuth user doesn't work either, because the next request recreates it with the same entries. To revoke lookup for live tokens:

1. Remove `jcr:retentionManagement` from the privileges of the scope whose resource path is `/var/gradial/errors`. New sign-ins no longer re-grant it.
2. Then remove `jcr:retentionManagement` from each OAuth user's ACL entry on `/var/gradial/errors`.

The next request is then denied, both lookups and captures. To restore access, reverse both steps. Revoking group members only needs the usual group change. Sessions delegated through Connect AEM (OBO) are refused by this add-on (they carry `user.impersonator`), so they can neither capture nor look up.

## Removal

Disable the config, then uninstall the optional package. Verify the endpoint, bundle and both Author configurations are gone. Package uninstall does not remove initializer-created security objects: explicitly revoke any add-on-only grants and delete the add-on group and marker after confirming those objects were created for this installation and not reused. Do not remove the shared `/var/gradial` parent or alter unrelated ACLs. If package installation created an empty `/var/gradial` parent in an otherwise clean test repository, remove it only after verifying it is still empty and unowned by any other feature.
