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
- Every method is captured the same way: a tagged GET, POST, PUT, DELETE or MOVE, including multipart uploads, Sling POST writes, package and replication requests, and workflow, launch and Guides calls made on the request's own thread. The class of any exception in the logged cause chain (eight levels, cycle-safe) picks the fixed label: lock, access denied, constraint violation, item exists, path not found, state conflict, version conflict, node type, referential integrity, persistence failed, or the generic repository label. Only the class is read, never a message or argument.
- Not captured, and why (INFERRED from the design: the add-on keeps one `ThreadLocal` that only its own request filter sets, and no AEM decompiled-source check has shown a hook that carries a request identity into a job):
  - Workflow steps a tagged request starts. The step runs later on a Sling job-queue thread. The job carries no request id, and the engine runs it under its own service identity. Matching the initiator by name would let one user's job events appear under another's request, and nothing re-checks that user's permission when the event is logged.
  - Replication and distribution a tagged request queues. The agent queue and transport run on their own threads under the replication service user. The queue entry names no request.
  - Guides, DAM Update Asset and other observation- or job-driven work. They start from repository events or job topics, under service users, with no request thread to tag.
  - A thread name never proves who started work, so it is not used as a tie.
  - To capture these safely, the job would need a tag set at the start by the caller (for example workflow metadata carrying the request id), an event handler that reads it, and a live permission check for the original user when the event is stored. None of those exists in this add-on yet.

### Revoking a Granite OAuth caller

Granite OAuth writes the token's scope privileges as an ACL entry for the token's own `oauth-` user when the token signs in. Tested live on AEM 6.5 SP25 and 6.5 LTS: changing the scope afterwards does not affect tokens already issued. They keep `jcr:retentionManagement` until they expire (3600 s) or are revoked. Deleting the OAuth user, disabling it or deleting the client does not cut a live token off either: the user is recreated on the next request and its ACL entry stays. The ACL entry cannot be edited over HTTP.

To revoke a live token:

1. Set `oauth.revocation.active=true` on `com.adobe.granite.oauth.server.impl.OAuth2RevocationEndpointServlet` (off by default; the endpoint answers 503 until then).
2. POST `token=<access token>` to `/libs/granite/oauth/revoke`, as an administrator or with the token itself as bearer, with a `CSRF-Token` header. The next request with that token is anonymous: reads and lookups redirect to login, writes get 403, and nothing is captured.

Revocation is per token. Other tokens of the same client or username keep working, so revoke each one. Leftover ACL entries of revoked tokens are harmless. To stop new tokens from getting the privilege, also remove `jcr:retentionManagement` from the scope whose resource path is `/var/gradial/errors`. Revoking group members needs only the usual group change. Connect AEM (OBO) sessions are refused by this add-on.

## Removal

Disable the config, then uninstall the optional package. Verify the endpoint, bundle and both Author configurations are gone. Package uninstall does not remove initializer-created security objects: explicitly revoke any add-on-only grants and delete the add-on group and marker after confirming those objects were created for this installation and not reused. Do not remove the shared `/var/gradial` parent or alter unrelated ACLs. If package installation created an empty `/var/gradial` parent in an otherwise clean test repository, remove it only after verifying it is still empty and unowned by any other feature.
