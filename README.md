# Gradial OAuth Installation Guide for Customers

This guide explains how to embed the Gradial OAuth package in your existing AEM 6.5 project for deployment via AMS Cloud Manager.

For the opt-in extension that authenticates as each ordinary AEM user, see [User-scoped delegation](README-OBO.md).

## Prerequisites

- AEM 6.5 project using Maven
- Multi-module project with an `all` module (standard AEM archetype structure)
- Java 11+
- Maven 3.3.9+

## Installation Methods

### Method 1: Maven Central (Recommended)

The easiest way to include Gradial OAuth in your project.

#### Step 1: Add Dependency

In your project's `all/pom.xml`, add the Gradial OAuth package as a dependency:

```xml
<dependencies>
    <!-- Existing dependencies -->

    <!-- Gradial OAuth Package -->
    <dependency>
        <groupId>io.github.gradial</groupId>
        <artifactId>gradial.all</artifactId>
        <version>LATEST</version> <!-- replace with the latest release, then keep it pinned -->
        <type>zip</type>
    </dependency>
</dependencies>
```

Use the [latest release](https://github.com/gradial/gradial-65-oauth/releases/latest) (also on [Maven Central](https://central.sonatype.com/search?q=g%3Aio.github.gradial), group `io.github.gradial`) in place of `LATEST`. Current release: ![Maven Central](https://img.shields.io/maven-central/v/io.github.gradial/gradial.all?label=gradial.all).

#### Step 2: Embed in Your Container Package

In the same `all/pom.xml`, configure the FileVault plugin to embed Gradial OAuth:

```xml
<plugin>
    <groupId>org.apache.jackrabbit</groupId>
    <artifactId>filevault-package-maven-plugin</artifactId>
    <configuration>
        <embeddeds>
            <!-- Your existing embedded packages -->

            <!-- Embed Gradial OAuth -->
            <embedded>
                <groupId>io.github.gradial</groupId>
                <artifactId>gradial.all</artifactId>
                <type>zip</type>
                <target>/apps/vendor-packages/gradial/install</target>
            </embedded>
        </embeddeds>
    </configuration>
</plugin>
```

#### Step 3: Build and Deploy

Build your project as usual:

```bash
mvn clean install
```

Deploy via AMS Cloud Manager or your standard deployment process. The Gradial OAuth package will be embedded in your container package and installed automatically.

---

### Method 2: Corporate Nexus/Artifactory

If your organization uses a corporate Maven repository manager (Nexus, Artifactory, etc.), you can install the Gradial package there.

#### Step 1: Download the Package

Download `gradial.all-<version>.zip` from the [latest GitHub release](https://github.com/gradial/gradial-65-oauth/releases/latest).

#### Step 2: Install to Corporate Repository

**Using Nexus UI:**
1. Log in to Nexus
2. Navigate to your repository
3. Upload artifact:
   - **GroupId**: `io.github.gradial`
   - **ArtifactId**: `gradial.all`
   - **Version**: the release you downloaded
   - **Packaging**: `zip`
   - **File**: Upload the downloaded ZIP

**Using Maven Command Line:**
```bash
mvn deploy:deploy-file \
  -DgroupId=io.github.gradial \
  -DartifactId=gradial.all \
  -Dversion=<version> \
  -Dpackaging=zip \
  -Dfile=gradial.all-<version>.zip \
  -DrepositoryId=your-nexus-releases \
  -Durl=https://nexus.yourcompany.com/repository/releases/
```

#### Step 3: Add Dependency and Embed

Follow the same steps as Method 1 (Steps 1-3). Maven will resolve the package from your corporate repository.

## Optional: show a chosen username for Gradial's OAuth sessions (AEM 6.5 and 6.5 LTS Author)

By default, AEM records each Gradial OAuth request under a long per-token ID (`oauth-…`) in `jcr:createdBy`, `cq:lastModifiedBy`, audit records, workflow initiators and access.log. The `gradial.username` bundle can record a name you choose instead, such as `gradial`. It ships in `gradial.all` under `/apps/gradial-packages/username/install.author` and does nothing until you configure it. AEM as a Cloud Service is not supported.

How it works: Adobe's Granite OAuth handler still checks every token (signature, expiry, revocation) and grants it its own scopes. Only after the token is accepted does the bundle open the session under the chosen name, with that token's permissions. Each request keeps exactly its token's scopes. The bundle creates the user, with no password and no groups, under `/home/users/gradial-oauth`. That user holds only the configured scopes, because AEM background jobs (async move and rollout, workflows, MSM) reopen sessions by user ID.

### Turn it on

Add this OSGi configuration on Author, for example as `/apps/<your-app>/osgiconfig/config.author/com.gradial.core.oauth.username.OAuthUsername.cfg.json`:

```json
{
  "username": "gradial",
  "displayName": "Gradial",
  "clientIds": ["<Gradial's OAuth client ID>"],
  "scopes": ["read_all", "site_author"]
}
```

| Property | Rule |
|---|---|
| `username` | 1 to 64 letters, digits, `.`, `_` or `-`, stored in lower case. Must not start with `oauth-`. Must not belong to an existing account. |
| `displayName` | 1 to 100 characters, no control characters. Shown in the Sites console. |
| `clientIds` | 1 to 20 OAuth client IDs. Only tokens issued to these clients are renamed; every other client keeps the long ID. |
| `scopes` | 1 to 20 scopes that every Gradial token carries. A token that lacks any of them is refused. Background jobs get exactly these. |

An invalid configuration leaves the component off, so the long ID stays. Each refusal is logged in error.log by `com.gradial.core.oauth.username`, with the reason. For example: "the username X belongs to an existing account that this add-on did not create, so it is refused and never reused".

### Turn it off and uninstall

1. Delete the `com.gradial.core.oauth.username.OAuthUsername` configuration. The long ID returns at once.
2. Add the configuration `com.gradial.core.oauth.username.OAuthUsernameRemoval` with `"username": "gradial"`. Optionally add `"paths": ["/", "/content"]`, which are extra paths to clear if the user record is already gone. Wait about 5 seconds; error.log then shows "Gradial OAuth username removal for gradial: removed N entries and the user".
3. Delete the removal configuration, then remove the bundle or the package.

Don't delete the user by hand (see risk 1).

### Risks

1. AEM keys permission entries by name. If someone deletes the user by hand and then creates an account with the same name, the scope entries left behind give that account the scope rights. Uninstall only through the removal step.
2. Everything keyed by user ID is shared by all renamed tokens: locks, work items, launch and project ownership, and "modified by me".
3. Misconfiguration turns the feature off rather than failing open. Between AEM start and component start, the long ID can briefly appear.
4. `/libs/oauth/profile` returns 401 for renamed tokens. A token cannot revoke itself using its own bearer header; its owner or an admin can still revoke it.
5. An admin could add a password, groups or permission entries to the user. A user in any group other than `everyone` is refused at sign-in. Extra entries reach only background jobs. A password would let someone sign in as the user with the configured scopes, so don't set one.
6. The login module runs for every login, but it acts only on its own credentials or on clones of sessions it opened.

Adobe still creates its per-token `oauth-…` users and their permission entries. Its hourly `AccessTokenCleanupTask` removes them after the tokens expire.
