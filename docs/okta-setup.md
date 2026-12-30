# Running against Okta

Everything in the test suite and the benchmark runs against the mock provider in
`internal/mockidp`. This page is the checklist for pointing the service at a real
Okta org: sign-in, the bearer-protected API, and SCIM provisioning.

I have not yet run this end to end against an org. The steps follow Okta's
documentation and the request shapes Okta is documented to send, and the SCIM
tests replay those shapes. The section at the end lists what a real run has to
confirm.

## What you need

- An Okta org where you are an administrator. The free developer org (Okta
  calls it the Integrator Free Plan) includes the `default` custom
  authorization server and lifecycle management, which is everything below.
- For SCIM only: a public HTTPS URL that reaches the service. Okta requires the
  SCIM base URL to be `https://` and calls it from Okta's network. Either
  deploy the container somewhere with TLS, or run a tunnel that gives you an
  `https://` hostname forwarding to port 8080. Okta rejects base URLs whose
  hostname contains an underscore.

Sign-in and the API work on `http://localhost:8080` with no tunnel.

## Part 1: sign-in (authorization code flow with PKCE)

1. Admin Console > **Applications** > **Applications** > **Create App
   Integration**.
2. Sign-in method **OIDC - OpenID Connect**, application type **Web
   Application**, **Next**.
3. Settings:
   - App integration name: `identity-service-go`
   - Grant type: **Authorization Code** only
   - Sign-in redirect URIs: `http://localhost:8080/auth/callback`
   - Sign-out redirect URIs: `http://localhost:8080/`
   - Assignments: **Allow everyone in your organization to access**, or pick a
     group that contains your test user
   - **Save**.
4. On the **General** tab copy the **Client ID** and the **Client secret**.
   Under **Client Credentials** you can also tick **Require PKCE as additional
   verification**; the service always sends a challenge, so sign-in keeps
   working and you have shown that the PKCE leg is checked by the provider.

Use the `default` custom authorization server as the issuer, not the org
itself. The org authorization server (`https://<org>.okta.com`) issues access
tokens that are meant for Okta's own APIs and that other services are not
supposed to validate; the custom server issues access tokens for your API.

```sh
export OIDC_ISSUER="https://<your-org>.okta.com/oauth2/default"
export OIDC_CLIENT_ID="<client-id>"
export OIDC_CLIENT_SECRET="<client-secret>"
export OIDC_CLIENT_AUTH_METHOD="client_secret_basic"
export OIDC_SCOPES="openid profile email"
export API_AUDIENCE="api://default"
export BASE_URL="http://localhost:8080"
export SCIM_BEARER_TOKEN="$(openssl rand -hex 32)"
make build && ./bin/identityd
```

`api://default` is the audience the `default` authorization server ships with.
You can see and change it under **Security** > **API** > **Authorization
Servers** > **default** > **Settings**.

Check:

1. Open `http://localhost:8080`, choose **Sign in**, sign in with an assigned
   user.
2. You should land back on the home page, signed in. `http://localhost:8080/me`
   returns the session as JSON.
3. **Sign out** should end the Okta session and come back to the home page.

If `/me` shows an empty `name` or `email`: when an ID token is issued together
with an access token, Okta can leave profile claims out of the ID token and
serve them from the userinfo endpoint instead. The service reads claims from
the ID token only. The fix on the Okta side is **Security** > **API** >
**Authorization Servers** > **default** > **Claims** > **Add Claim**: name
`email`, include in **ID Token**, **Always**, value `user.email`; and the same
for `name` with `user.firstName + " " + user.lastName`.

## Part 2: the bearer-protected API

The API accepts access tokens issued by `OIDC_ISSUER` whose audience is
`API_AUDIENCE` and which carry the `directory.read` scope. Okta puts scopes in
`scp` as a JSON array; the verifier accepts that form as well as the
space-separated string.

### Add the scope

**Security** > **API** > **Authorization Servers** > **default**:

1. **Scopes** > **Add Scope**: name `directory.read`, leave the rest at
   defaults, **Create**.
2. **Access Policies**: open the default policy and its rule and make sure
   **Client Credentials** is ticked under the grant types the rule allows. If
   the policy is limited to specific clients, add the service application
   created next.

### A machine client

1. **Applications** > **Create App Integration** > **API Services** > **Next**.
   Name it `reporting-job`, **Save**.
2. Copy the **Client ID** and **Client secret**.
3. On the **General** tab, **Edit** and untick **Require Demonstrating Proof of
   Possession (DPoP) header in token requests**. The service validates plain
   bearer tokens and does not implement DPoP.

Request a token and call the API:

```sh
TOKEN=$(curl -s -u "<reporting-job-client-id>:<reporting-job-secret>" \
  "https://<your-org>.okta.com/oauth2/default/v1/token" \
  -d grant_type=client_credentials -d scope=directory.read \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/whoami
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/directory/users
```

To see the 403 path, add a second scope to the authorization server, request a
token with only that scope, and call `/api/v1/directory/users`: the response is
`403` with `WWW-Authenticate: Bearer error="insufficient_scope"`.

## Part 3: SCIM provisioning

### Start the service where Okta can reach it

```sh
export BASE_URL="https://<public-host>"       # SCIM meta.location uses this
export DATABASE_URL="postgres://..."          # or leave empty for in-memory
export SCIM_BEARER_TOKEN="$(openssl rand -hex 32)"
echo "$SCIM_BEARER_TOKEN"                     # you paste this into Okta below
./bin/identityd
```

Check from outside first:

```sh
curl -s -H "Authorization: Bearer $SCIM_BEARER_TOKEN" \
  "https://<public-host>/scim/v2/Users?filter=userName%20eq%20%22nobody%22&startIndex=1&count=100"
```

That is the request Okta makes before creating a user. It must return `200`
with `"totalResults": 0`.

### Create the provisioning application

In the App Integration Wizard, SCIM provisioning can be switched on for SAML
and SWA integrations, not for OIDC ones. Sign-in to this service already goes
through the OIDC application from Part 1, so the provisioning application is a
separate one whose only job is SCIM. SWA needs the least configuration:

1. **Applications** > **Create App Integration** > **SWA - Secure Web
   Authentication** > **Next**.
2. App name `identity-service-go provisioning`, App's login page URL
   `https://<public-host>/`, **Finish**. Nobody will sign in through it.
3. **General** tab > **App Settings** > **Edit** > Provisioning: **SCIM** >
   **Save**. A **Provisioning** tab appears.
4. **Provisioning** > **Integration** > **Edit**:
   - SCIM connector base URL: `https://<public-host>/scim/v2`
   - Unique identifier field for users: `userName`
   - Supported provisioning actions: tick **Push New Users**, **Push Profile
     Updates**, **Push Groups**. Tick **Import New Users and Profile Updates**
     too if you want to try import; it issues `GET /Users` with paging.
   - Authentication Mode: **HTTP Header**
   - Authorization: the value of `SCIM_BEARER_TOKEN` (Okta adds `Bearer `)
5. **Test Connector Configuration**. Okta lists which actions it detected.
   **Save**.
6. **Provisioning** > **To App** > **Edit**: enable **Create Users**, **Update
   User Attributes** and **Deactivate Users**, **Save**.

### Attribute mappings

**Provisioning** > **To App** > scroll to the attribute mappings. The defaults
work. What Okta sends and where it lands:

| Okta profile attribute | SCIM attribute |
|---|---|
| `userName` (the Okta login by default) | `userName` |
| `user.firstName` | `name.givenName` |
| `user.lastName` | `name.familyName` |
| `user.email` | `emails[type eq "work"].value`, marked primary |
| `user.displayName` | `displayName` |
| `user.title` | `title` |
| `user.mobilePhone` | `phoneNumbers[type eq "mobile"].value` |
| `user.employeeNumber`, `user.department`, `user.organization`, `user.manager` | the enterprise extension `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User` |

Okta also includes `"groups": []` and, when password sync is on, a `password`
in the create request. The service ignores `groups` on a user (membership is
owned by the Group resource) and never stores `password`.

### Provision

1. **Assignments** > **Assign** > **Assign to People**, pick a test user,
   **Save and Go Back**. Expect `GET /Users?filter=userName eq "..."` followed
   by `POST /Users`.
2. Change the user's last name in Okta. Expect `GET /Users/{id}` then `PUT
   /Users/{id}`: integrations made with the wizard send profile updates as PUT.
3. Remove the assignment, or deactivate the user in Okta. Expect an update
   that sets `active` to `false`. Okta does not send `DELETE` for users.
4. Reassign the user. Expect `active` back to `true` on the same `id`.
5. **Push Groups** > **Push Groups** > **Find groups by name**, pick a group
   with members, **Save**. Expect `POST /Groups` with members. Add and remove a
   member in Okta and expect `PATCH /Groups/{id}`; rename the group and expect
   a PATCH `replace` carrying `displayName`. The service answers these with
   `204`, which Okta accepts.

Check on the service side at any point:

```sh
curl -s -H "Authorization: Bearer $SCIM_BEARER_TOKEN" "https://<public-host>/scim/v2/Users?count=5"
curl -s -H "Authorization: Bearer $SCIM_BEARER_TOKEN" "https://<public-host>/scim/v2/Groups"
```

Okta's view of each call is under **Reports** > **System Log** (filter on the
application), and failed provisioning tasks show up under **Dashboard** >
**Tasks**.

## Part 4: Okta's SCIM test suites

Okta publishes two test suites for SCIM servers. They run in Runscope
(BlazeMeter API Monitoring), which needs its own account.

### SPEC test (no Okta org needed)

This checks that the server follows the parts of the SCIM specification Okta
relies on.

1. Create at least one user on the service first; the suite needs one to
   exist:

   ```sh
   curl -s -X POST "https://<public-host>/scim/v2/Users" \
     -H "Authorization: Bearer $SCIM_BEARER_TOKEN" \
     -H "Content-Type: application/scim+json" \
     -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"seed.user@example.com","name":{"givenName":"Seed","familyName":"User"},"emails":[{"value":"seed.user@example.com","type":"work","primary":true}],"active":true}'
   ```

2. Download `Okta-SCIM-20-SPEC-Test.json` from
   <https://developer.okta.com/standards/SCIM/SCIMFiles/Okta-SCIM-20-SPEC-Test.json>.
3. In Runscope: **Import Test** > format **API Monitoring Tests** > choose the
   file > **Import API Test** > **All Tests**.
4. Open **Okta SCIM 2.0 SPEC Test** > **Edit** > **Test Settings** > **Initial
   Variables** and add (names are case-sensitive):
   - `SCIMBaseURL` = `https://<public-host>/scim/v2`
   - `auth` = `Bearer <value of SCIM_BEARER_TOKEN>`
5. Copy the Initial Script that Okta links from the same guide page into the
   **Initial Script** tab, **Save**.
6. **Run Now**. Each step passes or fails on the HTTP status and the
   assertions shown next to it. Save the result link or a screenshot.

### CRUD test (needs the Okta org and the application from Part 3)

This drives a real user through create, update and deactivate from Okta and
checks what the SCIM server ended up with.

1. Download `Okta-SCIM-20-CRUD-Test.json` from
   <https://developer.okta.com/standards/SCIM/SCIMFiles/Okta-SCIM-20-CRUD-Test.json>
   and import it the same way.
2. Initial Variables:
   - `oktaAppId`: the application ID, the part of the admin URL after
     `/instance/` when the provisioning application is open
   - `oktaOrgUrl`: `https://<your-org>.okta.com`
   - `oktaToken`: an Okta API token (**Security** > **API** > **Tokens**)
   - `SCIMUrl`: `https://<public-host>/scim/v2`
   - `SCIMAuth`: `Bearer <value of SCIM_BEARER_TOKEN>`
3. **Run Now**.

Okta's guide notes that parts of this suite need features their support team
enables for an org (profile sourcing), so some steps may not be runnable on a
free org. Record which ones ran.

## What a real run has to confirm

1. Discovery, sign-in and sign-out against the org, including whether the ID
   token carries `name` and `email` without the extra claims described above.
2. That an access token from the `default` authorization server passes the
   verifier: `iss`, `aud` of `api://default`, `scp` array containing
   `directory.read`.
3. That the JWKS cache follows an Okta key rotation without a restart. Okta
   rotates signing keys on its own schedule; **Security** > **API** >
   **Authorization Servers** > **default** > **Settings** > **Rotate
   Signing Keys** forces one when rotation is set to manual.
4. **Test Connector Configuration** and the full assign, update, deactivate,
   reactivate cycle, plus group push with membership changes.
5. Whether the wizard-made application sends PUT or PATCH for each kind of
   update in the org's current release, compared with the cases in
   `internal/scim/users_test.go` and `patch_test.go`.
6. Pass counts for the SPEC and CRUD suites.
7. Provisioning throughput. Okta paces its own calls, so the bulk figure in
   `bench/RESULTS.md`, measured with a local load generator, says what the
   service can absorb, not how fast Okta will send.

References:

- [Build a SCIM provisioning integration: overview](https://developer.okta.com/docs/guides/scim-provisioning-integration-overview/main/)
- [Prepare your SCIM API service and test it](https://developer.okta.com/docs/guides/scim-provisioning-integration-prepare/main/)
- [SCIM 2.0 protocol reference: the requests Okta sends](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/)
- [Add SCIM provisioning to app integrations](https://help.okta.com/en-us/content/topics/apps/apps_app_integration_wizard_scim.htm)
- [Authorization servers](https://developer.okta.com/docs/concepts/auth-servers/)
