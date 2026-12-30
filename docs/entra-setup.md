# Running against Microsoft Entra ID

Everything in the test suite and the benchmark runs against the mock provider in
`internal/mockidp`. This page is the checklist for pointing the service at a real
Entra ID tenant: sign-in, the bearer-protected API, and SCIM provisioning.

I have not yet run this end to end against a tenant. The steps follow Microsoft's
documentation and the request shapes Entra is documented to send, and the SCIM
tests replay those shapes (see `internal/scim/users_test.go` and
`groups_test.go`). The section at the end lists what a real run has to confirm.

Portal labels change now and then. Where a label below does not match what you
see, the linked Microsoft page is the source of truth.

## What you need

- An Entra ID tenant where you can register applications. A free tenant is
  enough for sign-in and the API. Assigning groups to an application needs
  Entra ID P1, and Microsoft's licensing page is the place to check what
  provisioning to a non-gallery application needs; the P1 trial covers both.
- For SCIM only: a public HTTPS URL that reaches the service. The Entra
  provisioning service calls from Microsoft's network, so `localhost` will not
  do. Either deploy the container somewhere with TLS, or run a tunnel that gives
  you an `https://` hostname forwarding to port 8080.

Sign-in and the API work on `http://localhost:8080` with no tunnel.

## Part 1: sign-in (authorization code flow with PKCE)

1. Entra admin center > **Entra ID** > **App registrations** > **New registration**.
   - Name: `identity-service-go`
   - Supported account types: **Accounts in this organizational directory only**
     (single tenant). The service validates one exact issuer, so the
     multi-tenant `common` and `organizations` endpoints are not supported.
   - Redirect URI: platform **Web**, value `http://localhost:8080/auth/callback`
   - **Register**.
2. On the **Overview** page copy **Application (client) ID** and
   **Directory (tenant) ID**.
3. **Authentication** > under the Web platform add a second redirect URI:
   `http://localhost:8080/`. Entra only redirects back after sign-out to a URI
   registered on the application, and the service sends
   `post_logout_redirect_uri=BASE_URL/`.
4. **Certificates & secrets** > **New client secret**. Copy the **Value** (not
   the Secret ID). It is shown once.
5. Leave **Implicit grant and hybrid flows** unticked. The service only uses the
   code flow.

If you serve the service on a public hostname, register
`https://<host>/auth/callback` and `https://<host>/` as well and set `BASE_URL`
to `https://<host>`.

Configuration:

```sh
export OIDC_ISSUER="https://login.microsoftonline.com/<tenant-id>/v2.0"
export OIDC_CLIENT_ID="<application-client-id>"
export OIDC_CLIENT_SECRET="<client-secret-value>"
export OIDC_CLIENT_AUTH_METHOD="client_secret_post"
export OIDC_SCOPES="openid profile email"
export BASE_URL="http://localhost:8080"
export SCIM_BEARER_TOKEN="$(openssl rand -hex 32)"
make build && ./bin/identityd
```

The issuer must be the tenant-specific v2.0 form, with no trailing slash. The
service fetches `<issuer>/.well-known/openid-configuration` and refuses to start
if the `issuer` in that document is not the same string.

Check:

1. Open `http://localhost:8080`, choose **Sign in**, sign in with a user from
   the tenant.
2. You should land back on the home page, signed in. `http://localhost:8080/me`
   returns the session as JSON.
3. **Sign out** should take you to Microsoft's sign-out page and then back.

Notes on what Entra puts in the ID token:

- `sub` is pairwise: it is different for each application. The stable user
  identifier is `oid`. The session stores `sub`.
- `name` and `preferred_username` arrive with the `profile` scope. `email` is
  only present when the account has a mail attribute; to make it reliable add
  it under **Token configuration** > **Add optional claim** > **ID** > `email`.
- The access token returned alongside the ID token in this flow is for
  Microsoft Graph. The service ignores it; only the ID token is validated.

## Part 2: the bearer-protected API

The API accepts access tokens whose audience is `API_AUDIENCE` and which carry
`directory.read`, either as a delegated scope (`scp`) or as an application role
(`roles`). Entra uses `scp` for tokens issued on behalf of a user and `roles`
for the client credentials grant.

### Expose the API

On the same app registration:

1. **Expose an API** > **Application ID URI** > **Add**, accept the default
   `api://<application-client-id>`.
2. **Add a scope**: name `directory.read`, who can consent **Admins only**, fill
   in the display name and description, state **Enabled**.
3. **App roles** > **Create app role**: display name `Directory reader`,
   allowed member types **Applications**, value `directory.read`, enabled.
4. **Manifest**: set `requestedAccessTokenVersion` to `2` (it is under `api` in
   the manifest) and save. Without this Entra issues v1.0 access tokens, whose
   issuer is `https://sts.windows.net/<tenant-id>/` and would be rejected as
   the wrong issuer.

With v2.0 tokens the `aud` claim is the application's client ID (the GUID), not
the `api://` URI. So leave `API_AUDIENCE` unset, which makes it default to
`OIDC_CLIENT_ID`, or set it to the client ID explicitly.

### A machine client

1. **App registrations** > **New registration**, name `reporting-job`, single
   tenant, no redirect URI.
2. **Certificates & secrets** > **New client secret**, copy the value.
3. **API permissions** > **Add a permission** > **APIs my organization uses** >
   pick `identity-service-go` > **Application permissions** > tick
   `directory.read` > **Add permissions**.
4. **Grant admin consent for <tenant>**.

Request a token and call the API:

```sh
TOKEN=$(curl -s "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token" \
  -d grant_type=client_credentials \
  -d client_id="<reporting-job-client-id>" \
  --data-urlencode client_secret="<reporting-job-secret>" \
  --data-urlencode scope="api://<identity-service-client-id>/.default" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/whoami
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/directory/users
```

`whoami` should list `directory.read` under `scopes`. To see the 403 path,
remove the application permission, wait for a new token, and call
`/api/v1/directory/users` again: the response is `403` with
`WWW-Authenticate: Bearer error="insufficient_scope"`.

## Part 3: SCIM provisioning

### Start the service where Entra can reach it

```sh
export BASE_URL="https://<public-host>"       # SCIM meta.location uses this
export DATABASE_URL="postgres://..."          # or leave empty for in-memory
export SCIM_BEARER_TOKEN="$(openssl rand -hex 32)"
echo "$SCIM_BEARER_TOKEN"                     # you paste this into Entra below
./bin/identityd
```

Check from outside before touching the portal. This is the same request Entra's
**Test Connection** makes: a filter for a user that does not exist, which must
come back `200` with an empty list.

```sh
curl -s -H "Authorization: Bearer $SCIM_BEARER_TOKEN" \
  "https://<public-host>/scim/v2/Users?filter=userName%20eq%20%22nobody%22"
```

### Create the provisioning application

1. Entra admin center > **Entra ID** > **Enterprise apps** > **New application**
   > **Create your own application**.
2. Name it, choose **Integrate any other application you don't find in the
   gallery (Non-gallery)**, **Create**.
3. In the new application: **Provisioning** > **New configuration**.
4. **Tenant URL**: `https://<public-host>/scim/v2?aadOptscim062020`
   **Secret token**: the value of `SCIM_BEARER_TOKEN`.
5. **Test connection**, then **Create**.

About `?aadOptscim062020`: it switches Entra to its RFC-compliant PATCH
behaviour (boolean `active` instead of the string `"False"`, member removal as
`members[value eq "..."]`). The service accepts both the old and the new shapes,
so the flag is optional, but the compliant form is the one worth exercising.
Microsoft documents that the flag does not apply to on-demand provisioning.

### Attribute mappings

**Provisioning** > **Attribute mapping**. The defaults work. For reference, this
is what the default mappings send and where it lands:

| Entra attribute | SCIM attribute | Notes |
|---|---|---|
| `userPrincipalName` | `userName` | Matching attribute, precedence 1. Unique, case-insensitive. |
| `Switch([IsSoftDeleted], , "False", "True", "True", "False")` | `active` | Disable arrives as a PATCH. |
| `displayName` | `displayName` | |
| `jobTitle` | `title` | |
| `mail` | `emails[type eq "work"].value` | |
| `preferredLanguage` | `preferredLanguage` | |
| `givenName` | `name.givenName` | |
| `surname` | `name.familyName` | |
| `Join(" ", [givenName], [surname])` | `name.formatted` | |
| `physicalDeliveryOfficeName`, `streetAddress`, `city`, `state`, `postalCode`, `country` | `addresses[type eq "work"].*` | |
| `telephoneNumber`, `mobile`, `facsimileTelephoneNumber` | `phoneNumbers[type eq "work" / "mobile" / "fax"].value` | |
| `mailNickname` | `externalId` | I would change the source to `objectId`; see below. |
| `employeeId` | `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber` | |
| `department` | `urn:...:enterprise:2.0:User:department` | |
| `manager` | `urn:...:enterprise:2.0:User:manager` | Entra sends the manager's ID as a bare string. |

Groups: `displayName` > `displayName` (matching attribute), `objectId` >
`externalId`, `members` > `members`.

One change I recommend: map `externalId` from `objectId` instead of
`mailNickname`. `mailNickname` can change and is not guaranteed unique;
`objectId` is neither. `GET /Users?filter=externalId eq "..."` is supported for
either.

Group names must be unique in the target for Entra's matching to work. The
service enforces that, case-insensitively, and answers `409` on a duplicate.

### Provision

1. **Users and groups** > **Add user/group**: assign one test user and one
   group with a couple of members. (Group assignment needs Entra ID P1.)
2. **Provisioning** > **Provision on demand**: pick the test user and run it.
   The result page shows each step (import, match, action) and the request that
   was sent.
3. Check the service:

   ```sh
   curl -s -H "Authorization: Bearer $SCIM_BEARER_TOKEN" \
     "https://<public-host>/scim/v2/Users?filter=userName%20eq%20%22<upn>%22"
   ```

4. **Provisioning** > **Start provisioning**. The first cycle processes
   everything assigned; later cycles run roughly every 40 minutes.
5. Then exercise the lifecycle and watch **Provisioning logs**:
   - change the user's job title: expect `PATCH /Users/{id}`
   - block sign-in for the user: expect `PATCH` setting `active` to false
   - add and remove a group member: expect `PATCH /Groups/{id}`, answered `204`
   - remove the user's assignment: expect `active` false; delete the user from
     the tenant: expect `DELETE /Users/{id}` after the soft-delete period

The service's access log shows each of these requests with its status and
duration, and the `X-Request-Id` it answered with.

## Part 4: the SCIM validator

Microsoft publishes a validator that runs a fixed set of SCIM requests against
an endpoint, independent of any tenant: <https://scimvalidator.microsoft.com/>.

1. Open the validator, choose **Use default attributes**.
2. **Endpoint URL**: `https://<public-host>/scim/v2`
   **Token**: the value of `SCIM_BEARER_TOKEN`.
3. Tick **Enable Group Tests**. Leave the soft-delete tests off: the service
   implements deactivation through `active`, which the validator documents as
   not covered by its soft-delete tests.
4. Choose `userName` as the joining property for users and `displayName` for
   groups when asked.
5. **Test Schema**.
6. Save the result page (each test shows the request and response) and put the
   pass/fail counts in the README.

Known behaviours to expect, from Microsoft's notes on the tool: it generates
random values, including for `timezone`; and tests that remove a required
attribute are expected to fail on a server that validates required attributes,
which this one does.

The alternative entry point **Upload Microsoft Entra Schema** takes the schema
exported from the provisioning configuration (**Provisioning** > **Attribute
mapping** > **Show advanced options** > **Review your schema here** >
**Download**) and tests exactly the attributes your mappings use.

## What a real run has to confirm

These are the things I could only check against documentation and my own
replays of the documented requests:

1. Discovery, sign-in and sign-out against the tenant, including that the
   `post_logout_redirect_uri` is accepted.
2. That a v2.0 access token from the client credentials grant passes the
   verifier: `iss` equal to the discovery issuer, `aud` equal to the client ID,
   `roles` containing `directory.read`.
3. That the JWKS cache picks up Entra's signing keys and survives one of its
   scheduled key rollovers without a restart.
4. **Test connection**, on-demand provisioning and a full provisioning cycle,
   with and without `?aadOptscim062020`.
5. The exact PATCH bodies for manager changes, multi-valued attribute updates
   and group membership, compared with the cases in
   `internal/scim/patch_test.go`.
6. The SCIM validator's pass count.
7. Provisioning throughput. Entra throttles and batches on its side, so the
   bulk figure in `bench/RESULTS.md`, measured with a local load generator, says
   what the service can absorb, not how fast Entra will send.

References:

- [Develop and plan provisioning for a SCIM endpoint](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups)
- [Known issues and resolutions with SCIM 2.0 protocol compliance](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/application-provisioning-config-problem-scim-compatibility)
- [Validate a SCIM endpoint](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/scim-validator-tutorial)
- [Access token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference)
