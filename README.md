# @engine9/core-agent-credentials

OAuth 2.1 credentials for AI agents (MCP clients such as Claude, ChatGPT, and
Cursor) on an engine9 core deployment.

A person connects an agent to your Domain. They sign in through Delegate, see
which agent is asking and what it wants, and approve it. The agent gets a
short-lived access token bound to your MCP endpoint, plus a refresh token.

This library answers **who is acting, through which agent, for which
resource, with which approved scopes**. It never decides what they may do.
Your host does that on every request, the same way it does for a person's
own session. Delegate already works this way for people: it says who someone
is and never mints roles.

## How a connection works

1. The agent calls your MCP endpoint without a token. Your host answers with
   `authenticate(...).response`: a 401 whose `WWW-Authenticate` names
   `/.well-known/oauth-protected-resource/mcp` (RFC 9728).
2. The agent reads that document, then `/.well-known/oauth-authorization-server`
   (RFC 8414). Both are served by this library on your Domain.
3. The agent opens `/oauth/authorize` with PKCE S256 and `resource` (RFC 8707).
   The library identifies the agent:
   - its Client ID Metadata Document, preferred in MCP 2026-07-28;
   - a trusted agent you list in configuration;
   - or Dynamic Client Registration, if you turn it on.

   The `redirect_uri` must exactly match one the agent registered. If it
   doesn't, the person sees an error page and is never redirected.
4. The person goes to Delegate as an ordinary request from your Domain
   (`response_mode=query`, `min_level` 3 by default, your `brand_*`).
   Delegate needs nothing new for this.
5. The library verifies the Identity Token and shows a consent screen:
   - It names the agent by what can be verified. For a metadata document,
     that is the host that served it.
   - It lists the scopes in your words. The person can untick any of them.
   - It shows who is signed in, with **Use a different email or account**
     (Delegate's share screen, `prompt=select`).

   The approval becomes a **Connection**, remembered for that person, agent,
   and resource.
6. The agent exchanges the code for an **Agent Credential**: an access token
   (`e9agent_…`, 1 hour) and a refresh token (`e9agentrefresh_…`, rotated on
   every use).
7. Each MCP request calls `authenticate`. You get the person's Identity
   Token claims and the approved scopes, and you decide.

### Phones, several tabs, and other browsers

Each attempt is bound to the browser that started it (the `e9_agent_flow` cookie, which holds up to five
attempts, so tapping Connect twice does not break the first tab). If Delegate's sign-in comes back to a
different browser (common on phones, when a link opens in another app), the person is not turned away and the
flow is not finished as it is: they see **Continue in this browser?**, and continuing starts a new attempt
bound to that browser, signs in again and always shows the consent screen with a warning. That is no more than
anyone could do by sending them the agent's authorize link. An attempt that took longer than 15 minutes says
it expired.

The consent screen is skipped next time, unless one of these happens:

- the agent asks for scopes the person has not approved;
- the agent uses a redirect URI the Connection has not seen;
- the Connection was revoked or reached its maximum age.

Redirect URIs must match exactly, so a remembered approval can only ever
send codes to that agent's own callback.

## Quick start (Cloudflare Worker)

```js
import { createAgentCredentials, d1Executor, sqlStore } from '@engine9/core-agent-credentials';

// One instance per isolate, so metadata documents and Delegate's keys stay cached.
let agents;
function agentsFor(env) {
  return (agents ??= createAgentCredentials({
    issuer: 'https://www.example.com',
    resources: ['https://www.example.com/mcp'],
    secret: env.AGENT_CREDENTIALS_SECRET, // npx e9core setup-keys writes it; never type one
    store: sqlStore(d1Executor(env.DB)),
    scopes: {
      'people:read': 'See people and their history',
      'people:write': 'Add and change people',
    },
  }));
}

export default {
  async fetch(request, env) {
    const agents = agentsFor(env);
    const handled = await agents.handle(request);
    if (handled) return handled;

    if (new URL(request.url).pathname === '/mcp') {
      const auth = await agents.authenticate(request);
      if (!auth.ok) return auth.response; // or try an API key when auth.error === 'other_credential'
      const { identity, scopes } = auth.credential;
      // Your decision: map identity.sub (Domain UNID) to a person, read their
      // roles now, and intersect with `scopes`.
      return handleMcp(request, { identity, scopes });
    }
    return env.ASSETS.fetch(request);
  },
};
```

Create the tables once:

```js
import { agentCredentialTablesSql } from '@engine9/core-agent-credentials';
console.log(agentCredentialTablesSql('sqlite').join(';\n') + ';');
// then: npx wrangler d1 execute <database> --file tables.sql
```

## Quick start (Express)

```js
import express from 'express';
import { createAgentCredentials, sqlStore } from '@engine9/core-agent-credentials';
import { authenticateNode, nodeHandler } from '@engine9/core-agent-credentials/node';

const agents = createAgentCredentials({ /* as above, store: sqlStore(yourExecutor) */ });
const app = express();
app.use(nodeHandler(agents)); // mount before routes that would claim /oauth/*

app.post('/mcp', async (req, res) => {
  const auth = await authenticateNode(agents, req);
  if (!auth.ok) {
    res.status(auth.response.status);
    auth.response.headers.forEach((v, k) => res.setHeader(k, v));
    return res.end(await auth.response.text());
  }
  // auth.credential.identity, auth.credential.scopes
});
```

`nodeHandler` builds request URLs from `issuer`, never from the `Host`
header. It also accepts a body that `express.urlencoded()` or `express.json()`
already parsed.

## What your host decides

| Question | Where it is answered |
| --- | --- |
| Who is this person? | `credential.identity.sub` (Domain UNID), plus `fields` they shared. Map it to your person the way you map an Identity Token. |
| What may they do now? | Your roles (core: `person_segment`), read on the request. Intersect with `credential.scopes`. |
| Is their sign-in recent enough? | `credential.identity.level`, `identity.auth.auth_time`, and `credential.connectedAt`. A Connection lasts up to 90 days by default. Refuse admin work on an old sign-in if your policy says so. |
| Which scope does each tool need? | Your MCP server. Answer `insufficientScope([...])` when one is missing. |
| Can they see and end their Connections? | Build a page on `listConnections(sub)` and `revokeConnection(id, { sub })`. |
| Who is allowed to register? | Rate-limit `/oauth/authorize` and `/oauth/register` at your edge. |

Removing someone's role takes effect on the agent's next request, because
you read roles on the request. Revoking a Connection ends every token issued
for it at once.

## Options

| Option | Default | Notes |
| --- | --- | --- |
| `issuer` | required | Your origin, no path. Also the Delegate Domain (`host` or `host:port`). |
| `resources` | required | The URLs tokens may be bound to. |
| `secret` | required | 32 random bytes as 64 hex characters. `npx e9core setup-keys` writes `AGENT_CREDENTIALS_SECRET` (and `--remote` stores a separate one per Cloudflare environment); on your own servers use `openssl rand -hex 32`. Anything else throws: a phrase can be guessed offline from any access token. Pass `[new, old]` to rotate: the first signs, all verify. |
| `store` | required | `sqlStore(executor)` or `memoryStore()` (tests). |
| `scopes` | required | Every scope an agent may hold, in plain words. Do not list `admin` unless you mean it. |
| `defaultScopes` | all scopes | Used when the agent asks for none. |
| `delegate` | | `url`, `minLevel` (3), `fields` (`['email']`), `optionalFields`, `loginLevel`, `loginProviders`, `brand`. |
| `registration` | | `trustedAgents` (agents you vouch for), `metadataDocuments` (true), `dynamic` (false). |
| `basePath` | `/oauth` | |
| `accessTokenTtlSeconds` | 3600 | |
| `refreshTokenTtlSeconds` | 30 days | Never past the Connection's end. |
| `connectionMaxAgeSeconds` | 90 days | Signing in again restarts it. |
| `onEvent` | | `connection.created`, `connection.updated`, `connection.revoked`, for your audit log. |
| `authorizationDetails` | none | RFC 9396 detail types, `{ [type]: { check, revoke? } }`. Turns on [token exchange](#token-exchange-time-boxed-access-a-person-approved). |

## Endpoints

| Method | Path | |
| --- | --- | --- |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 |
| GET | `/.well-known/oauth-protected-resource/<path>` | RFC 9728, for each resource on the issuer origin. For a resource elsewhere, serve `protectedResourceMetadata(resource)` there yourself. |
| GET | `/oauth/authorize` | Authorization code + PKCE S256 |
| GET | `/oauth/callback` | Delegate returns here |
| GET | `/oauth/resume` | "Continue in this browser": restarts an attempt that came back to another browser |
| POST | `/oauth/consent` | The consent screen posts here |
| POST | `/oauth/token` | `authorization_code`, `refresh_token`, and token exchange (RFC 8693) when `authorizationDetails` is set |
| POST | `/oauth/revoke` | RFC 7009. Ends the Connection; for a token from an exchange, ends only the approval it carries. |
| POST | `/oauth/register` | RFC 7591, only with `registration.dynamic` |

There is no OpenID Connect discovery and no `id_token`.

## Agent registration

- **Client ID Metadata Documents** (on by default). The `client_id` is an
  https URL serving JSON with the same `client_id` and its `redirect_uris`.
  The document is fetched with a 5-second timeout and a 10 KB limit, cached
  for 10 minutes. Local hosts and IP addresses are refused. On Node, also
  block private networks at your egress if agents could point at them.
- **Trusted agents**: `registration.trustedAgents`, for your own apps or ones
  you have checked. Each has a fixed `client_id`, a `client_name` shown as you
  wrote it with no warning, and its `redirect_uris`. The person still
  approves it on the consent screen. (`registration.clients` is the old name
  and still works.)
- **Dynamic Client Registration** (off by default; deprecated in MCP
  2026-07-28). Turn it on for agents that still need it. Anyone can register,
  so the consent screen says the app is unverified and shows where its
  access will go.

Only public clients are supported (`token_endpoint_auth_method: none`).
Loopback redirects may use any port (RFC 8252).

## Tokens

- **Access token**: `e9agent_<payload>.<HMAC-SHA256>`. The payload carries
  the Connection id, agent, resource, scopes, the Identity Token claims, and
  `exp`. `authenticate` checks the signature, `exp`, and the resource, then
  reads the Connection, so a revoked Connection stops working immediately.
- **Refresh token**: 32 random bytes. Only its SHA-256 is stored. Each use
  issues a new one. Presenting a used one ends the Connection (OAuth 2.1
  §4.3.1), because two parties hold it.

- **Exchanged access token**: the same format, bound to the resource it was
  exchanged for, with `authorization_details` in the payload. No refresh
  token.

Grep your repositories and logs for `e9agent_` the way you grep for `e9key_`.

## Token exchange: time-boxed access a person approved

Sometimes an Agent needs something narrower and shorter than its Connection,
that a person approved in your host for a while: reveal two secrets for 30
minutes while it debugs, say. The standard shape is OAuth 2.0 Token Exchange
(RFC 8693) carrying Rich Authorization Requests `authorization_details`
(RFC 9396). This library carries the details; your host approves them.

1. Your host records the approval its own way (a request page, a person who
   clicks Approve) and names a detail type for it:

   ```js
   createAgentCredentials({
     // …
     resources: ['https://www.example.com/mcp', 'https://www.example.com/v1'],
     authorizationDetails: {
       access_window: {
         // Until when (Unix seconds) the approval stands for this person and Agent, or null.
         check: async (detail, credential) => windows.until(detail.window, credential.identity.sub, credential.clientId),
         revoke: async (detail) => windows.end(detail.window), // optional: the Agent revoked the token
       },
     },
   });
   ```

2. The Agent (or your host, holding the Agent's access token from an MCP
   request) exchanges its Agent Credential:

   ```
   POST /oauth/token
   grant_type=urn:ietf:params:oauth:grant-type:token-exchange
   &subject_token=e9agent_…&subject_token_type=urn:ietf:params:oauth:token-type:access_token
   &resource=https://www.example.com/v1
   &authorization_details=[{"type":"access_window","window":"7f3c…"}]
   ```

   or, in your host, `agents.exchangeToken({ subjectToken, resource, authorizationDetails })`.

3. It gets `{ access_token, issued_token_type, token_type: "Bearer", expires_in, scope, authorization_details }`.
   `authenticate(request, resource)` returns `credential.authorizationDetails`; allow what they describe.

The rules:

- `check` runs on the exchange **and on every `authenticate`**, so ending the
  approval in your host ends the token at once. Revoking the Connection does too.
- A token never lasts past `accessTokenTtlSeconds`, the Connection, or the
  approval, and has no refresh token. Exchange again for another.
- Never more scopes than the subject token. Only a resource in `resources`.
- Only an Agent Credential is exchanged; a token from an exchange cannot be
  exchanged again. No `actor_token`, and only access tokens are issued.
- At most 10 details and 2 KB, with a `type` you named. The rest of each
  detail is yours to check.
- Revoking an exchanged token (RFC 7009) calls `revoke` and leaves the
  Connection alone.

## Storage

`sqlStore` needs two calls, `all(sql, params)` and `run(sql, params) →
{ changes }`, with `?` placeholders. `d1Executor(env.DB)` wraps D1. Wrap
SQLite, MySQL, or a core `SQLWorker` the same way.

Tables: `agent_pending`, `agent_connection`, `agent_refresh`,
`agent_client`. Times are unix seconds. Call `prune()` on a schedule to
delete expired rows.

## Connecting Claude

Claude adds an MCP server as a **custom connector**, and works with this library as it is:

1. claude.ai → **Customize → Connectors → + Add → Add custom connector** (on some plans: Add → Custom → Web).
   It is not under Settings; Settings' "Allowed sites" list is for Claude in Chrome. Works from a phone browser.
2. Name it and give the resource URL, e.g. `https://www.example.com/mcp`.
3. **Authentication:** "Sign in when needed". **OAuth client:** "Use Claude's published identity
   (Recommended)": a Client ID Metadata Document, accepted by default. "Register automatically" needs
   `registration.dynamic: true`.
4. **Connect**, sign in with Delegate, approve on the consent screen. In a chat, turn it on under
   **+ → Connectors**. Claude connects from Anthropic's cloud, so the URL must be public.

What hosts get wrong (found wiring Folio, folio.engine9.ai):

- **The email is `credential.identity.fields.email`**, not `identity.email`. `authenticate()` returns the
  Identity Token claims as `{ sub, level, fields }`. Reading the wrong key refuses every agent.
- **Claude asks for no scope**, so it gets `defaultScopes` (default: every scope). Set it deliberately; each
  default is still a checkbox the person can untick.
- **A new scope needs a reconnect.** Refreshing a token never widens it. People must Disconnect and Connect
  again; the consent screen marks the new scope.
- **Codes live 60 seconds.** Fine for Claude; a client that needs a person to copy a code by hand will miss it.
- **Smoke test each deploy:** `GET /.well-known/oauth-protected-resource/mcp`,
  `GET /.well-known/oauth-authorization-server` (check `scopes_supported`, and `registration_endpoint` if
  dynamic registration is on), and `POST /mcp` without a token must answer 401.

## License

MIT. See [LICENSE](LICENSE).
