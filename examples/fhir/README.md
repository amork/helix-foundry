# FHIR connector: example configuration and setup

The `fhir` connector reads a FHIR R4 server (Epic, Oracle Health, Azure Health
Data Services, HAPI…) into Foundry tables, one table per resource type. This
folder holds example settings and the steps to connect Epic.

- [`epic.settings.json`](epic.settings.json): Epic, SMART Backend Services,
  read by bulk export, twelve common resources.
- [`open-server.settings.json`](open-server.settings.json): a public test
  server that needs no credential.

The settings are what the connector stores; the connection form's fields
match them one for one. The private key (or a bearer token) is the
connector's secret, entered separately, write-only, and never part of the
settings.

> **Protected health information.** Connecting a real Epic instance brings
> patient records into Foundry, its loads and the workspace's AI provider.
> Do that only where your organisation's agreements and controls allow it. Test
> with synthetic data (Epic's sandbox, the servers below).

## What it reads

| Setting | Meaning |
| --- | --- |
| `base_url` | The server's FHIR root, `https`. Epic: the instance's `…/api/FHIR/R4`. |
| `auth` | `smart` (SMART Backend Services, the default), `bearer` (a pasted token) or `none` (an open server). |
| `client_id`, `key_id`, `algorithm`, `scope` | SMART only. `algorithm` is `RS384` (RSA key) or `ES384` (P-384 key); `scope` defaults to `system/*.read`. |
| `token_url` | Optional. Empty finds it in the server's `/.well-known/smart-configuration`. |
| `group_id` | Reads each table by Bulk Data: an asynchronous `$export` of this Group. Empty reads by search. |
| `resource_types` | The tables, by FHIR name. Empty is the twelve in the example. |
| `history_start` | `YYYY-MM-DD` or `all`. Empty is two years before the connection was made. |

How it reads:

- **Every sync reads each chosen type in full** (within the history window),
  and at most once a day. There is no incremental read yet, and nothing is
  fetched at question time: Foundry reads tables, not the live server.
- **`history_start` filters on when a resource was last updated**
  (`meta.lastUpdated`), not on its clinical date, so an old encounter that was
  edited yesterday is read. It applies to event types (Encounter, Observation,
  Condition…). `Patient`, `Practitioner`, `PractitionerRole`, `Organization`,
  `Location` and `Coverage` are always read whole, since events refer to them.
- **With `group_id`** the patients are the Group's members, so whoever
  maintains the Group controls scope. The export is one per table.
- **Without it** each table is a search followed over the server's pages. Epic
  and some other servers refuse searches that name no patient (Observation,
  Encounter…); the sync then fails saying so and to set a Group ID.
- A table holds at most 2,000,000 rows (a Foundry-wide limit). Observation is
  the likely one to reach it: shorten `history_start` or leave it out.
- The credential is sent only to the server's own host. A next link or a
  status address on another host is refused, and an export file on another
  host (a storage URL) is fetched without it.

Each table has the columns `id` (the key), `last_updated`, `patient_id` and
`resource`, the whole resource as JSON text, so nothing the server sent is
lost to flattening. "Visit" in FHIR is `Encounter`.

## Connect Epic

Epic's portal changes; check [fhir.epic.com](https://fhir.epic.com) for the
current screens.

1. **Make a key pair.** Epic needs the public key; Foundry keeps the private
   one.

   ```sh
   openssl genrsa -out private.pem 2048
   openssl req -new -x509 -key private.pem -out publickey509.pem \
     -subj "/CN=helix-foundry" -days 365
   base64 -i publickey509.pem > publickey509.base64
   ```

   Paste `private.pem` into the connection as its private key. Never share it.
2. **Register a Backend Systems app** at fhir.epic.com › Build Apps. Upload
   the public key (or serve a JWKS from a URL Epic can reach), choose the FHIR
   R4 APIs the resources above need, and note the **client ID**. The JWT's
   `kid` is whatever key ID you registered (`key_id`).
3. **A Group for bulk export.** Epic serves whole populations through Bulk
   FHIR on a Group that the organisation's Epic administrators create and
   scope. Ask them for its ID (`group_id`) and to enable the Bulk Data API for
   your app.
4. **Production** is the organisation's own instance: its administrators
   activate your app there, which gives a client ID of its own and the
   instance's base URL. Allow Helix's outbound addresses at their gateway if
   they restrict by IP.
5. **Fill in the connection** from `epic.settings.json`: the base URL, client
   ID, key ID, Group ID and the resources you want, then Test. The test proves
   the sign-in, reads the server's capability statement and marks any
   resource type the server doesn't offer as unavailable.

## Test without Epic

These hold synthetic patients only. Never put real patient data on a public
server.

- **SMART Bulk Data test server** (`bulk-data.smarthealthit.org`): implements
  `$export` and backend-services sign-in. The closest match for the bulk path.
- **SMART sandbox** (`r4.smarthealthit.org`) and **HAPI's public server**
  (`hapi.fhir.org/baseR4`): open, no sign-in, read by search
  (`open-server.settings.json`). Shared and occasionally wiped.
- **Your own HAPI FHIR server** with Synthea data loaded, behind https (the
  connector takes https addresses only).
- **Epic's sandbox**, with its synthetic patients, for the real sign-in flow.
