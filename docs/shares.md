# Shares: protocol

What this service (`deskconn/share/`), the desk daemon and CLI, the router config and the share site
(`deskconn-web`'s `share/`) agree on.

## Two kinds of share

| | Public | Named users |
|---|---|---|
| Link | `https://share.deskconn.com/#<token>` | `https://share.deskconn.com/s/<share_id>` |
| Works for | anyone who has it | only the named users, logged in |
| Login | token from the link (ticket), no account | the user's own Deskconn login |
| Keys from | the link's secret | the user's and the machine's login keys |
| Service stores | `auth_token_hash` | the users' emails |

Nobody is emailed: the sharer passes the link on (`desk share` prints it; the web app shows it).
A `#<token>` link is public; a `/s/<share_id>` link asks the user to log in.

`share_id`: 16 random bytes, chosen by the sharing client. The service and RPCs use it as
base64url without padding (22 characters).

## Public shares: token authentication from the link

The link carries one opaque token, `token = base64url(share_id bytes || secret)` without padding
(64 characters), so neither part is visible on its own. It is in the fragment, which browsers
never send to a server, so it stays out of server logs too. The page splits it back into the
16-byte share id and the 32-byte secret.

`secret`: 32 random bytes. Nothing but the sharer's machine and the link's holders ever has it.
Derived with xconn-crypto's `derive_key` (HKDF-SHA256, no salt, 32 bytes):

| Name | `info` | Use |
|---|---|---|
| `auth_token` | `deskconn-share-auth` | `ticket = base64url(auth_token)` without padding: the ticket login. The service stores `auth_token_hash = hex(sha256(utf8(ticket)))`. |
| `content_key` | `deskconn-share-content` | Mixed into the stream key exchange. |

**Stream keys:** the existing X25519 exchange (`internal/common/encryption.go`), with
`content_key` appended to the shared secret: `derive_key(X25519(...) || content_key, label)`,
labels `frontendToBackend` and `backendToFrontend` as today. Only holders of the link can
complete it, so a router in the middle can't read or alter the content.

## Named recipients: keys from the logins

No secret in the link: it is useless to anyone but the named users, however it travels. Both
ends sign their ephemeral X25519 key with their Deskconn CryptoSign (Ed25519) key:

1. The recipient logs in, calls `share.info`, and gets `machine_public_key`.
2. In `share.open`'s first message it sends its ephemeral `public_key`, the `client_key` it is
   logged in with (hex), and
   `client_signature = Ed25519(login key, "deskconn-share-client" || share_id || public_key)`.
3. The daemon verifies the signature, then passes `client_key` to `share.authorize`, which
   refuses it, without counting the download, unless it's one of the recipient's registered keys,
   and returns them (`recipient_keys`); the daemon checks again that `client_key` is one of them.
4. The daemon answers with its `public_key` and
   `signature = Ed25519(machine key, "deskconn-share-server" || share_id || client public_key || server public_key)`.
5. The recipient verifies it with `machine_public_key`.
6. Stream keys: `derive_key(X25519(...), label)`, labels as today.

`share_id` is its UTF-8 bytes; the public keys are the raw 32 bytes.

## Test vectors

Pinned in `tests/test_share_keys.py`; the Go daemon and the WASM engine must match them.

| Input | Value |
|---|---|
| `share_id` | bytes `a0 a1 … af`, as `oKGio6SlpqeoqaqrrK2urw` |
| `secret` | bytes `00 01 … 1f` |
| `token` | `oKGio6SlpqeoqaqrrK2urwABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f` |
| `ticket` | `cpgYcwIQ-_HowGvRJhaOkuWyG8YL1JL07WCGAdYgqC0` |
| `auth_token_hash` | `f015fdcfef4983f51ab7b23e460a78e5966854cb60a73ac5929794fe75f766e9` |
| `content_key` | `eb884a7bcf4110ef71d3d22189938cc71cdc037184af105b2cb1fdf4c100e9c1` |
| with X25519 result = 32 × `11`: `frontendToBackend` | `29f49eef44055eedcad5a23a2407d57a157bf81443e8f4f39a46b775d8266eab` |
| `backendToFrontend` | `15af2630fb12c0bb4319723a1bb2bcd93d9449e8fc8c0d00ff1b938613d34c50` |

## Roles

| Who | `com.deskconn` | The machine's realm | Daemon's `recipient` |
|---|---|---|---|
| Public link holder | anonymous (`xconnio:deskconn:app:cli`), may call `share.info` with the link's ticket; works for a revoked share, so the page can say so | ticket login, `authid = share_id` → `share:guest`, not for a revoked share | `share_id` |
| Named user | their login → `user:cryptosign`; the share site's key → `user:share`, may call `share.received`, `share.info`, and rotate or delete itself only | `share.info`'s `guest_authid` (`<share_id>.<first 32 hex of sha256(email)>`) with its `guest_ticket` (valid 10 minutes) → `share:guest` | their email |

Downloads are direct: the share site joins the machine's realm through the router only to set up a
WebRTC connection to the machine (`com.deskconn.webrtc.offer` and its candidate topics), logs in to
the machine over it the same way (the daemon checks a ticket against the share it serves; a key it
doesn't know gets `share:guest` while it serves a named share, and `share.open` checks it is a
recipient's), and calls `share.open` there. So `share:guest` on a machine realm, through the router,
may only signal; on the machine it may only call `share.open`. No relay: a recipient whose network
blocks direct connections can't download (`no_direct_connection`).

### Signing in to the share site

The share site is its own origin, so it keeps its own login key. It signs in through the web app,
as OAuth's authorization code with PKCE:

1. It makes a key and a random `verifier`, kept in the tab (sessionStorage), and sends the user to
   the web app's `/share/authorize?challenge=base64url(sha256(verifier))&state=…`.
2. The web app, signed in (signing in first if need be), calls `share.signin.authorize(challenge)`
   and sends the code back to the share site's `/signin#code=…&state=…`: always to its configured
   address, never to one from the link, and in the fragment, which no server sees.
3. The share site checks `state` is its tab's and calls `share.signin.redeem(code, verifier,
   public_key)` (anonymous, as `deskconn-cli`). The service checks the verifier and grants the key
   with the role `user:share` (`io.xconn.iam.principal.grant`; a role key in the router's
   `iam.key_roles`). It isn't a full login: the router never admits a role key to a machine's realm,
   and on `com.deskconn` it may only look up shares, so a script on the share site, which shows
   content anyone sent, can't act for the account or on its machines. To open a share it joins the
   machine's realm with `share.info`'s guest ticket.

The key never travels in a link, and a code is used once (a wrong verifier uses it up too) within
two minutes, so a link someone else made, or a code sent to another browser, signs nobody in.

## RPCs (realm `com.deskconn`)

Errors are WAMP errors; `io.xconn.error.*` URIs are in `deskconn/share/uris.py`.

| Procedure | Caller | Arguments | Result |
|---|---|---|---|
| `com.deskconn.share.create` | `user:cryptosign`, the machine's owner or an admin | `id, desktop_authid, content_type, name`; kwargs `size, recipients, auth_token_hash, not_before, not_after, max_downloads` | the share (owner's view) |
| `com.deskconn.share.list` | `user:cryptosign` | | the caller's shares, newest first, one per argument |
| `com.deskconn.share.received` | `user:cryptosign`, `user:share` | | shares naming the caller, not revoked, one per argument |
| `com.deskconn.share.revoke` | `user:cryptosign`, the share's owner | `share_id` | the machine refuses its downloads at `share.authorize` and drops it at its next `share.sync` |
| `com.deskconn.share.info` | anonymous with kwarg `ticket` (a public share), owner, named recipient (`user:cryptosign` or `user:share`) | `share_id` | recipient's view, below |
| `com.deskconn.share.verify` | the router (`iam.resources.ticket`) | `authid, ticket, realm` | `{authid, authrole: "share:guest"}`; on the machine's realm only while the share isn't revoked and its owner may still share |
| `com.deskconn.share.authorize` | the share's machine (forwarded by the router) | `share_id, recipient`, kwarg `client_key` | `{recipient_keys, download, limited}`; counts one download (for a named share, only if `client_key`, the key the downloader signed with, is one of `recipient`'s: over a direct connection the authid is only claimed) (`download`: its number, never handed out again; `limited`: the share has a download limit), or raises why it can't start |
| `com.deskconn.share.release` | the share's machine (forwarded) | `share_id`; kwarg `download` | gives back the download, only while `download` is the latest number; a release moves the number on, so a retried release gives back nothing, never a later download |
| `com.deskconn.share.signin.authorize` | `user:cryptosign`, verified | `challenge` | `{code}`, for the share site to redeem within two minutes |
| `com.deskconn.share.signin.redeem` | `xconnio:deskconn:app:cli` (anonymous) | `code, verifier, public_key` | `{authid, expires_at}`: the key is now the user's share site key; raises `share_sign_in_invalid` |
| `com.deskconn.share.sync` | a machine (forwarded) | | ids of its shares that are neither revoked nor expired (used-up ones stay: a download may be released) |

`share.create`:
- `content_type`: `file`, `folder` or `secret`.
- Exactly one of `recipients` (up to 50 user emails: a share for named users) or
  `auth_token_hash` (a public share).
- Recipients are matched by exact email: accounts' emails may differ only in case. An email
  typed in another case is stored as the account's when exactly one account matches it.
- Times are ISO 8601 with a timezone. `not_before` and `not_after` must be within a year from
  now; `not_after` defaults to 7 days after `not_before`, or after now (cut to that year).
- Recipients are bare addresses (`bob@example.com`, no display name or spaces), kept as typed.
- `max_downloads`: omitted means unlimited, except for secrets, where it means 1. A secret has no
  `size`: its length would give it away.
- Only the machine's owner and admins may share; members get `user_not_authorized`.
- A user may have at most 1000 shares that are neither expired, revoked nor used up (`share_limit`).

Status (`status` in views; `share.authorize` raises the matching error):

| Status | Error | When |
|---|---|---|
| `available` | | |
| `not_yet` | `share_not_yet_available` | before `not_before` |
| `expired` | `share_expired` | from `not_after` |
| `exhausted` | `share_exhausted` | `downloads` reached `max_downloads` |
| `revoked` | `share_revoked` | revoked, or the owner is no longer the machine's owner or an admin |

Recipient's view (`share.info`): `id, status, content_type, name, size, sender_name, sender_email,
realm, machine_public_key, link, not_before, not_after, max_downloads, downloads`, and for a named
share `guest_authid` and `guest_ticket`. `link` and `sender_email` are set for named recipients
only: a public link can be forwarded to anyone. Joining the machine's realm fails with
`io.xconn.error.resource_offline` while its daemon isn't connected.

Expired and revoked shares are deleted 90 days later, when their owner next creates a share.

## Daemon

In `deskconn`: `internal/common/share.go` (the wire contract and
the key vectors, tested), `internal/userd/share.go`, `internal/deskconn/share.go`, and
`desk share` in `cmd/deskconn/share.go`.

**Shares survive restarts.** The daemon keeps its shares in `~/.deskconn/shares.json` (mode
0600, written atomically): share id, content type, resolved path or secret, and for public shares
`auth_token_hash` and `content_key`. It follows this service on its cloud session: on
connecting it calls `share.sync` and drops shares not in the answer, except ones added in the
last 5 minutes (their `share.create` may not have happened yet).

**Making a share** (CLI, web app): call `com.deskconn.admin.share.add` on the machine (owners
and admins only; an encrypted call, as file operations are) with
`{id, content_type?, path | secret, auth_token_hash?, content_key?, not_after?}`; the machine
forgets the share at `not_after`, secret and all, without waiting for a sync. Without a content type, a path is shared
as a file or folder, whichever it is. The machine answers `{content_type, name, size}`. Then call
`share.create` on the service; if the service refuses it, `com.deskconn.admin.share.remove(id)` (only who added a share may remove it). After
no answer (a timeout, a dropped connection) the share is left: the service may have it, and the
machine's next sync drops it if not. Links go to the `share_url` in `share.create`'s answer.

**What may be shared.** The daemon resolves the path, symlinks too, and refuses it unless it
is inside the user's home directory (not the home directory itself) and outside the places keys, tokens and passwords are usually kept: `~/.deskconn`, `~/.ssh`, `~/.gnupg`, `~/.password-store`, keyrings, cloud and cluster credentials (`~/.aws`, `~/.azure`, `~/.kube`, `~/.docker`, `~/.config/gcloud`), git and package registry tokens (`~/.netrc`, `~/.git-credentials`, `~/.config/gh`, `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials*`), coding tools (`~/.claude`, `~/.codex`) and browser profiles (the full list is `deniedPaths` in deskconn's `internal/share/path.go`). It
checks again when serving: a path that no longer resolves to the same place is refused.
A shared folder is all that's reachable: lists and reads only open paths inside it with no
symlink on the way, and listings leave out symlinks, special files and denied paths.

**`com.deskconn.share.open`** (machine realm, `share:guest`) returns a byte stream, as the file
streams do (4-byte big-endian length, then the frame):

1. Downloader → plaintext JSON `{share_id, public_key, client_key?, client_signature?}`
   (bytes as base64). `client_*` only for shares to named users.
2. The daemon checks the share is here and its path still stands, then calls
   `share.authorize(share_id, <caller authid>)` unless this downloader session already did.
3. Daemon → plaintext JSON `{public_key, signature?}`, or `{error, message}` with a WAMP error
   URI (`share_not_found`, `share_expired`, `share_exhausted`, `not_authorized`, …).
4. Everything after is encrypted with the stream keys, as file streams are. Daemon →
   `{content_type, name, size, secret?}`: `secret` is a secret share's secret, and the stream
   ends there. A folder isn't listed here: it's browsed.
5. Files and folders: the downloader sends `{op: "read", rel_path, offset, length}` (rel_path
   ignored for a file), answered `{ok}` or `{ok: false, error}` and then the bytes, as file
   reads are, as many times as it likes. Audio and video previews read the ranges the player
   asks for, so they start at once and seek.
6. Folders only: `{op: "list", rel_path}` lists that one folder, not recursive. It's answered
   `{ok}` (or `{ok: false, error}`), then streamed as the machine reads the folder: batches
   `{entries: [{rel_path, size, mode, is_dir}, …]}` of up to 256, then `{done: true}`, or
   `{done: true, error}` if reading failed partway. A folder of any size is listed without being
   held whole, by either end.
7. `{op: "thumbnails", paths: [rel_path, …]}` (at most 100): `{ok}`, then
   `{rel_path, thumbnail}` (a base64 JPEG, at most 480 px) for each image, video and PDF among
   them as the machine makes it, then `{done: true}`. Others, and paths it refuses, are left out.
   They're made once and kept in the machine's thumbnail cache, the Files app's. Files and
   folders alike; a file share's path is its name. A share with a download limit has none
   (`{ok: false, error}`): they'd show its files for free, any number of times.

Paths start with the shared folder's name (`photos`, `photos/trip/b.jpg`), as file transfers name
them. The machine closes a stream idle for 30 seconds, so the downloader opens one per listing,
thumbnails request or file (or range); they're all one download (below). Folders are browsed live,
as the Files app browses a machine, and each file saved as it streams: nothing is zipped.

**One download = one downloader session.** The first `share.open` of a WAMP session is counted;
further streams of that session (a video player seeking opens one each time, a folder's browser
one per listing and file) are the same download, for up to 4 hours. Listing a folder and getting
thumbnails (part of browsing) don't use the download up; reading any file's bytes does, and
the session may then preview and save as many of the folder's files as it likes for those 4
hours. The 4 hours bound starting a request, not finishing one: a read under way runs on while
the downloader keeps taking bytes. A download that sent nothing (no bytes, no secret) is given back with
`share.release` when its session leaves or its 4 hours are up, not as each stream ends (the
session's next request would be refused as used up before the give-back landed); if the service
can't be reached then, when the machine is next connected. One that sent anything stays counted,
or stopping just short of the end could download a share any number of times.

A read's `{ok}` carries the file's `size` now: an empty read (length 0) asks a folder entry's
size before saving it, since the listing may be out of date.

## Router (`deskconn/deploy/cloud-router/router.yaml`)

- `iam.resources.ticket: com.deskconn.share.verify`: ticket logins to a machine's realm.
- `iam.resources.forward`: `share.authorize`, `share.release` and `share.sync`, which machines call
  in their own realm, reach this service with the machine as caller.
- `share:guest` in a machine's realm may only call `com.deskconn.webrtc.offer` and use its candidate
  topics.
- `user:share` is in `iam.key_roles`, and the service's role may call `principal.grant`.

## Accounts and machines

The service learns of deletions from the router's events:

- `io.xconn.iam.account.on_delete`: deletes the account's shares and takes its email off others'.
- `io.xconn.iam.resource.on_delete`: deletes the machine's shares.

Owners and machines are also checked when a share is used, so a missed event is made up for. A
missed account deletion leaves the email on shares it received: a new account with that email
could open them.
