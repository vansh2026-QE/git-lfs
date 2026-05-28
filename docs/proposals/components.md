# Project Component Inventory

Tracks every distinct component the custom LFS + GitLab project requires, with current status, scope, and dependencies. Grouping follows the architecture settled in design discussions.

## Status legend

- **Done** - implemented and functional
- **Pending** - designed, not implemented
- **Not started** - design not yet finalized
- **Deferred** - explicitly punted past v1

## 1. Client-side enforcement (git-lfs binary)


| Component                  | Status | Notes                                                           |
| -------------------------- | ------ | --------------------------------------------------------------- |
| 1.1 Write auth enforcement | Done   | Client respects 403 on `batch upload`.                          |
| 1.2 Read auth enforcement  | Done   | Client respects 403 on `batch download`; pointer left in place. |


## 2. Custom LFS server

Replaces the fixture in `t/cmd/lfstest-gitserver.go` with a production service.


| Component                          | Status      | Notes                                                                                 |
| ---------------------------------- | ----------- | ------------------------------------------------------------------------------------- |
| 2.1 LFS protocol handlers (PEP)    | Pending     | Batch API endpoints, transfer, verify. Translates HTTP to PDP calls.                  |
| 2.2 Policy Decision Point (PDP)    | Pending     | Pure `Decide(policy, request) -> decision`. Design settled.                           |
| 2.3 Path matcher (segment trie)    | Pending     | Per-(principal, repo, action). Non-overlapping subtree grants. O(d).                  |
| 2.4 Principal model                | Pending     | Users, groups, service accounts unified under `user:` / `group:` / `service:` prefix. |
| 2.5 Policy loader & on-disk format | Not started | JSON/YAML schema; loader builds tries eagerly at startup; non-overlap normalization.  |


## 3. Diff / review tooling


| Component        | Status  | Notes                                                                                                                                                                                                                                                                       |
| ---------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 3.1 Webhook bot  | Pending | Receives GitLab MR events. Posts a single sentinel-marked MR comment on first event; PATCHes that same comment on subsequent events. No diff generation here.                                                                                                               |
| 3.2 Diff Service | Pending | Web app reviewer lands on. GitLab OAuth for identity. ACL filters the file list before any blob is fetched; unauthorized paths render only the pointer-text change. Diffs generated lazily on demand, never pre-generated. Text diff + syntax highlighting (v1: code only). |
| 3.3 Diff cache   | Pending | Keyed by `(old_oid, new_oid)`. Content-addressed, safe forever.                                                                                                                                                                                                             |


## 4. Object store


| Component                | Status  | Notes                                                                                                         |
| ------------------------ | ------- | ------------------------------------------------------------------------------------------------------------- |
| 4.1 Blob storage backend | Pending | S3-compatible (MinIO / cloud S3). LFS server mints pre-signed URLs so blobs proxy through the server process. |


## 5. Identity layer


| Component                         | Status  | Notes                                                                                                    |
| --------------------------------- | ------- | -------------------------------------------------------------------------------------------------------- |
| 5.1 LFS server authentication     | Pending | How the server identifies the requester. Currently HTTP Basic in fixture; production likely token-based. |
| 5.2 GitLab OAuth (Diff Service)   | Pending | Diff Service registered as a GitLab OAuth app; reviewer's GitLab identity drives Subject for PDP.        |
| 5.3 Service principal credentials | Pending | `service:diff-renderer` principal with broad read; used by Diff Service after per-user auth check.       |


## 6. Write-side path ACL


| Component                                       | Status  | Notes                                                                                                         |
| ----------------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------- |
| 6.1 Git pre-receive hook (or batch-upload gate) | Pending | Enforces "only X may push to path Y" at push time. Distinct from read-side ACL the LFS batch protocol covers. |


## 7. Deferred (post-v1)


| Component                   | Status   | Notes                                                                                                                                                                                                 |
| --------------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 7.1 Browser extension       | Deferred | Inline GitLab UI augmentation. Optional polish over the link-out flow.                                                                                                                                |
| 7.2 MR-level visibility ACL | Deferred | Stronger than GitLab project membership. Hide MRs based on touched paths. v1 accepts the side channel: pointer-text, file paths in diff headers, and MR existence are visible to all project members. |
| 7.3 Locks API               | Deferred | `git lfs lock` / `unlock`. Decide based on team workflow (binary-heavy vs code-heavy).                                                                                                                |
| 7.4 Audit logging           | Deferred | Structured log of every PDP decision. Required eventually for security review.                                                                                                                        |
| 7.5 Encryption at rest      | Deferred | Envelope encryption with KMS-managed master key, per-blob data keys, audited decrypt calls. POC uses bucket-level encryption; full envelope scheme is a follow-up for compliance review.              |


## Dependency graph

```mermaid
flowchart TD
    Client["Client-side enforcement (DONE)"]
    Server["Custom LFS Server (PEP + PDP + Trie + Loader)"]
    Store["Object Store"]
    Identity["Identity Layer"]
    Bot["Webhook Bot"]
    DiffService["Diff Service"]
    OAuth["GitLab OAuth"]
    Hooks["Pre-receive Hooks"]

    Client --> Server
    Server --> Store
    Server --> Identity
    Bot --> DiffService
    DiffService --> Server
    DiffService --> OAuth
    DiffService --> Identity
    Hooks --> Server
```



## Suggested implementation order

1. PDP + Trie + Principal model, in isolation, with table-driven tests (no I/O, no HTTP).
2. Policy loader + on-disk format.
3. PEP wired to PDP; LFS protocol handlers.
4. Object store integration with pre-signed URLs.
5. Identity layer (token verification on the LFS server).
6. Diff Service (OAuth + per-path PDP check + render).
7. Webhook bot (link comment).
8. Write-side ACL hooks.
9. Tackle deferred items as priorities emerge.

