# Firestore Security Specification (Phase 0 TDD)

## 1. Data Invariants
- Every `/users/{userId}` document must have `uid == request.auth.uid` matching `{userId}` on creation.
- On user registration, `role` MUST be `'user'` and `status` MUST be `'active'`. Users can NEVER self-assign `'admin'`.
- `uid`, `createdAt`, `role`, `status`, and `email` are immutable for standard users during updates; only `name` and `updatedAt` may be modified by the owner.
- `createdAt` and `updatedAt` MUST equal `request.time` on creation, and `updatedAt` MUST equal `request.time` on updates.
- `/admins/{adminId}` is strictly read-only for clients (`allow write: if false`).
- No blanket reads (`allow read: if isSignedIn()`): `/users/{userId}` `get` is restricted to `isOwner(userId) || isAdmin()`, and `list` requires `isAdmin() || resource.data.uid == request.auth.uid`.

## 2. Adversarial Payloads ("Dirty Dozen")
1. Unauthenticated create on `/users/u1` -> `PERMISSION_DENIED`
2. Cross-user create on `/users/victimUid` with `request.auth.uid == 'attacker'` -> `PERMISSION_DENIED`
3. Privilege escalation on create (`role: 'admin'`) -> `PERMISSION_DENIED`
4. Suspended status bypass on create (`status: 'suspended'`) -> `PERMISSION_DENIED`
5. Shadow field injection on create (`isVerified: true`) -> `PERMISSION_DENIED`
6. Forged timestamp on create (`createdAt: '2020-01-01'`) -> `PERMISSION_DENIED`
7. Oversized ID injection (`/users/<200 chars>`) -> `PERMISSION_DENIED`
8. Non-owner read (`get /users/otherUser`) -> `PERMISSION_DENIED`
9. Blanket list query (`list /users` without `uid == auth.uid`) -> `PERMISSION_DENIED`
10. Role mutation on update (`{ role: 'admin', updatedAt: request.time }`) -> `PERMISSION_DENIED`
11. Unverified admin email spoof (`email: 'zevnora.digitalx@gmail.com', email_verified: false`) -> `PERMISSION_DENIED`
12. Client write to `/admins/{uid}` -> `PERMISSION_DENIED`
