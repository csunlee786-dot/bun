# Security Specification: Lost & Found Firestore Rules

## 1. Data Invariants
1. Every document in `/lost_items/{itemId}` MUST be owned by an authenticated, email-verified user (`ownerId == request.auth.uid`).
2. `status` MUST initialize as `'보관중'` on creation.
3. `status` can ONLY transition once from `'보관중'` to `'반환 완료'` (terminal state lock).
4. `itemName` (1..100 chars), `category` (1..50 chars), and `foundLocation` (1..120 chars) are required bounded strings.
5. `createdAt` and `updatedAt` MUST match `request.time`; `createdAt` and `ownerId` are immutable after creation.
6. Client deletes are disallowed (`allow delete: if false`) to preserve custody audit history.

## 2. The "Dirty Dozen" Adversarial Payloads
1. Unauthenticated create (`request.auth == null`) -> `PERMISSION_DENIED`
2. Unverified email create (`email_verified == false`) -> `PERMISSION_DENIED`
3. Spoofed ownerId create (`ownerId != request.auth.uid`) -> `PERMISSION_DENIED`
4. Initial status bypass (`status == '반환 완료'` on create) -> `PERMISSION_DENIED`
5. Shadow field injection (`extraAdminFlag: true` on create/update) -> `PERMISSION_DENIED`
6. Forged client timestamp (`createdAt != request.time`) -> `PERMISSION_DENIED`
7. Oversized `itemName` (> 100 chars) -> `PERMISSION_DENIED`
8. Oversized `category` (> 50 chars) -> `PERMISSION_DENIED`
9. Oversized `foundLocation` (> 120 chars) -> `PERMISSION_DENIED`
10. Non-owner read (`get` or `list` where `ownerId != request.auth.uid`) -> `PERMISSION_DENIED`
11. Mutating immutable fields on update (`itemName`, `ownerId`, `createdAt`) -> `PERMISSION_DENIED`
12. Reversing terminal state (`status` from `'반환 완료'` back to `'보관중'`) -> `PERMISSION_DENIED`
