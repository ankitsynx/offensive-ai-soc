# Connector: `cloud_audit`

Normalizes cloud control-plane audit logs into `NormalizedEvent` objects with `event_category: iam`.

- Maps `AttachUserPolicy` / `AttachRolePolicy` with `AdministratorAccess` to `event_action: attach_admin_policy`.
- Redacts AWS access key IDs (`AKIA...`), bearer tokens, and secret keys automatically.
