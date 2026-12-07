# Upgrade Rollback Runbook

Use this guide to capture and inspect rollback state and rehearse recovery on a
disposable appliance. Database replacement requires an authenticated snapshot and
a maintenance window with every SQLite client stopped. The live rollback API and
old direct raw ZIP restore command are disabled; schema equality does not make
replacement of an open database safe.

See [authenticated offline restore](authenticated-offline-restore.md) for the
replacement command and its bounds, permissions, failure compensation and remaining
production limitations. [Signed lab deployment](ubuntu-lab-release-deployment.md)
remains a separate coordinated upgrade transaction.

## Snapshot and inspection

The raw rollback ZIP contains a manifest, config YAML, a settings JSON snapshot
and a consistent SQLite database snapshot. It records source paths and schema
context, but its metadata/checksums are not authentication. Treat it as secret data.
Use the [encrypted snapshot procedure](authenticated-recovery-staging.md) for an
archive intended for the authenticated restore command. Keep its independent
trusted digest, recovery context, key reference and compatible release record.

Raw ZIP inspection remains available for review:

```sh
sudo /opt/aegisnas/bin/aegis-admin inspect-upgrade-rollback-package \
  --config /etc/aegisnas/config.yaml \
  --input /protected/backups/legacy-rollback.zip
```

Inspection always returns `online_restore_supported: false`. A readable package
requires offline review even when the schema and database path match. Config/schema
warnings remain visible; inspection never authorizes installation.

The Backups page provides **Rollback Package Inspection**. Select a ZIP, inspect
its metadata and review warnings. There is no live restore button or confirmation
field. The old restore HTTP endpoint returns 409 without consuming the upload.
The legacy `restore-upgrade-rollback-package` command also returns an error before
opening the package or destination files.

## Private review workspace

```sh
sudo /opt/aegisnas/bin/aegis-admin extract-upgrade-rollback-package \
  --input /protected/backups/legacy-rollback.zip \
  --output-dir /protected/recovery/new-review-workspace
```

The extraction destination must be new. This workspace contains plaintext secrets
and is for review only. The Ubuntu wrapper can prepare inspection/extraction output:

```sh
sudo bash scripts/ubuntu-upgrade-rollback-restore.sh \
  --package /protected/backups/legacy-rollback.zip \
  --output-dir /protected/recovery/new-helper-workspace
```

The wrapper rejects both `--apply` and `--force-offline` before creating its output
directory. It never stops services, replaces databases or activates raw archives.
The rehearsal helper similarly performs only inspection and private extraction;
its output points to authenticated offline recovery. Do not select paths from an
archive as operational destinations without independently reviewing them.

## Recovery drill

On a disposable clone, select an encrypted archive from the independent recovery
record and use `restore-sealed-upgrade-rollback-package` as described in the
[authenticated procedure](authenticated-offline-restore.md). Check restored data,
configuration, external secret/certificate material and service health before
returning the clone to use. Never delete SQLite sidecars to bypass a blocked check.

The same-schema CLI retains private safety copies and compensates for ordinary
replacement failures. It does not coordinate service shutdown, install an admitted
release, authorize downgrades, provide PostgreSQL/PITR recovery or certify physical
power loss. Those production integration and acceptance gates remain open.

## Vendor Identity Upgrade and Rollback

Upgrade to schema v15 before migrating from the lab PEN. Backups must include the config and database together. The PEN apply workflow automatically restores the prior config/runtime when FreeRADIUS apply fails; an applied, failed, or interrupted record can be restored with `ROLLBACK <migration-id>`. Do not downgrade during an active legacy decode window without first proving old/new peer behavior and preserving the schema-v15 database. See `vendor-identity.md`.

## Attribute Registry Upgrade

Record the old and new `/api/v1/system/attribute-registry?limit=1` source hashes before rollout. Review every added, removed, renumbered, retyped, or remapped entry. Mixed hashes are not supported in one HA pair. Roll back the binary and generated registry together; NAS-0002 has no database downgrade because the registry is immutable build content.

## Accounting Charging Upgrade

Schema v46 adds `radius_accounting_charging_records`,
`radius_accounting_charging_exports`, and
`radius_accounting_charging_export_records`. After upgrade, run:

```bash
curl -fsS -H "Authorization: Bearer $AEGIS_TOKEN" \
  http://127.0.0.1:8083/api/v1/system/accounting-charging | jq '.report.status, .report.summary'
```

If the upgraded appliance imports old FreeRADIUS `radacct` data, run a bounded
charging reconcile before exporting billing data. Roll back the application and
database together if an older runtime does not understand schema v46.

## Outbound DAC Client Upgrade

Schema v47 adds `radius_outbound_dac_requests` and
`radius_outbound_dac_attempts`. Schema v48 adds durable retry/idempotency queue
tables:

- `radius_outbound_dac_queue`
- `radius_outbound_dac_queue_attempts`

Schema v49 adds proxy dynamic authorization route evidence columns to the
immediate and durable DAC request and attempt tables:

- `delivery_mode`
- `proxy_route`
- `proxy_realm`
- `proxy_home_server`
- `proxy_hop_count`
- `proxy_state_json`

Schema v50 adds vendor dynamic-action compiler evidence to immediate and
durable DAC request records:

- `vendor_action`
- `vendor_packs_json`
- `vendor_compiler_status`
- `vendor_compiler_warnings_json`

Schema v51 adds NAS capability and session ownership evidence:

- `nas_session_ownership`
- `radius_outbound_dac_requests.ownership_session_id`
- `radius_outbound_dac_requests.ownership_status`
- `radius_outbound_dac_requests.ownership_source`
- `radius_outbound_dac_requests.ownership_owner_node`
- `radius_outbound_dac_requests.capability_decision`
- `radius_outbound_dac_requests.capability_warnings_json`
- `radius_outbound_dac_queue.ownership_session_id`
- `radius_outbound_dac_queue.ownership_status`
- `radius_outbound_dac_queue.ownership_source`
- `radius_outbound_dac_queue.ownership_owner_node`
- `radius_outbound_dac_queue.capability_decision`
- `radius_outbound_dac_queue.capability_warnings_json`

Schema v52 adds HA-aware DAC handoff leases, events, and request/queue
evidence:

- `radius_dac_handoff_leases`
- `radius_dac_handoff_events`
- `radius_outbound_dac_requests.handoff_decision`
- `radius_outbound_dac_requests.handoff_owner_node`
- `radius_outbound_dac_requests.handoff_lease_id`
- `radius_outbound_dac_requests.handoff_fencing_token`
- `radius_outbound_dac_requests.handoff_warnings_json`
- `radius_outbound_dac_queue.handoff_decision`
- `radius_outbound_dac_queue.handoff_owner_node`
- `radius_outbound_dac_queue.handoff_lease_id`
- `radius_outbound_dac_queue.handoff_fencing_token`
- `radius_outbound_dac_queue.handoff_warnings_json`

After upgrade, run:

```bash
curl -fsS -H "Authorization: Bearer $AEGIS_TOKEN" \
  http://127.0.0.1:8083/api/v1/system/dac-client \
  | jq '.report.status, .report.summary, .report.queue_summary, .report.proxy_routing, .report.vendor_actions, .report.nas_ownership, .report.handoff'
```

Keep `radius.dynamic_auth.outbound_require_known_client` and
`radius.dynamic_auth.outbound_require_confirmation` enabled during upgrade.
Keep `radius.dynamic_auth.outbound_queue_enabled` and
`radius.dynamic_auth.outbound_replay_enabled` enabled unless an operator is
intentionally freezing dynamic authorization replay during a maintenance window.
Keep `radius.dynamic_auth.outbound_proxy_enabled`,
`radius.dynamic_auth.outbound_proxy_add_loop_marker`, and
`radius.dynamic_auth.outbound_proxy_reject_loop_marker` enabled for proxy DAC
deployments. Keep `radius.dynamic_auth.outbound_vendor_actions_enabled` and
`radius.dynamic_auth.outbound_vendor_actions_require_pack` enabled when using
vendor-specific reauth, role, VLAN, ACL, QoS, or quarantine actions. Roll back
the application and database together if an older runtime does not understand
schema v52.

## Schema v53 ACL AST Upgrade

NAS-0048 adds lossless ACL AST persistence to `acl_policies`:

- `ast_schema_version`
- `ast_json`
- `ast_fingerprint`
- `ast_diagnostics_json`

Existing flat `rules_json` policies remain valid. On read, AegisNAS derives a
schema v1 ACL AST from flat rules when no stored AST exists. New or updated ACL
policies that submit `acl_ast` keep the AST as source of truth and regenerate
flat rules as the current RADIUS compatibility projection.

After upgrade, run:

```bash
curl -fsS -H "Authorization: Bearer $AEGIS_TOKEN" \
  http://127.0.0.1:8083/api/v1/system/acl-ast \
  | jq '.report.status, .report.summary'
```

Roll back the application and database together if an older runtime does not
understand schema v53.

## Schema v54 ACL Compiler Evidence Upgrade

NAS-0049 adds durable compiler and decompiler evidence in
`acl_compiler_events`. The table records the operation, status, vendor pack,
policy name, AST fingerprint, artifact fingerprint, artifact and rule counts,
lossless state, diagnostics, details, actor, and timestamp for ACL compile and
decompile previews.

After upgrade, run:

```bash
curl -fsS -H "Authorization: Bearer $AEGIS_TOKEN" \
  http://127.0.0.1:8083/api/v1/system/acl-compilers \
  | jq '.report.status, .report.summary'
```

Then compile a known lab policy for `standard` and at least one vendor pack:

```bash
curl -fsS -X POST -H "Authorization: Bearer $AEGIS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"policy_name":"upgrade-smoke","pack_keys":["standard","cisco"],"rules":[{"action":"permit","direction":"in","protocol":"tcp","source":"any","destination":"any","destination_port":"443"}]}' \
  http://127.0.0.1:8083/api/v1/system/acl-compilers/compile \
  | jq '.run.status, .run.summary'
```

Roll back the application and database together if an older runtime does not
understand schema v54.

## Schema v60 Route Policy Evidence Upgrade

NAS-0055 adds durable route compiler and ownership evidence:

- `route_policy_events`
- `route_policy_ownership`

After upgrade, run:

```bash
curl -fsS -H "Authorization: Bearer $AEGIS_TOKEN" \
  http://127.0.0.1:8083/api/v1/system/route-policy \
  | jq '.report.enabled, .report.summary, .evidence_summary'
```

Then compile a lab role that has one IPv4 route and one IPv6 route:

```bash
curl -fsS -X POST -H "Authorization: Bearer $AEGIS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"role":"branch-vpn","session_id":"upgrade-smoke","acct_session_id":"upgrade-acct","pack_keys":["standard","aegisnas"]}' \
  http://127.0.0.1:8083/api/v1/system/route-policy/compile \
  | jq '.result.status, .result.summary, .event_id'
```

Confirm `/api/v1/system/route-policy/history` shows active ownership rows. A
subsequent Accounting Stop or Accounting-Off event should withdraw rows for the
matching session or accounting session ID. Roll back the application and
database together if an older runtime does not understand schema v60.

## Schema v61 Address Policy Evidence Upgrade

NAS-0056 adds durable IPv4/IPv6 address policy and ownership evidence:

- `address_policy_events`
- `address_policy_ownership`

After upgrade, run:

```bash
curl -fsS -H "Authorization: Bearer $AEGIS_TOKEN" \
  http://127.0.0.1:8083/api/v1/system/address-policy \
  | jq '.report.enabled, .report.summary, .evidence.summary'
```

Then compile a lab role that has IPv4, IPv6, DHCPv6 prefix delegation, and RA
prefix intent:

```bash
curl -fsS -X POST -H "Authorization: Bearer $AEGIS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"role":"branch-dualstack","session_id":"upgrade-address-smoke","acct_session_id":"upgrade-address-acct","pack_keys":["standard","aegisnas"]}' \
  http://127.0.0.1:8083/api/v1/system/address-policy/compile \
  | jq '.result.status, .result.summary, .event_id'
```

Confirm `/api/v1/system/address-policy/history` shows active ownership rows for
the selected addresses and prefixes. A subsequent Accounting Stop or
Accounting-Off event should withdraw rows for the matching session or
accounting session ID when `radius.address_policy.stop_withdrawal` is enabled.
Roll back the application and database together if an older runtime does not
understand schema v61.

## Schema v62 Translation Policy Evidence Upgrade

NAS-0057 adds durable CGNAT, NAT64, deterministic port-block, and translation
ownership evidence:

- `translation_policy_events`
- `translation_policy_ownership`

After upgrade, run:

```bash
curl -fsS -H "Authorization: Bearer $AEGIS_TOKEN" \
  http://127.0.0.1:8083/api/v1/system/translation-policy \
  | jq '.report.enabled, .report.summary, .evidence.summary'
```

Then compile a lab role that has public IPv4, NAT64, deterministic port-block,
and logging intent:

```bash
curl -fsS -X POST -H "Authorization: Bearer $AEGIS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"role":"branch-dualstack","session_id":"upgrade-translation-smoke","acct_session_id":"upgrade-translation-acct","pack_keys":["aegisnas","cisco","starent"]}' \
  http://127.0.0.1:8083/api/v1/system/translation-policy/compile \
  | jq '.result.status, .result.summary, .event_id'
```

Confirm `/api/v1/system/translation-policy/history` shows active ownership rows
for the selected public IPv4 address, NAT64 prefix, and port block. A
subsequent Accounting Stop or Accounting-Off event should withdraw rows for the
matching session or accounting session ID when
`radius.translation_policy.stop_withdrawal` is enabled. Roll back the
application and database together if an older runtime does not understand schema
v62.

## Schema v63 Atomic Enforcement Transaction Upgrade

NAS-0058 adds durable cross-target enforcement transaction and drift evidence:

- `enforcement_transactions`
- `enforcement_transaction_steps`
- `enforcement_drift_events`

After upgrade, run:

```bash
curl -fsS -H "Authorization: Bearer $AEGIS_TOKEN" \
  http://127.0.0.1:8083/api/v1/system/enforcement-transactions \
  | jq '.report.status, .report.summary, .report.evidence.summary'
```

Then run an evidence-only preview:

```bash
curl -fsS -X POST -H "Authorization: Bearer $AEGIS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"targets":["vlan_lifecycle","runtime_qos","runtime_firewall","controller_sync"]}' \
  http://127.0.0.1:8083/api/v1/system/enforcement-transactions/preview \
  | jq '.result.status, .result.transaction_id, .result.plan.summary'
```

Confirm `/api/v1/system/enforcement-transactions/history` shows the preview
transaction and target steps. Roll back the application and database together
if an older runtime does not understand schema v63.
