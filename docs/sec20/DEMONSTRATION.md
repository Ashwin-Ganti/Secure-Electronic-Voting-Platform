# SEC-20 disposable manual demonstration

Use this separate project to show a real browser recovery without damaging your
normal development databases. Run commands from the repository root, keep the
existing local `.env` and keys unchanged, and replace `<id>` with the printed
recovery ID. Use a private browser window to avoid sharing development cookies.
All failure simulation below is limited to the explicitly marked demo mount.

1. **Prepare an isolated configuration.** Create the ignored
   `recovery-artifacts/compose.sec20-demo.yaml` in your editor:

   ```yaml
   services:
     web:
       environment:
         SEC20_DISPOSABLE_DEMO: "1"
       volumes: !override
         - ./recovery-artifacts/demo-live:/app/instance
         - backup_data:/app/backups
     backup:
       volumes: !override
         - ./recovery-artifacts/demo-live:/app/instance:ro
         - backup_data:/app/backups
     proxy:
       ports: !override
         - "127.0.0.1:5057:5056"
   ```

   Choose another unused host port if 5057 is occupied. Use the entire command
   prefix below throughout; it selects a separate project and data folder.

2. **Show the application working.** Start the disposable stack:

   ```bash
   docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml up --build -d --wait
   ```

   Open `http://localhost:5057`, `/health/live`, and `/health/ready`. Use the existing
   public demo credentials from the main README. Complete MFA and any required
   password update using the existing workflows; keep the authenticator available.

3. **Establish and show committed state.** As eligible `demo-voter1`, rank the
   three candidates, review and confirm the vote. Show the confirmation. Log in
   as the administrator to show election/voter state; keep unpublished results
   within the existing authorised admin views. Do not bypass SEC17 publication.

4. **Create a recovery point.** Pause automatic scheduling so the demonstration
   ID will not be pruned, then manually create the paired set:

   ```bash
   docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml stop backup
   docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml exec web python -m flask --app evp backup create
   ```

   Record the returned ID. Keep the original `.env`/audit/ballot keys unchanged.

5. **List and verify it.**

   ```bash
   docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml exec web python -m flask --app evp backup list
   docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml exec web python -m flask --app evp backup verify <id>
   ```

6. **Simulate loss safely while offline.** Stop the demo services, close any
   SQLite viewer and rename only its two source stores. This keeps the old files
   for rollback and requires the flag supplied exclusively by the demo override:

   ```bash
   docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml down
   docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml run --rm --no-deps web python -c "import os; from pathlib import Path; assert os.environ.get('SEC20_DISPOSABLE_DEMO') == '1', 'Disposable demo required'; p=Path('/app/instance'); names=('evp.sqlite','citizen_registry.sqlite'); assert all((p/n).is_file() and not (p/(n+'.failed')).exists() for n in names), 'Unexpected demo files'; [(p/n).rename(p/(n+'.failed')) for n in names]"
   ```

   Never substitute your normal development mount or omit the isolated Compose
   prefix. Do not run `up` yet: normal startup would initialize missing stores.

7. **Show the affected state.** The browser cannot reach the stopped service.
   An explicit integrity check against the missing demo files fails nonzero
   without creating fresh databases:

   ```bash
   docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml run --rm --no-deps web python -m flask --app evp check-db-integrity
   ```

8. **Restore the verified pair.** Pick a fresh target name:

   ```bash
   docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml run --rm --no-deps web python -m flask --app evp backup restore <id> --target-dir /app/instance/recovered-demo
   ```

   Audit-persistence warnings are expected while the old application store is
   missing. The restored historical audit chain must still verify successfully.

9. **Select the restored directory while still offline.** Edit BOTH source
   mounts in the ignored demo YAML to
   `./recovery-artifacts/demo-live/recovered-demo:/app/instance` for web and the
   same path with `:ro` for backup. Keep the backup volume/project unchanged.
   Do not move two databases over an active application's files.

10. **Restart and verify integrity.**

    ```bash
    docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml up -d --wait
    docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml exec web python -m flask --app evp check-db-integrity
    ```

11. **Show readiness and authenticate again.** Open `http://localhost:5057/health/live`
    and `/health/ready`, then log in through password and MFA. Old browser-session
    continuity is not part of the recovery guarantee; use fresh authentication.

12. **Show recovered election, participation and eligibility state.** Confirm
    the earlier voter remains recorded as submitted, cannot submit twice and
    retains the restored card/approval/demographic state. An unlinked voter must
    remain denied. As admin, inspect the restored authorised election state.

13. **Verify audit/ballots and finish.**

    ```bash
    docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml exec web python -m flask --app evp audit-verify
    docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml exec web python -m flask --app evp verify-ballots
    docker compose -p evp-sec20-demo -f compose.yaml -f recovery-artifacts/compose.sec20-demo.yaml down -v
    ```

    This last command removes only the demo project's containers and named backup
    volume. The ignored `recovery-artifacts/demo-live` host folder and `.failed`
    files remain for inspection; remove only that demo folder manually when no
    longer needed. Your ordinary development mount remains separate.

For corruption/tamper demonstrations, use the always-isolated scripted drill
instead of editing a real development SQLite file:

```bash
python -m tools.recovery_drill --scenario corruption
python -m tools.recovery_drill --scenario tamper
```

The saved [final startup evidence](final-startup-validation.json) follows the same
offline paired-directory cutover using private temporary binds, an ephemeral
loopback port and actual Nginx/Gunicorn HTTP requests. It measured restore
initiation through service readiness and both integrity checks; subsequent MFA
and voting checks are separately recorded. See the main SEC-20 guide for RPO,
RTO boundaries, cross-store consistency and backup confidentiality limitations.
