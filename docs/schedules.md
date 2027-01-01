# Schedule a backup

These examples run `mybackup` daily at 07:00 local time as `alice`. Use the
account that owns the catalog and can read the sources and write to the
destinations. `-c` points to that account's `.backup` directory. Use absolute
paths for your installation.

Create `$HOME/.local/state/backup` and its `tmp` subdirectory as `alice`,
with mode 0700. The `--temp-dir` for `run` must already exist, be writable
by `alice`, and have enough free space for pack and manifest spools. Keep
the directory and its parents trusted and stable.

Run the backup once by hand as `alice` with the `-c` and `--temp-dir` of the
schedule first: it needs its owner-only `NAME.writer` file. Never put the
recovery words or a writer credential in the schedule, environment, or logs.

Save the shared script as `$HOME/.local/bin/backup-scheduled`. It runs
`backup run`, then `backup status --max-age 36h`. A run that exits 75 found
another command working on the backup: the script logs that and still checks the
age, so a backup that stays busy for days fails the job. Add `--strict` to
the run if your scheduler should flag unreadable paths or torn files. On
exit 3, the script logs that paths were missing or unreadable, or files
remained torn. It still runs `status` and returns 3, even if that check
also fails. Other run failures end the job immediately with their exit
status. When the run returns 0 or 75, the script returns the result of
`status`. A `status` that exits 75 found a writer holding the catalog's
reader lock exclusively after rollback. Capacity notices go to stderr even with `-q`.
A monitor reading JSON can alert on [capacity pressure](monitoring.md#destination-capacity)
independently of backup health. For an S3 limit, supply the same
`--s3-limit DESTINATION BYTES` on each scheduled run or check that needs it.

Keep any pruning job separate and deliberate. Review its keep rules with
`backup prune NAME --dry-run` before scheduling a live invocation with
`--yes`. After founder recovery, a scheduled prune may exit 1 until you run
`backup prune NAME` once at a terminal with the 24 recovery words. `--yes`
cannot supply them. After recovery or removal of a co-owner, even two new
runs may leave earlier catalogs to check. Repeat the terminal step if a lock
or a refused delete keeps one of those catalogs.

A job that hangs reports nothing. systemd and launchd start no second one beside
it, and with cron the lock turns the next run away. Run the same `backup status`
from a second schedule to hear of that too.

```sh
#!/bin/sh
umask 077
backup=$1
config=$2
scratch=$3
name=$4

failed() {
    printf '%s\n' "backup $1 $name failed (exit $2)" >&2
}

"$backup" -c "$config" run "$name" --temp-dir "$scratch"
result=$?
case "$result" in
    0) ;;
    3) printf '%s\n' "$name was recorded, but paths were missing or unreadable, or files remained torn (exit 3)" >&2 ;;
    75) printf '%s\n' "$name is busy, no new backup this time" >&2 ;;
    *)
        failed run "$result"
        exit "$result"
        ;;
esac
check=0
"$backup" -c "$config" status "$name" --max-age 36h || check=$?
if [ "$check" -ne 0 ]; then
    failed status "$check"
fi
if [ "$result" -eq 3 ]; then
    exit 3
fi
exit "$check"
```

## Linux with systemd

Install these three files in `/etc/systemd/system/` and enable the timer with
`sudo systemctl daemon-reload` and `sudo systemctl enable --now backup-mybackup.timer`.
Job output goes to `journalctl -u backup-mybackup.service`. `OnFailure=` starts
the failure service, including when a strict run returns 3 after the
status check. As written it only logs to
`journalctl -u backup-failed@mybackup.service`. To be told, replace its `ExecStart=`
with the command that mails or messages you on this machine.

`backup-mybackup.service`

```ini
[Unit]
Description=Run and check mybackup
Wants=network-online.target
After=network-online.target
OnFailure=backup-failed@mybackup.service

[Service]
Type=oneshot
User=alice
ExecStart=/bin/sh /home/alice/.local/bin/backup-scheduled /home/alice/.local/bin/backup /home/alice/.backup /home/alice/.local/state/backup/tmp mybackup
StandardOutput=journal
StandardError=journal
```

`backup-mybackup.timer`

```ini
[Unit]
Description=Run mybackup each morning

[Timer]
OnCalendar=*-*-* 07:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

`backup-failed@.service`

```ini
[Unit]
Description=Log a backup failure for %i

[Service]
Type=oneshot
User=alice
ExecStart=/usr/bin/echo Backup %i failed. See the journal for backup-%i.service.
StandardOutput=journal
StandardError=journal
```

## macOS with launchd

As `alice`, save this in `~/Library/LaunchAgents/local.backup.mybackup.plist`
and load it from that account's login session with
`launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/local.backup.mybackup.plist"`.
The agent runs as the logged-in user. Output goes to `run.log` and errors to
`error.log` in `/Users/alice/.local/state/backup`. launchd tells no one when
the job fails. A strict run with exit 3 still checks status and leaves
the missing-path or torn-file notice in `error.log`. Launchd records
exit 3. For separate monitoring, have something else on this Mac run
`backup -c /Users/alice/.backup status mybackup --max-age 36h`, which reads the catalog
there. If the sources are in a folder that macOS protects, such as Documents,
`backup` may need Full Disk Access in the privacy settings.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>local.backup.mybackup</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>/Users/alice/.local/bin/backup-scheduled</string>
        <string>/Users/alice/.local/bin/backup</string>
        <string>/Users/alice/.backup</string>
        <string>/Users/alice/.local/state/backup/tmp</string>
        <string>mybackup</string>
    </array>
    <key>StartCalendarInterval</key>
    <dict>
        <key>Hour</key>
        <integer>7</integer>
        <key>Minute</key>
        <integer>0</integer>
    </dict>
    <key>StandardOutPath</key>
    <string>/Users/alice/.local/state/backup/run.log</string>
    <key>StandardErrorPath</key>
    <string>/Users/alice/.local/state/backup/error.log</string>
</dict>
</plist>
```

## FreeBSD with cron

Add the line with `crontab -e` as `alice`. Cron runs the job as that user.
Output and errors go to `/home/alice/.local/state/backup/run.log`. When the job
fails, the line prints a message, which cron mails to `alice` where the machine
delivers local mail (or to the address in `MAILTO`).

```cron
0 7 * * * umask 077; /bin/sh /home/alice/.local/bin/backup-scheduled /home/alice/.local/bin/backup /home/alice/.backup /home/alice/.local/state/backup/tmp mybackup >> /home/alice/.local/state/backup/run.log 2>&1 || echo "backup mybackup failed, see /home/alice/.local/state/backup/run.log"
```

## Checks

With a stand-in for `backup` returning 0, 1, 3 or 75:

- the shared script ran under `sh`; it called `status` after a `run` that
  returned 0, 3 or 75. It returned 3 after either a successful or a failed
  status check for an incomplete scan. It also reported a run exit of 1
  and status exits of 1 or 75 when the run returned 0 or 75;
- on Linux (systemd 257), `systemd-analyze verify` accepted the units, and the
  same units ran as user units: the timer started the job, a failure
  started the failure service, and a busy `run` with a good `status` did not.

On FreeBSD 14.4, cron ran the line as `alice` at its time. It mailed the message
when `run` returned 1 or `status` returned 75, and nothing when `run` returned
75 and `status` 0.

The LaunchAgent is loaded on macOS by `scripts/test-schedule-launchd.sh`, which
the CI runs: launchd starts it at its time, the output is in the two files, and
the job has the exit status of the script.

## Check one part each week

Use a second job to [read one part in full](verifying.md#check-a-backup-in-parts)
every Sunday. Save this script as `$HOME/.local/bin/backup-verify-weekly`.
The script rotates through four parts without storing a counter: it counts
seven-day blocks that start on Saturday 00:00 UTC, so a Sunday job that
starts a few days late still reads its own part. A job that starts later
than Friday reads the part of the next week, and the missed one is not read
in this round. Nothing reminds you of that: check the missed part by its
number, or wait for the next round.

```sh
#!/bin/sh
backup=$1
config=$2
name=$3
parts=4
seconds=$(date +%s) || exit
part=$(((seconds + 432000) / 604800 % parts + 1))
exec "$backup" -c "$config" verify "$name" --deep --part "$part/$parts"
```

In cron, keep the percent signs inside the script. Cron treats an
unescaped percent sign on the crontab line as the start of input to
the command.

```cron
0 9 * * 0 /bin/sh /home/alice/.local/bin/backup-verify-weekly /home/alice/.local/bin/backup /home/alice/.backup mybackup >> /home/alice/.local/state/backup/verify.log 2>&1 || echo "backup verify mybackup failed, see verify.log"
```

For systemd, use a separate `backup-verify-mybackup.service` with
`Type=oneshot` and `User=alice`. Give its timer the same base name and
use `OnCalendar=Sun *-*-* 09:00:00` in its `[Timer]` section. Keep
`Persistent=true` there and `WantedBy=timers.target` in its `[Install]`
section. In the service, put `OnFailure=backup-failed@verify-mybackup.service`
in the `[Unit]` section, so that damage it finds is told like a failed run,
and use this command.

```ini
ExecStart=/bin/sh /home/alice/.local/bin/backup-verify-weekly /home/alice/.local/bin/backup /home/alice/.backup mybackup
```

For launchd, make a second LaunchAgent with a unique label and log
paths. Use these keys in its top-level dictionary. The script does the
arithmetic under `/bin/sh`, so the arguments are passed as written.

```xml
<key>ProgramArguments</key>
<array>
    <string>/bin/sh</string>
    <string>/Users/alice/.local/bin/backup-verify-weekly</string>
    <string>/Users/alice/.local/bin/backup</string>
    <string>/Users/alice/.backup</string>
    <string>mybackup</string>
</array>
<key>StartCalendarInterval</key>
<dict>
    <key>Weekday</key>
    <integer>0</integer>
    <key>Hour</key>
    <integer>9</integer>
    <key>Minute</key>
    <integer>0</integer>
</dict>
```
