# Deploying Parapet as a public demo on AWS

The goal is one link for UAT testers, the supervisor and the examiners: the product page, the
playground and the monitor, served over HTTPS from a single EC2 instance. It is not meant to
be on all the time. Switch it on for test sessions and the demo period, and stop it in
between.

```
tester's browser ──HTTPS──▶ Caddy :443 (Let's Encrypt) ──▶ uvicorn 127.0.0.1:8000 (Parapet, one process)
                                                               ├─ DeepSeek API (agent and judge)
                                                               └─ models/ (DeBERTa classifier, CPU)
```

## What a public demo changes

The settings live in `.env` on the server, and `deploy/ec2.sh push` writes them there. Everything below is in `api/access.py`.

| | Behaviour |
|---|---|
| Open to anyone | Product page, docs, downloads, `/health`, `/policy`, and the playground's option list. |
| Needs the **tester code** | Playground sessions, the guard API (`/sessions…`), and following your own session on the monitor. A browser enters the code once at `/access.html` and keeps it in a cookie for 30 days. A program sends `Authorization: Bearer <code>`, which is `Parapet(url, api_key=…)` in the SDK. |
| Needs the **admin code** | The whole live monitor, with every tester's checks as they happen. This is what you watch during a UAT session. |
| Limits | `PARAPET_SESSION_TURNS` (30 messages per playground session; compare mode spends two per message). `PARAPET_DAILY_TURNS` (600 per day across all testers). `PARAPET_TURNS_PER_MINUTE` (12 per client). `PARAPET_API_PER_MINUTE` (240 per client). The admin code skips the per-minute limits. |
| Answers | Playground sessions reuse recorded answers (`data/recordings/`) wherever the request is identical, so the suggested examples cost nothing. The "always ask the model" mode is switched off. |

The limits keep the bill and abuse in check. They do not protect real data, and there is no
real data to protect: the playground worlds are synthetic.

## Before you start

1. **Fix the computer's clock.** AWS rejects requests signed with a wrong time. On Windows:
   Settings → Time & language → Date & time → *Set time automatically*, then **Sync now**.
   `deploy/ec2.sh` tells you when this is the problem.
2. **Use a new DeepSeek key, and set a spending limit on it** in the DeepSeek console. The old
   key appeared in a chat and must not go on a public server. Put the new key in the
   local `.env` as `DEEPSEEK_API_KEY=…`.
3. **Sign the AWS CLI in as an IAM user, not the root account.** In the AWS console, create
   an IAM user. Give it `AdministratorAccess`, which is simplest on a personal account; or, at
   least, `AmazonEC2FullAccess` and `AmazonSSMReadOnlyAccess`, and set up the budget in the
   console. Then run `aws configure` with that user's access key.
4. Have Git Bash on Windows (it comes with Git), plus `uv`. Both are already on this machine.

## Instance and cost

On accounts created after 15 July 2025, `t3.micro`, `t3.small`, `t4g.micro`, `t4g.small`,
`c7i-flex.large` and `m7i-flex.large` are free-tier eligible, and their usage is paid from
the credits. On the Free plan the credits last up to six months from sign-up and nothing is
charged beyond them. The account closes at the end unless you upgrade it.

| | Default | Why |
|---|---|---|
| Instance | `m7i-flex.large` (2 vCPU, 8 GB) | PyTorch and the classifier need more than 2 GB. 1 GB (`t3.micro`) is far too small. `c7i-flex.large` (4 GB) also works: `PARAPET_INSTANCE_TYPE=c7i-flex.large`. |
| Region | `ap-southeast-1` (Singapore) | Close to the testers. `AWS_REGION=…` changes it. |
| Disk | 30 GB gp3 | PyTorch with its CUDA libraries is about 6 GB. Unused, but it is what the lock file pins. |
| Address | Elastic IP | Kept across stop and start, so the link stays the same. |

Roughly, at on-demand prices (check the AWS pricing page for your region):

- **Running:** about $0.10–0.12 an hour for the instance, $0.005 an hour for the public IPv4 address, and about $3 a month for the disk.
- **Stopped:** the disk and the address only, about $6–7 a month.
- **Example:** six UAT weeks at 4 hours a day, plus a demo week left on, comes to well under $50. Leaving it running for six months would use most of the $200.

Run `deploy/ec2.sh budget you@example.com` once to get e-mails at 50% and 80% of
`PARAPET_BUDGET_USD` (100 by default) per month.

## Steps

Run these from the repository root in Git Bash.

```bash
deploy/ec2.sh launch      # key pair (~/.ssh/parapet-<region>.pem), firewall, instance, Elastic IP, two codes
deploy/ec2.sh push        # build the release, upload server + classifier weights + keys, install, start
deploy/ec2.sh codes       # the links and the tester / admin codes
```

`push` takes 5–10 minutes the first time. Most of that is downloading PyTorch on the server
and uploading the 550 MB of weights from your connection. When it finishes it prints:

```
site:            https://13-250-1-2.sslip.io/
playground:      https://13-250-1-2.sslip.io/console/playground.html     tester code: …
monitor (all):   https://13-250-1-2.sslip.io/console/                    admin code:  …
```

`<ip>.sslip.io` is a free DNS name that points at that IP, so you get a valid certificate
without buying a domain. If you have your own domain, point an A record at the IP and run
`PARAPET_DOMAIN=parapet.example.com deploy/ec2.sh push`.

Day to day:

```bash
deploy/ec2.sh status      # running? does the guard answer?
deploy/ec2.sh stop        # after a test session
deploy/ec2.sh start       # before the next (the guard needs about a minute to load)
deploy/ec2.sh push        # after changing the code: uploads and restarts; weights are not re-sent
deploy/ec2.sh logs        # the guard's log, live
deploy/ec2.sh ssh         # a shell on the server
deploy/ec2.sh destroy     # at the end: deletes the instance, disk, address, firewall and key
```

## Running a UAT session

1. Run `deploy/ec2.sh start`, then `deploy/ec2.sh status` until the guard answers.
2. Send testers a playground link with a preset (use *copy a link to this setup* in the playground) and the tester code.
3. Open `/console/` yourself, enter the admin code, and every tester's checks appear live.
4. Afterwards, copy the evidence off the server before stopping it:
   ```bash
   deploy/ec2.sh ssh "cat /opt/parapet/logs/audit/guard.jsonl" > logs/uat-$(date +%F).jsonl
   deploy/ec2.sh ssh "cd /opt/parapet && tar -cz data/recordings" > logs/uat-recordings-$(date +%F).tgz
   ```
   The audit log has every decision with a hash of the text, not the text. The recordings
   (cached model answers) do contain what testers typed, so treat them as UAT data under
   your ethics approval.

## When something is wrong

| Symptom | Cause and fix |
|---|---|
| `error: this computer's clock is wrong` | Sync the Windows clock (see "Before you start"). |
| `InstanceLimitExceeded`, or the type is not allowed | Your account does not allow that instance type. Try `PARAPET_INSTANCE_TYPE=c7i-flex.large` or `t3.small` (2 GB: set `GUARD_VARIANT=no_classifier` in `.env`). |
| `push` cannot ssh | The firewall only allows the IP you launched from. If your network changed, add your new IP to the `parapet` security group in the EC2 console (port 22). |
| The browser warns about the certificate | Caddy is still getting it. Wait a minute. If it persists, run `deploy/ec2.sh ssh "sudo journalctl -u caddy -n 50"`. |
| The playground says the backend is not configured | `DEEPSEEK_API_KEY` was empty in the local `.env` when you pushed. Fill it in and push again. |
| `status` says running, but the guard does not answer | It is still loading, or it crashed. Run `deploy/ec2.sh logs`. |

## What is not covered

- **One process, state in memory.** Restarting the service ends open sessions. That is fine for a demo, not for production.
- **Not production-hardened.** There is no WAF, no per-user accounts, and no audit-log shipping. The guard API is meant to sit on a private network next to the application it protects. This deployment exists to show it working.
- **Tested once, end to end, on 3–4 December 2026:** `launch` and `push` from Git Bash on Windows to `m7i-flex.large` in `ap-southeast-1`. The tests covered:
  - a valid certificate;
  - the code lock, including a 403 for a tester on the full monitor;
  - a blocked injection;
  - a live DeepSeek turn.

  Stop, start and destroy have not been run against AWS yet.
