#!/usr/bin/env bash
# Parapet on one Amazon EC2 instance, driven from your own computer (Git Bash on Windows, or any
# shell on macOS/Linux). Needs the AWS CLI, signed in (`aws configure`), plus ssh, scp, curl and uv.
# Step by step, with what each costs: docs/deploy_aws.md.
#
#   deploy/ec2.sh launch            key pair, firewall, the instance and a fixed IP address
#   deploy/ec2.sh push              build, upload (server, weights, keys) and set it up; again to update
#   deploy/ec2.sh status            state, address, and whether the guard answers
#   deploy/ec2.sh codes             the access and admin codes testers and you sign in with
#   deploy/ec2.sh ssh | logs        a shell on it | follow the guard's log
#   deploy/ec2.sh stop | start      stop paying for the instance between test sessions | resume
#   deploy/ec2.sh budget <email>    an AWS budget that e-mails you at 50% and 80% of $PARAPET_BUDGET_USD
#   deploy/ec2.sh destroy           delete everything launch created
#
# Settings (environment): AWS_REGION (ap-southeast-1), PARAPET_INSTANCE_TYPE (m7i-flex.large),
# PARAPET_DISK_GB (30), PARAPET_DOMAIN (default: <ip>.sslip.io), PARAPET_BUDGET_USD (100).
set -euo pipefail
cd "$(dirname "$0")/.."

NAME=parapet
REGION=${AWS_REGION:-ap-southeast-1}
TYPE=${PARAPET_INSTANCE_TYPE:-m7i-flex.large}
DISK=${PARAPET_DISK_GB:-30}
STATE=deploy/.state-$REGION.env          # ids and codes of what launch created (git-ignored)
KEY=$HOME/.ssh/$NAME-$REGION.pem
USER_AT=ubuntu
VERSION=0.1.0

# Git Bash rewrites arguments that look like paths (/aws/service/..., /dev/sda1) into Windows paths
# before a Windows program sees them; the AWS CLI must get them as written.
export MSYS2_ARG_CONV_EXCL='*'
# Windows builds of the CLI end lines with CR LF: strip the CR, or every id captured below carries one.
aws() { command aws --region "$REGION" --output text "$@" | tr -d '\r'; }
say() { printf '\n== %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }
load() { [ -f "$STATE" ] || die "nothing launched in $REGION yet: run deploy/ec2.sh launch"; . "$STATE"; }
remember() { grep -v "^$1=" "$STATE" 2>/dev/null > "$STATE.tmp" || true; echo "$1=$2" >> "$STATE.tmp"; mv "$STATE.tmp" "$STATE"; }
domain() { echo "${PARAPET_DOMAIN:-${IP//./-}.sslip.io}"; }
remote() { ssh -i "$KEY" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$USER_AT@$IP" "$@"; }
code() { head -c 96 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 14; }

preflight() {
  command -v aws >/dev/null || die "the AWS CLI is not installed: https://aws.amazon.com/cli/"
  local out
  if ! out=$(command aws sts get-caller-identity --query Arn --output text 2>&1 | tr -d '\r'); then
    case "$out" in
      *"Signature expired"*|*"Signature not yet current"*)
        die "this computer's clock is wrong, so AWS rejects the signature. Windows: Settings > Time & language > Date & time > Sync now." ;;
      *) die "the AWS CLI is not signed in ($out). Run: aws configure" ;;
    esac
  fi
}

cmd_launch() {
  preflight
  [ -f "$STATE" ] && . "$STATE" && [ -n "${INSTANCE:-}" ] && die "already launched ($INSTANCE in $REGION). status, push, or destroy first."
  touch "$STATE"

  say "key pair -> $KEY"
  mkdir -p "$(dirname "$KEY")"
  if [ ! -f "$KEY" ]; then
    aws ec2 delete-key-pair --key-name "$NAME" >/dev/null 2>&1 || true
    aws ec2 create-key-pair --key-name "$NAME" --key-type ed25519 --query KeyMaterial > "$KEY"
    chmod 600 "$KEY"
    # Windows' own ssh refuses a key others can read.
    if command -v icacls >/dev/null && command -v cygpath >/dev/null; then
      icacls "$(cygpath -w "$KEY")" /inheritance:r /grant:r "${USERNAME:-$USER}:R" >/dev/null
    fi
  fi

  say "firewall: ssh from this address only, web from anywhere"
  local vpc myip sg
  vpc=$(aws ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId')
  [ "$vpc" != "None" ] || die "no default VPC in $REGION"
  myip=$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')
  sg=$(aws ec2 describe-security-groups --filters Name=group-name,Values=$NAME Name=vpc-id,Values="$vpc" --query 'SecurityGroups[0].GroupId')
  if [ "$sg" = "None" ]; then
    sg=$(aws ec2 create-security-group --group-name $NAME --description "Parapet demo: web and ssh" --vpc-id "$vpc" --query GroupId)
    aws ec2 authorize-security-group-ingress --group-id "$sg" --protocol tcp --port 22 --cidr "$myip/32" >/dev/null
    aws ec2 authorize-security-group-ingress --group-id "$sg" --protocol tcp --port 80 --cidr 0.0.0.0/0 >/dev/null
    aws ec2 authorize-security-group-ingress --group-id "$sg" --protocol tcp --port 443 --cidr 0.0.0.0/0 >/dev/null
  fi
  remember SG "$sg"

  say "instance: $TYPE, Ubuntu 24.04, ${DISK} GB"
  local ami instance
  ami=$(aws ssm get-parameters --names /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
        --query 'Parameters[0].Value')
  [[ "$ami" == ami-* ]] || die "could not find the Ubuntu 24.04 image in $REGION (got: $ami)"
  instance=$(aws ec2 run-instances --image-id "$ami" --instance-type "$TYPE" --key-name $NAME --security-group-ids "$sg" \
             --block-device-mappings "DeviceName=/dev/sda1,Ebs={VolumeSize=$DISK,VolumeType=gp3,DeleteOnTermination=true}" \
             --metadata-options HttpTokens=required \
             --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$NAME}]" \
             --query 'Instances[0].InstanceId')
  remember INSTANCE "$instance"
  aws ec2 wait instance-running --instance-ids "$instance"

  say "fixed address (kept across stop and start)"
  local alloc
  alloc=$(aws ec2 allocate-address --domain vpc --tag-specifications "ResourceType=elastic-ip,Tags=[{Key=Name,Value=$NAME}]" --query AllocationId)
  remember ALLOC "$alloc"
  aws ec2 associate-address --instance-id "$instance" --allocation-id "$alloc" >/dev/null
  remember IP "$(aws ec2 describe-addresses --allocation-ids "$alloc" --query 'Addresses[0].PublicIp')"
  remember ACCESS_CODE "$(code)"
  remember ADMIN_CODE "$(code)"
  . "$STATE"
  echo "$instance at $IP. Next: deploy/ec2.sh push"
}

cmd_push() {
  load
  [ -f .env ] || die "no .env here: copy .env.example to .env and put DEEPSEEK_API_KEY in it"
  grep -q '^DEEPSEEK_API_KEY=.\+' .env || echo "warning: DEEPSEEK_API_KEY is empty: the judge is off and the playground only replays recordings"

  say "waiting for ssh on $IP"
  for _ in $(seq 1 30); do remote true 2>/dev/null && break; sleep 5; done
  remote true || die "cannot ssh to $IP (is it running? is your IP still the one the firewall allows? see docs/deploy_aws.md)"

  say "building the release"
  uv run python scripts/build_dist.py >/dev/null
  local zip=dist/parapet-server-$VERSION.zip
  local tmp; tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  # Only what the server needs from .env, and the demo's codes; never the rest of your keys.
  {
    grep -E '^(DEEPSEEK_API_KEY|DEEPSEEK_BASE_URL|DEEPSEEK_MODEL|GUARD_JUDGE_SALT|GUARD_DOMAIN|GUARD_VARIANT)=' .env | sed 's/[[:space:]]*#.*$//'
    echo "PARAPET_ACCESS_CODE=$ACCESS_CODE"
    echo "PARAPET_ADMIN_CODE=$ADMIN_CODE"
    grep -E '^PARAPET_(SESSION_TURNS|DAILY_TURNS|API_PER_MINUTE|TURNS_PER_MINUTE)=' .env || true
  } | tr -d '\r' > "$tmp/parapet.env"
  tr -d '\r' < deploy/setup.sh > "$tmp/setup.sh"
  local files=("$zip" "$tmp/parapet.env" "$tmp/setup.sh")

  local model
  model=$(ls -d models/*/ 2>/dev/null | while read -r d; do [ -f "$d/classifier.json" ] && echo "${d%/}"; done | head -1)
  if [ -n "$model" ] && ! remote test -f "/opt/parapet/$model/classifier.json"; then
    say "packing the classifier weights ($model, uploaded once)"
    tar -cf "$tmp/models.tar" "$model"
    files+=("$tmp/models.tar")
  elif [ -z "$model" ]; then
    echo "no classifier weights under models/: the server will run without the classifier"
  fi

  say "uploading"
  scp -i "$KEY" -o StrictHostKeyChecking=accept-new "${files[@]}" "$USER_AT@$IP:~/"
  remote "mv ~/parapet-server-$VERSION.zip ~/parapet-server.zip && bash ~/setup.sh $(domain)"
  echo
  cmd_codes
}

cmd_codes() {
  load
  echo "site:            https://$(domain)/"
  echo "playground:      https://$(domain)/console/playground.html     tester code: $ACCESS_CODE"
  echo "monitor (all):   https://$(domain)/console/                    admin code:  $ADMIN_CODE"
}

cmd_status() {
  preflight; load
  echo "instance $INSTANCE ($TYPE) in $REGION: $(aws ec2 describe-instances --instance-ids "$INSTANCE" --query 'Reservations[0].Instances[0].State.Name')"
  echo "address  $IP -> https://$(domain)/"
  curl -fsS --max-time 8 "https://$(domain)/health" && echo || echo "the guard does not answer (stopped, starting, or not pushed yet)"
}

cmd_stop()  { preflight; load; aws ec2 stop-instances --instance-ids "$INSTANCE" >/dev/null; echo "stopping $INSTANCE: the disk and the address still cost a little (docs/deploy_aws.md)"; }
cmd_start() {
  preflight; load
  aws ec2 start-instances --instance-ids "$INSTANCE" >/dev/null
  aws ec2 wait instance-running --instance-ids "$INSTANCE"
  echo "running. The guard takes a minute to load: deploy/ec2.sh status"
}
cmd_ssh()  { load; remote "$@"; }
cmd_logs() { load; remote "sudo journalctl -u parapet -f -n 100"; }

cmd_budget() {
  preflight
  local email=${1:?usage: deploy/ec2.sh budget you@example.com}
  local usd=${PARAPET_BUDGET_USD:-100} account
  account=$(command aws sts get-caller-identity --query Account --output text | tr -d '\r')
  local notify='{"Notification":{"NotificationType":"ACTUAL","ComparisonOperator":"GREATER_THAN","Threshold":%s,"ThresholdType":"PERCENTAGE"},"Subscribers":[{"SubscriptionType":"EMAIL","Address":"%s"}]}'
  command aws budgets create-budget --account-id "$account" \
    --budget "{\"BudgetName\":\"$NAME\",\"BudgetLimit\":{\"Amount\":\"$usd\",\"Unit\":\"USD\"},\"TimeUnit\":\"MONTHLY\",\"BudgetType\":\"COST\"}" \
    --notifications-with-subscribers "[$(printf "$notify" 50 "$email"),$(printf "$notify" 80 "$email")]"
  echo "budget \"$NAME\": e-mails $email at 50% and 80% of \$$usd a month"
}

cmd_destroy() {
  preflight; load
  echo "This deletes the instance $INSTANCE and its disk (audit logs and recordings on it included),"
  echo "releases $IP, and removes the firewall group and key pair. It cannot be undone."
  read -r -p "Type the region ($REGION) to go ahead: " answer
  [ "$answer" = "$REGION" ] || die "not deleted"
  aws ec2 terminate-instances --instance-ids "$INSTANCE" >/dev/null
  aws ec2 wait instance-terminated --instance-ids "$INSTANCE"
  aws ec2 release-address --allocation-id "$ALLOC" || true
  aws ec2 delete-security-group --group-id "$SG" || true
  aws ec2 delete-key-pair --key-name "$NAME" || true
  rm -f "$KEY" "$STATE"
  echo "deleted"
}

case "${1:-help}" in
  launch|push|status|codes|stop|start|ssh|logs|budget|destroy) c=$1; shift; "cmd_$c" "$@" ;;
  *) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0" ;;
esac
