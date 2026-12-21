#!/bin/sh
# infra-agent installer, served by an infra-hub at GET /install. It holds no secret. Use it on a Debian or Ubuntu host that
# is already on the tailnet, as root:
#
#   curl -fsSk --pinnedpubkey <pin> https://<hub>:11883/install | sudo sh -s -- <ih1 token> <inventory-host-name> --release=vX.Y.Z \
#     --sigstore-repo-id=<id> --sigstore-owner-id=<id> [--floor="<commit> <unix time>"] [--hub] [--force]
#
# What it does: installs what the agent's runs need if it is missing (ansible-core, git, openssh-client, age, curl, openssl,
# ca-certificates through apt; sops from its GitHub release, checked against the release's checksums file), creates
# /etc/infra (0700) and /etc/infra/age.key (and prints its public key), writes /etc/infra/agent.env (0600; token, host, mode,
# the Sigstore identity IDs), installs the infra-agent of the named release (checked against the release's SHA256SUMS) and
# the systemd unit. It does NOT start the agent. --release is the tag the infra repository pins (infra_hub_release), so a
# new host starts on the version the others run.
# The two Sigstore IDs are the numeric GitHub IDs of the infra repository and of its owner that the signing certificate
# must carry. They come from the administrator on the command line and not from the hub (the hub is not trusted to say who
# signs). Without them the agent refuses to start and the script prints what is missing.
# --floor="<commit> <unix time>" seeds /var/lib/infra/applied, the agent's forward-only floor, when that file is missing: a new
# host has no record of what is current, so without it any validly signed bundle is accepted, however old.
# With --hub it also writes github_known_hosts and the GitHub fallback repository (hub hosts only). No deploy key is made:
# the hub's GitHub fallback uses the infra-hub GitHub App, whose private key the first agent run writes from the host's
# SOPS file (infra_hub_github_app_key).
# It is safe to run again. It never replaces an existing age.key or a different agent.env unless --force is given (the old
# file is kept as <file>.bak-<time>); with --force it replaces them.
#
# The whole script is one function that is called at the end, so that a command that reads standard input cannot eat
# the rest of a script that is piped into sh; every command that might read it gets /dev/null as well.

main() {
    set -eu
    umask 022

    sops_version=3.13.3 # keep in sync with sops_version in the infra repository (inventory/group_vars/all.yml)
    agent_repo=https://github.com/KazuhaHub/rackbook/releases
    sops_repo=https://github.com/getsops/sops/releases/download
    lib_dir=/usr/local/lib/infra-agent
    etc_dir=/etc/infra
    github_repo=git@github.com:KazuhaHub/infra.git
    # GitHub's published ed25519 host key (SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU, see https://api.github.com/meta).
    github_host_key='github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'

    usage() {
        echo "usage: sh -s -- <ih1 token> <inventory host name> --release=vX.Y.Z --sigstore-repo-id=<id> --sigstore-owner-id=<id> [--floor='<commit> <unix time>'] [--hub] [--force]" >&2
        exit 2
    }
    die() {
        echo "install: $*" >&2
        exit 1
    }
    say() { echo "install: $*"; }

    token=${1:-}
    host=${2:-}
    if [ -z "$token" ] || [ -z "$host" ]; then usage; fi
    shift 2
    hub=0
    force=0
    tag=""
    repo_id=""
    owner_id=""
    floor=""
    for arg in "$@"; do
        case $arg in
        --release=*) tag=${arg#--release=} ;;
        --sigstore-repo-id=*) repo_id=${arg#--sigstore-repo-id=} ;;
        --sigstore-owner-id=*) owner_id=${arg#--sigstore-owner-id=} ;;
        --floor=*) floor=${arg#--floor=} ;;
        --hub) hub=1 ;;
        --force) force=1 ;;
        *) usage ;;
        esac
    done
    case $token in
    ih1.?*) ;;
    *) die "the first argument is not an ih1. join token" ;;
    esac
    [ -n "$tag" ] || usage
    # grep below checks line by line, so a value with a second line is refused first.
    nl='
'
    case "$token$host$tag$repo_id$owner_id$floor" in
    *"$nl"*) die "an argument has a line break" ;;
    esac
    printf '%s\n' "$tag" | grep -Eq '^v[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$' || die "--release must be a tag like v0.16.0"
    # The two Sigstore IDs go together; each is a plain GitHub numeric ID (the agent accepts the same shape).
    if [ -n "$repo_id$owner_id" ]; then
        [ -n "$repo_id" ] && [ -n "$owner_id" ] || die "give both --sigstore-repo-id and --sigstore-owner-id, or neither"
        printf '%s\n' "$repo_id" | grep -Eq '^[1-9][0-9]{0,18}$' || die "--sigstore-repo-id must be a number"
        printf '%s\n' "$owner_id" | grep -Eq '^[1-9][0-9]{0,18}$' || die "--sigstore-owner-id must be a number"
    fi
    if [ -n "$floor" ]; then
        printf '%s\n' "$floor" | grep -Eq '^[0-9a-f]{7,64} [0-9]{1,12}$' || die "--floor must be '<commit> <unix time>'"
    fi
    [ "${#token}" -le 16384 ] || die "the join token is too long"
    printf '%s\n' "${token#ih1.}" | grep -Eq '^[A-Za-z0-9_-]+$' || die "the join token has characters that are not allowed"
    printf '%s\n' "$host" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' || die "the host name has characters that are not allowed"
    [ "$(id -u)" = 0 ] || die "run as root (sudo sh -s -- ...)"
    [ "$(uname -s)" = Linux ] || die "Linux only"
    command -v apt-get >/dev/null 2>&1 || die "this installer supports Debian and Ubuntu (apt) only"
    case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) die "unsupported architecture $(uname -m)" ;;
    esac

    # The new agent.env, built first so that a refusal below changes nothing.
    new_env=$(mktemp)
    work=$(mktemp -d)
    trap 'rm -rf "$work" "$new_env"' EXIT
    {
        echo "INFRA_AGENT_TOKEN=$token"
        echo "INFRA_AGENT_HOST=$host"
        echo "INFRA_AGENT_MODE=apply"
        if [ -n "$repo_id" ]; then
            echo "INFRA_AGENT_SIGNATURE=sigstore"
            echo "INFRA_AGENT_SIGSTORE_REPO_ID=$repo_id"
            echo "INFRA_AGENT_SIGSTORE_OWNER_ID=$owner_id"
        fi
        if [ "$hub" = 1 ]; then echo "INFRA_AGENT_GITHUB_REPO=$github_repo"; fi
    } >"$new_env"
    if [ -e "$etc_dir/agent.env" ] && [ "$force" = 0 ] && ! cmp -s "$new_env" "$etc_dir/agent.env"; then
        die "$etc_dir/agent.env exists and differs from what this run would write; look at it, or run again with --force (the old file is kept as agent.env.bak-<time>)"
    fi
    stamp=$(date +%Y%m%d%H%M%S)
    backup() { # a file that --force is about to replace
        if [ -e "$1" ]; then cp -p "$1" "$1.bak-$stamp"; fi
    }

    # 1. Packages: only what is missing.
    pkgs=""
    need() { # command, package
        command -v "$1" >/dev/null 2>&1 || pkgs="$pkgs $2"
    }
    need ansible-playbook ansible-core
    need git git
    need ssh openssh-client
    need age-keygen age
    need curl curl
    need openssl openssl
    [ -e /etc/ssl/certs/ca-certificates.crt ] || pkgs="$pkgs ca-certificates"
    if [ -n "$pkgs" ]; then
        say "installing:$pkgs"
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq </dev/null
        # shellcheck disable=SC2086
        apt-get install -y -qq $pkgs </dev/null >/dev/null
    fi

    # 2. sops, from its GitHub release; the checksum comes from the same release (sops-vX.Y.Z.checksums.txt).
    if ! command -v sops >/dev/null 2>&1; then
        say "installing sops $sops_version"
        sops_file=sops-v$sops_version.linux.$arch
        curl -fsSL --max-time 120 -o "$work/sops" "$sops_repo/v$sops_version/$sops_file" </dev/null
        curl -fsSL --max-time 60 -o "$work/sops.sums" "$sops_repo/v$sops_version/sops-v$sops_version.checksums.txt" </dev/null
        want=$(grep " [*]\{0,1\}$sops_file\$" "$work/sops.sums" | head -n 1 | cut -d' ' -f1)
        [ -n "$want" ] || die "no checksum for $sops_file in the sops release"
        [ "$(sha256sum "$work/sops" | cut -d' ' -f1)" = "$want" ] || die "the sops download does not match its checksum"
        install -m 755 "$work/sops" /usr/local/bin/sops
    fi

    # 3. /etc/infra and the age key.
    install -d -m 700 "$etc_dir"
    install -d -m 700 /var/lib/infra
    if [ -e "$etc_dir/age.key" ] && [ "$force" = 1 ]; then
        backup "$etc_dir/age.key"
        rm -f "$etc_dir/age.key"
        say "the old age key was kept as $etc_dir/age.key.bak-$stamp"
    fi
    if [ -e "$etc_dir/age.key" ]; then
        say "$etc_dir/age.key exists, kept"
    else
        (umask 077 && age-keygen -o "$etc_dir/age.key" >/dev/null 2>&1 </dev/null)
    fi
    chmod 600 "$etc_dir/age.key"
    age_pub=$(age-keygen -y "$etc_dir/age.key" </dev/null)

    # 4. agent.env.
    if [ -e "$etc_dir/agent.env" ] && ! cmp -s "$new_env" "$etc_dir/agent.env"; then
        backup "$etc_dir/agent.env"
    fi
    install -m 600 "$new_env" "$etc_dir/agent.env"

    # 5. Hub hosts: GitHub's host key (the GitHub fallback's repository is in agent.env). No deploy key: the fallback uses the
    # infra-hub GitHub App, whose private key the first agent run writes from the host's SOPS file.
    if [ "$hub" = 1 ]; then
        printf '%s\n' "$github_host_key" >"$etc_dir/github_known_hosts"
        chmod 644 "$etc_dir/github_known_hosts"
    fi

    # The agent's forward-only floor on a fresh host: only when there is no record yet.
    if [ -n "$floor" ] && [ ! -e /var/lib/infra/applied ]; then
        printf '%s\n' "$floor" >/var/lib/infra/applied
        chmod 600 /var/lib/infra/applied
    fi

    # 6. infra-agent, from the release named by --release.
    dir=$lib_dir/$tag
    if [ ! -x "$dir/infra-agent" ]; then
        say "downloading infra-agent $tag"
        curl -fsSL --max-time 180 -o "$work/infra-agent-linux-$arch" "$agent_repo/download/$tag/infra-agent-linux-$arch" </dev/null ||
            die "release $tag has no infra-agent for $arch (the first release here that carries the agent is v0.16.0)"
        curl -fsSL --max-time 60 -o "$work/SHA256SUMS" "$agent_repo/download/$tag/SHA256SUMS" </dev/null ||
            die "release $tag has no SHA256SUMS"
        (cd "$work" && grep " [*]\{0,1\}infra-agent-linux-$arch\$" SHA256SUMS | sha256sum -c --quiet -) ||
            die "the infra-agent download does not match the release's SHA256SUMS"
        chmod 755 "$work/infra-agent-linux-$arch"
        "$work/infra-agent-linux-$arch" version >/dev/null </dev/null || die "the downloaded infra-agent does not run"
        install -d -m 755 "$lib_dir" "$dir"
        install -m 755 "$work/infra-agent-linux-$arch" "$dir/infra-agent"
    fi
    ln -sfn "$dir/infra-agent" "$lib_dir/infra-agent.new"
    mv -T "$lib_dir/infra-agent.new" "$lib_dir/infra-agent"

    # 7. The unit (docs/fleet/infra-agent.service, with the stable path of the binary). Not started.
    unit=/etc/systemd/system/infra-agent.service
    cat >"$work/unit" <<'UNIT'
# Example unit for infra-agent. Copy it to /etc/systemd/system/infra-agent.service, then:
#   systemctl daemon-reload && systemctl enable --now infra-agent
# The settings are in /etc/infra/agent.env (the default of --env-file) (docs/fleet/agent.md); the agent reads that file itself.
[Unit]
Description=infra-agent (fetch, verify and apply the config bundle, report)
Documentation=https://github.com/KazuhaHub/rackbook/blob/main/docs/fleet/agent.md
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/infra-agent run
Restart=always
RestartSec=30
# On stop systemd sends SIGTERM to the agent only (KillMode=mixed). The agent then sends SIGTERM to ansible's process
# group and SIGKILL to it after 30 s; the 60 s here leave room for that, and only then does systemd kill what is left.
TimeoutStopSec=60
KillMode=mixed

# Hardening. ansible has to be able to change anything on the host (packages, /etc, services, users, kernel settings,
# mounts), so this unit takes away nothing that a configuration run may need:
#   - no ProtectSystem, ProtectHome, PrivateTmp, ReadWritePaths or other file system sandboxing: ansible's writes would
#     fail or land in a private copy of the file system;
#   - no User=: root is required;
#   - no capability bounding, RestrictAddressFamilies or SystemCallFilter: tasks may need any of them.
# NoNewPrivileges is the systemd default (no); it is written out so that nobody switches it on: tasks run sudo and
# other setuid programs, and some roles install setuid files, all of which NoNewPrivileges=yes would break.
NoNewPrivileges=no
# The agent opens no listening port. Logs go to the journal (stderr); nothing writes log files.
StandardOutput=journal
StandardError=journal
SyslogIdentifier=infra-agent
# ansible needs a HOME and a PATH that finds ansible-playbook, git and sops.
Environment=HOME=/root
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

[Install]
WantedBy=multi-user.target
UNIT
    sed -i "s|^ExecStart=.*|ExecStart=$lib_dir/infra-agent run|" "$work/unit"
    if [ -e "$unit" ] && ! cmp -s "$work/unit" "$unit" && [ "$force" = 0 ]; then
        say "$unit exists and differs, kept (--force replaces it)"
    else
        if [ -e "$unit" ] && ! cmp -s "$work/unit" "$unit"; then backup "$unit"; fi
        install -m 644 "$work/unit" "$unit"
        if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload </dev/null || true; fi
    fi

    cat <<EOF

install: done. infra-agent $tag is installed for host "$host" and is NOT running.

Age public key of this host (register it in the infra repository):
  $age_pub
EOF
    if [ -z "$repo_id" ]; then
        cat <<EOF

NOTE: no --sigstore-repo-id and --sigstore-owner-id were given, so $etc_dir/agent.env has no Sigstore identity and the
agent will not start. Run this script again with both (the numeric GitHub IDs of the infra repository and of its
owner, from you and not from the hub), or add these lines to $etc_dir/agent.env:
  INFRA_AGENT_SIGNATURE=sigstore
  INFRA_AGENT_SIGSTORE_REPO_ID=<gh api repos/KazuhaHub/infra -q .id>
  INFRA_AGENT_SIGSTORE_OWNER_ID=<gh api users/KazuhaHub -q .id>
EOF
    fi
    if [ ! -e /var/lib/infra/applied ]; then
        cat <<EOF

NOTE: no --floor was given: the first bundle is trusted by its signature only (any validly signed bundle, however old).
EOF
    fi
    if [ "$hub" = 1 ]; then
        cat <<EOF

Hub host: no deploy key is made. Put infra_hub_github_app_key (the infra-hub GitHub App's private key) into this host's
SOPS file; the first agent run writes it. Until then check-config reports the missing GitHub key.
EOF
    fi
    cat <<EOF

Next steps:
  1. In the infra repository add "$host" to the inventory (inventory/hosts.yml, inventory/host_vars/$host.yml with
     age_public_key set to the key above) and to .sops.yaml, create secrets/$host.sops.yaml, and merge. Wait until CI
     has signed the new bundle.
  2. Check:  $lib_dir/infra-agent check-config
  3. Apply:  $lib_dir/infra-agent run --once
     This run applies the configuration, which takes over the unit and starts the agent (systemctl enable --now
     infra-agent does the same for the agent alone).
EOF
}

main "$@"
