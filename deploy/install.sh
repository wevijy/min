#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# TASK-876: a Min node on a server in one line, and its menu afterwards.
#
#   bash <(curl -fsSL <release url>/install.sh)      install, then print the QR
#   bash install.sh --file ./min                     the same with a file built by hand
#   min-node                                         the menu of an installed node
#
# What it leaves on the server: the program in /usr/local/lib/min-node, this
# script as /usr/local/bin/min-node, a systemd service that runs without root,
# its settings in /etc/min-node and the node itself in /var/lib/min-node.
# There is no web panel: it would be one more door into the server.
#
# A downloaded build runs only after its checksum is found in SHA256SUMS and
# that file carries a signature of each release key below. The words go to
# stderr; stdout carries the node's link and nothing else. With --machine it
# carries lines for a program instead.
# pipefail: hence `grep > /dev/null` below and no `grep -q` after a pipe — it
# leaves early, and the writer dies of SIGPIPE.
set -euo pipefail
# The service user has to read the program and its settings, whatever root's
# own umask is; what is secret sits in directories closed by their mode.
umask 022

# Where the releases are and the keys they are signed with, in one line:
# `ssh-ed25519 … ssh-rsa … ml-dsa-65 …` (deploy/release-keys.sh line). The
# variables are for a mirror of one's own and for the tests; one of them set to
# nothing means that there are no releases, and then only --file installs.
RELEASE_URL="${MIN_NODE_URL-https://github.com/wevijy/min/releases/latest/download}"
RELEASE_KEY="${MIN_NODE_KEY-ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILPp33V09UfOWuOr99BzcPcofEdogLrwac11M5EhI+zO ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDJrYEWBrMpiFFJwmS/Alh0wP5A5dVw5/q46ijkzbgqDv7mh/uXX0liFiWJJSzJCF29iicY/7lGCJT8S+Df9NYjsRA3v4Bnl8PSDVpHsZfkIaO10mp003LrHUawIt7xe/AwrYU2n+iydLhLTOTpAKcbqpjCMtl/bkkl5746BCb7n5AhPr6DF5tJvobcNbjylAEEavkcM1/ll3q60l8lJ4T/wTLLPepSMn6GPyocNyy2aBIXr1E5s+dR7oYxoL+yG+Olcb0Mzn7ECp1/2iuJkqqnJid9fq8umZA4JNGOR/BuicXZihV6rFhPEAwVCHflyWGJTqqCxWGgtgVjKnzYUGYfmBFXAetOmvkd/KFWBcaoMyvOv9Zbqs8J9TWhe2jHvgC2A02a6NBgtoxk7Fdm7R0mEZm8p4ysMmkKJWbiZ9xAy4uyjAkQaoa5lEixrtapfCBJahZi8GB527la9mO5U54jMn4OOr9A1CNrGvVZcrpWIWYqUA9asz95weXmQb1GuXvKC87/Wn854pqrepRQI3Bp3Iuel459Xn6VZQ/Z1DV8KYzkORAHvmLshb7DOvQx6Zg3W/qUgcP6VzeBr3XjYfmYHrXmo6iOwf/M478Mozer9IB01AQKaWkQ0XbCJobFINs/xtSdQYur8di02VRg4jpLWi92CIm1aHNDf53ejZYs3Q== ml-dsa-65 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}"
SIGN_NAMESPACE="min-node"
SIGN_IDENTITY="min-release"

LIB_DIR=/usr/local/lib/min-node
BIN="$LIB_DIR/min"
CMD=/usr/local/bin/min-node
CONF_DIR=/etc/min-node
CONF="$CONF_DIR/node.conf"
ARGS_ENV="$CONF_DIR/args.env"
STATE=/var/lib/min-node
STATE_REAL=/var/lib/private/min-node
SERVICE=min-node
UNIT="/etc/systemd/system/$SERVICE.service"
# How long a started node may take to answer on its port.
START_WAIT_SECS=30
# One installation at a time; a second one waits this long for the first.
LOCK=/run/min-node-install.lock
LOCK_WAIT_SECS=300

UI=en
ASSUME_YES=0
MACHINE=0
# 1 while an installation has put something in place and has not ended.
UNFINISHED=0
FILE=""
FILE_SHA256=""
ROLE=""
HOST=""
PORT=""
PURGE=0
RELEASE=""
WORK=""

# ---- words ------------------------------------------------------------

t() { if [ "$UI" = ru ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
# Nobody may be listening any more; that is no reason to stop.
say() { { t "$1" "$2"; echo; } >&2 || true; }

# A line for the program that started this, on the real stdout (8): it reaches
# there from a `$(…)` too.
event() { [ "$MACHINE" = 0 ] || printf '%s\n' "$1" >&8 || true; }

# die EN RU [NAME]: the name of the reason is for a program and never changes.
die() {
  printf '\n' >&2 || true
  say "Error: $1" "Ошибка: $2"
  event "error ${3:-other}"
  [ -z "$WORK" ] || : > "$WORK/said"
  exit 1
}

# Whatever ends the script: an installation cut short is taken back whole.
finish() {
  local rc=$?
  trap '' HUP INT TERM PIPE
  if [ "$UNFINISHED" = 1 ]; then clean_up; fi || true
  [ $rc = 0 ] || [ -e "$WORK/said" ] || event "error other"
  rm -rf "$WORK"
}

# The script itself may come through a pipe, so answers are read from the
# terminal and never from stdin.
interactive() { [ "$ASSUME_YES" = 0 ] && { : < /dev/tty; } 2>/dev/null; }

ask() { # ask EN RU -> the answer in $REPLY
  t "$1" "$2" >&2
  REPLY=""
  IFS= read -r REPLY < /dev/tty || true
}

# yes_no DEFAULT EN RU: the default is also the answer when nobody can be asked.
yes_no() {
  local default="$1" hint="[y/N]"
  [ "$default" = y ] && hint="[Y/n]"
  if ! interactive; then [ "$default" = y ]; return; fi
  while :; do
    ask "$2 $hint " "$3 $hint "
    case "${REPLY:-$default}" in
      y | Y | yes | д | Д | да | Да) return 0 ;;
      n | N | no | н | Н | нет | Нет) return 1 ;;
    esac
  done
}

# ---- settings ---------------------------------------------------------

conf_get() { [ -f "$CONF" ] && sed -n "s/^$1=//p" "$CONF" || true; }

conf_set() { # conf_set NAME VALUE
  case "$2" in *$'\n'*) die "a setting is one line: $1" "настройка — одна строка: $1" usage ;; esac
  mkdir -p "$CONF_DIR"
  local rest=""
  [ -f "$CONF" ] && rest="$(sed "/^$1=/d" "$CONF")"
  { [ -z "$rest" ] || printf '%s\n' "$rest"; printf '%s=%s\n' "$1" "$2"; } > "$CONF.new"
  mv "$CONF.new" "$CONF"
}

check_role() { case "$1" in relay | mail) ;; *) die "the role is relay or mail" "роль — relay или mail" usage ;; esac; }
valid_port() { [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$1" -le 65535 ]; }
check_port() {
  valid_port "$1" ||
    die "the port is a number from 1 to 65535" "порт — число от 1 до 65535" usage
}
check_host() {
  # It becomes an argument of the service: no spaces, no leading dash.
  local shape='^[][A-Za-z0-9:][][A-Za-z0-9.:_-]*$'
  [[ "$1" =~ $shape ]] ||
    die "this is not an IP address or a domain name: $1" "это не IP-адрес и не домен: $1" usage
}

# The service reads its flags from here; `min serve` remembers the rest.
write_args() {
  local args host port
  args="--role $(conf_get ROLE)"
  host="$(conf_get HOST)"; port="$(conf_get PORT)"
  [ -z "$host" ] || args+=" --host $host"
  [ -z "$port" ] || args+=" --port $port"
  printf 'MIN_NODE_ARGS=%s\n' "$args" > "$ARGS_ENV"
}

pick_language() {
  local saved; saved="$(conf_get UI)"
  if [ -n "$saved" ]; then UI="$saved"; return; fi
  case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in ru*) UI=ru; return ;; esac
  if interactive; then
    printf '1) English\n2) Русский\n[1] ' >&2
    local answer=""
    IFS= read -r answer < /dev/tty || true
    [ "$answer" != 2 ] || UI=ru
  fi
}

# ---- the program ------------------------------------------------------

fetch() { # fetch URL FILE
  if command -v curl > /dev/null; then
    curl -fsSL --retry 2 --connect-timeout 15 -o "$2" "$1"
  elif command -v wget > /dev/null; then
    wget -q -T 15 -O "$2" "$1"
  else
    die "curl or wget is needed" "нужен curl или wget" no-tool
  fi || die "could not download $1" "не скачалось: $1" download
}

arch() {
  case "$(uname -m)" in
    x86_64 | amd64) echo x86_64 ;;
    aarch64 | arm64) echo aarch64 ;;
    *) die "there is no build for $(uname -m)" "для $(uname -m) сборки нет" arch ;;
  esac
}

listed_sum() { awk -v f="$1" '$2 == f || $2 == "*" f { print $1 }' "$WORK/SHA256SUMS"; }

check_sum() { # check_sum FILE EXPECTED
  local got; got="$(sha256sum "$1" | cut -d' ' -f1)"
  [ -n "$2" ] && [ "$got" = "$2" ] ||
    die "the checksum of the file does not match, nothing is installed" \
      "контрольная сумма файла не совпала, ничего не установлено" checksum
}

wrong_signature() {
  die "the signature of the release is wrong, nothing is installed" \
    "подпись сборки неверна, ничего не установлено" signature
}

# check_mldsa KEY SIGNATURE: 0 right, 1 wrong, 2 nothing here can tell. The
# program installed before knows ML-DSA; without one it takes OpenSSL 3.5.
check_mldsa() {
  local key="$WORK/ml-dsa-65.der"
  printf '%s' "$1" | base64 -d > "$key" 2> /dev/null || return 1
  if [ -x "$BIN" ] && "$BIN" verify-release --help > /dev/null 2>&1; then
    "$BIN" verify-release --key "$key" --signature "$2" "$WORK/SHA256SUMS" > /dev/null 2>&1 || return 1
  elif openssl list -signature-algorithms 2> /dev/null | grep -i ML-DSA-65 > /dev/null; then
    openssl pkeyutl -verify -pubin -keyform DER -inkey "$key" -rawin -in "$WORK/SHA256SUMS" \
      -sigfile "$2" > /dev/null 2>&1 || return 1
  else
    return 2
  fi
}

# Every key of RELEASE_KEY has to have signed $WORK/SHA256SUMS, so a release is
# not forged by breaking one kind of cryptography. A signature that is missing
# stops the installation even where nothing can check it.
check_signatures() {
  local kind file ssh=0 got=0
  # shellcheck disable=SC2086 # words of a line without globs: base64
  set -- $RELEASE_KEY
  while [ $# -gt 0 ]; do
    kind="$1" file="$WORK/$1.sig"
    [ $# -ge 2 ] || wrong_signature
    fetch "$RELEASE_URL/SHA256SUMS.$kind.sig" "$file"
    case "$kind" in
      ssh-ed25519 | ssh-rsa)
        printf '%s %s %s\n' "$SIGN_IDENTITY" "$kind" "$2" > "$WORK/signers"
        ssh-keygen -Y verify -f "$WORK/signers" -I "$SIGN_IDENTITY" -n "$SIGN_NAMESPACE" \
          -s "$file" < "$WORK/SHA256SUMS" > /dev/null 2>&1 || wrong_signature
        ssh=1
        ;;
      ml-dsa-65)
        got=0; check_mldsa "$2" "$file" || got=$?
        [ "$got" != 1 ] || wrong_signature
        [ "$got" != 2 ] ||
          say "The post-quantum signature is not checked: that takes OpenSSL 3.5. The others are right." \
            "Постквантовая подпись не проверена: для неё нужен OpenSSL 3.5. Остальные верны."
        ;;
      *) wrong_signature ;;
    esac
    shift 2
  done
  [ "$ssh" = 1 ] || wrong_signature
}

# The program to install in $WORK/min, and this script in $WORK/install.sh
# when there is one: from --file, or downloaded and checked.
get_program() {
  if [ -n "$FILE" ]; then
    [ -f "$FILE" ] || die "no such file: $FILE" "нет такого файла: $FILE" usage
    cp -- "$FILE" "$WORK/min"
    [ -z "$FILE_SHA256" ] || check_sum "$WORK/min" "$FILE_SHA256"
    # Run as `bash install.sh`, the script is a file; from a pipe it is not.
    if [ -f "$0" ] && [ ! "$0" -ef "$CMD" ]; then cp -- "$0" "$WORK/install.sh"; fi
  else
    [ -n "$RELEASE_URL" ] && [ -n "$RELEASE_KEY" ] ||
      die "there are no published builds yet; build the program (deploy/README.md) and pass --file ./min" \
        "готовых сборок пока нет; соберите программу (deploy/README.ru.md) и укажите --file ./min" no-release
    command -v ssh-keygen > /dev/null ||
      die "ssh-keygen is needed to check the signature (package openssh-client)" \
        "для проверки подписи нужен ssh-keygen (пакет openssh-client)" no-tool
    local name; name="min-linux-$(arch)"
    say "Downloading…" "Скачиваю…"
    event "step download"
    fetch "$RELEASE_URL/SHA256SUMS" "$WORK/SHA256SUMS"
    check_signatures
    # The signed number of the release: an old one, signed as rightly as the
    # new, must not bring an old hole back.
    RELEASE="$(awk '$1 == "release" { print $2 }' "$WORK/SHA256SUMS")"
    [[ "$RELEASE" =~ ^[0-9]{1,18}$ ]] || die "the release has no number" "у выпуска нет номера" signature
    [ "$RELEASE" -ge "$(conf_get RELEASE | grep . || echo 0)" ] ||
      die "this release is older than the installed one" "этот выпуск старше установленного" old-release
    fetch "$RELEASE_URL/$name" "$WORK/min"
    event "step verify"
    check_sum "$WORK/min" "$(listed_sum "$name")"
    fetch "$RELEASE_URL/install.sh" "$WORK/install.sh"
    check_sum "$WORK/install.sh" "$(listed_sum install.sh)"
    say "The signatures and the checksum are right." "Подписи и контрольная сумма верны."
  fi
  chmod 755 "$WORK/min"
  version_of "$WORK/min" > /dev/null ||
    die "this file does not run on this server" "этот файл не запускается на этом сервере" does-not-run
}

version_of() { "$1" --version 2> /dev/null | awk '{ print $2 }' | grep .; }

put_program() {
  mkdir -p "$LIB_DIR"
  # A rename: a running program cannot be written over.
  install -m 755 "$WORK/min" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
  if [ -f "$WORK/install.sh" ]; then
    # The release it came from goes along, so that `update` finds it again.
    install -m 755 "$WORK/install.sh" "$CMD.new"
    mv -f "$CMD.new" "$CMD"
  fi
}

# ---- the service ------------------------------------------------------

write_unit() {
  cat > "$UNIT" << UNIT_END
[Unit]
Description=Min node
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=exec
EnvironmentFile=$ARGS_ENV
Environment=HOME=$STATE
ExecStart=$BIN serve --home $STATE \$MIN_NODE_ARGS
Restart=always
RestartSec=5
# The link is in $STATE/link.txt; the journal does not need it.
StandardOutput=null
StandardError=journal

DynamicUser=yes
StateDirectory=$SERVICE
StateDirectoryMode=0700
UMask=0077
LimitNOFILE=65536
# A port below 1024 (443), and nothing else of root's.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
UNIT_END
  systemctl daemon-reload
}

# The state directory belongs to the service, this script is root: whatever
# lies there may be planted by a node taken over. So nothing in it is followed
# (`nofollow` is decided by the open itself, no race) or waited for (a FIFO),
# and what is read counts only when all of it has the expected shape.
read_state() { dd if="$STATE_REAL/$1" iflag=nofollow,nonblock bs=4096 count=1 2> /dev/null | tr -d '\0' || true; }

node_link() {
  local link shape='^min://node[?][][A-Za-z0-9._~%&=:-]+$'
  link="$(read_state link.txt)"
  [[ ! "$link" =~ $shape ]] || printf '%s\n' "$link"
}
link_port() {
  local port; port="$(node_link | sed -n 's/.*[?&]p=\([0-9]*\).*/\1/p')"
  ! valid_port "$port" || printf '%s\n' "$port"
}

kept_port() { # the port that goes with the kept keys, if it is one
  local port; port="$(read_state port)"
  ! valid_port "$port" || printf '%s\n' "$port"
}
keep_port() { # keep_port PORT: only with the service stopped
  local new
  valid_port "$1" && [ -d "$STATE_REAL" ] && [ ! -L "$STATE_REAL" ] || return 0
  new="$(mktemp "$STATE_REAL/.port.XXXXXX")"
  printf '%s\n' "$1" > "$new"
  chown --reference="$STATE_REAL" "$new"
  # Takes the place of the entry, whatever it is, and never goes through it.
  mv -fT "$new" "$STATE_REAL/port" || rm -f "$new"
}

port_answers() { # the node itself listens, not merely "the process is alive"
  local addr
  for addr in 127.0.0.1 ::1; do
    if (exec 3<> "/dev/tcp/$addr/$1") 2> /dev/null; then return 0; fi
  done
  return 1
}

# Another program may be the one that answers on the port: the node then
# exits at once, so its process has to be the same a moment later.
stays_up() {
  local pid; pid="$(systemctl show -p MainPID --value "$SERVICE")"
  systemctl is-active --quiet "$SERVICE" && sleep 1 && systemctl is-active --quiet "$SERVICE" &&
    [ "$pid" != 0 ] && [ "$pid" = "$(systemctl show -p MainPID --value "$SERVICE")" ]
}

# The journal from a place in it, not from a time: two starts fit in a second.
log_place() { journalctl -n 0 --show-cursor -o cat 2> /dev/null | sed -n 's/^-- cursor: //p'; }
node_log() { journalctl -u "$SERVICE" ${1:+--after-cursor="$1"} --no-pager -o cat 2> /dev/null || true; }

# (Re)start and wait until the node answers. 1 — it does not, 2 — it found no
# public address and needs one named.
start_node() {
  local since port deadline
  since="$(log_place)"
  systemctl enable --quiet "$SERVICE"
  systemctl restart "$SERVICE" || true
  deadline=$((SECONDS + START_WAIT_SECS))
  while [ $SECONDS -lt $deadline ]; do
    if node_log "$since" | grep "no public address" > /dev/null; then return 2; fi
    port="$(link_port)"
    if [ -n "$port" ] && port_answers "$port" && stays_up; then return 0; fi
    # Tried and failed again: waiting longer changes nothing.
    [ "$(systemctl show -p NRestarts --value "$SERVICE")" -lt 2 ] || break
    sleep 0.5
  done
  node_log "$since" | tail -n 15 >&2
  return 1
}

start_or_die() {
  local rc=0
  start_node || rc=$?
  if [ $rc = 2 ]; then
    say "This server does not know its own public address (it is behind NAT)." \
      "Сервер не знает своего внешнего адреса (он за NAT)."
    if ! interactive; then
      die "pass --host <address of the server>" "укажите --host <адрес сервера>" needs-host
    fi
    ask "Its IP address or domain, as in the hosting panel: " "Его IP-адрес или домен, как в панели хостинга: "
    check_host "$REPLY"
    conf_set HOST "$REPLY"
    write_args
    rc=0
    start_node || rc=$?
  fi
  [ $rc = 0 ] ||
    die "the node did not start, nothing is left installed; its log is above" \
      "узел не запустился, установка отменена; его журнал выше" start
}

# Everything the installation put here, except the node's own directory.
remove_files() {
  systemctl disable --now --quiet "$SERVICE" || true
  rm -f "$UNIT"
  systemctl daemon-reload
  rm -rf "$LIB_DIR" "$CONF_DIR"
  rm -f "$CMD"
}

# After an installation that did not end. The node remembers its port, so a bad
# one must not stay: a new node goes with its directory, kept keys get back the
# port they had.
clean_up() {
  local was port; was="$(conf_get INSTALLING)"; port="$(conf_get KEPT_PORT)"
  close_port
  remove_files
  if [ "$was" = new ]; then
    rm -rf "$STATE_REAL"
    rm -f "$STATE"
  else
    keep_port "$port"
  fi
}

# ---- the firewall -----------------------------------------------------

firewall() { # which one is on
  if command -v ufw > /dev/null && LC_ALL=C ufw status 2> /dev/null | grep '^Status: active' > /dev/null; then
    echo ufw
  elif command -v firewall-cmd > /dev/null && firewall-cmd --state > /dev/null 2>&1; then
    echo firewalld
  fi
}

port_allowed() { # port_allowed FIREWALL PORT
  case "$1" in
    ufw) LC_ALL=C ufw status | grep -E "^$2(/tcp)? +ALLOW" > /dev/null ;;
    firewalld) firewall-cmd --permanent --quiet --query-port="$2/tcp" ;;
  esac
}

# Only a port opened here is remembered, so only that one is closed later.
open_port() {
  local fw port
  fw="$(firewall)"; port="$(link_port)"
  [ "$(conf_get OPENED_PORT)" != "$port" ] || return 0
  close_port
  [ -n "$fw" ] || return 0
  ! port_allowed "$fw" "$port" || return 0
  # Written down first: cut between the two, the port is still closed later.
  conf_set OPENED_PORT "$port"
  case "$fw" in
    ufw) ufw allow "$port/tcp" comment 'Min node' > /dev/null ;;
    firewalld) firewall-cmd --permanent --quiet --add-port="$port/tcp"; firewall-cmd --quiet --reload ;;
  esac
  say "Opened port $port in $fw." "Порт $port открыт в $fw."
}

close_port() {
  local port; port="$(conf_get OPENED_PORT)"
  [ -n "$port" ] || return 0
  case "$(firewall)" in
    ufw) ufw delete allow "$port/tcp" > /dev/null || true ;;
    firewalld)
      firewall-cmd --permanent --quiet --remove-port="$port/tcp" || true
      firewall-cmd --quiet --reload || true ;;
  esac
  conf_set OPENED_PORT ""
}

# ---- commands ---------------------------------------------------------

installed() { [ -x "$BIN" ] && [ -f "$UNIT" ]; }
need_installed() { installed || die "the node is not installed" "узел не установлен" not-installed; }

works() { # the service is up and the node answers on its port
  local port; port="$(link_port)"
  systemctl is-active --quiet "$SERVICE" && [ -n "$port" ] && port_answers "$port"
}

# What an installation gives at the end, the first time and any other.
give_link() {
  if [ "$MACHINE" = 0 ]; then cmd_link; return; fi
  event "link $(node_link)"
  (cmd_protect) || true
}

already_installed() {
  event "already $(conf_get ROLE)"
  say "The node is already installed; its menu: min-node" "Узел уже установлен; его меню: min-node"
  works || start_node ||
    die "the node is installed but does not start; its log is above" \
      "узел установлен, но не запускается; его журнал выше" start
  give_link
}

cmd_install() {
  # Started by a program or over a line that broke, it goes on to the end: the
  # next run then finds the node and gives its link.
  interactive || trap '' HUP PIPE
  exec 9> "$LOCK"
  if ! flock -n 9; then
    say "Another installation is running, waiting for it…" "Уже идёт другая установка, жду её…"
    flock -w "$LOCK_WAIT_SECS" 9 || die "another installation is still running" "другая установка всё ещё идёт" busy
  fi
  # Killed outright, the last one could not clean up after itself.
  if [ -n "$(conf_get INSTALLING)" ]; then clean_up; fi
  if installed; then already_installed; return; fi
  [ -z "$ROLE" ] || check_role "$ROLE"
  [ -z "$HOST" ] || check_host "$HOST"
  [ -z "$PORT" ] || check_port "$PORT"
  say "Min node: relays messages for the people you give its link to." \
    "Узел Min: пересылает сообщения тех, кому вы дадите его ссылку."
  get_program
  if [ -z "$ROLE" ]; then
    if yes_no y "Keep sealed messages for people who are offline?" \
      "Хранить запечатанные сообщения для тех, кто не в сети?"; then ROLE=mail; else ROLE=relay; fi
  fi
  UNFINISHED=1
  if [ -d "$STATE_REAL" ]; then
    conf_set INSTALLING kept
    conf_set KEPT_PORT "$(kept_port)"
  else
    conf_set INSTALLING new
  fi
  conf_set UI "$UI"
  conf_set ROLE "$ROLE"
  conf_set HOST "$HOST"
  conf_set PORT "$PORT"
  # A mirror given for the installation serves the updates too.
  conf_set URL "${MIN_NODE_URL:-}"
  conf_set KEY "${MIN_NODE_KEY:-}"
  conf_set RELEASE "$RELEASE"
  write_args
  put_program
  write_unit
  event "step start"
  start_or_die
  event "step firewall"
  open_port
  conf_set INSTALLING ""
  conf_set KEPT_PORT ""
  UNFINISHED=0
  say "
The node works and starts by itself after a reboot.
Scan the code in Min: Settings → Network → Add node → QR." "
Узел работает и сам запускается после перезагрузки.
Отсканируйте код в Min: Настройки → Сеть → Добавить узел → QR."
  give_link
  say "
If the phone does not connect, open TCP port $(link_port) in the hosting panel.
The node's menu: min-node. How to protect the server: min-node protect.
This server sees the IP addresses of those who connect and when; it cannot read messages." "
Если телефон не подключается, откройте TCP-порт $(link_port) в панели хостинга.
Меню узла: min-node. Как защитить сервер: min-node protect.
Сервер видит IP-адреса тех, кто подключается, и когда; читать сообщения он не может."
}

cmd_link() {
  need_installed
  # The program draws the QR from a copy: as root it stays out of the node's
  # own directory.
  mkdir -p "$WORK/link"
  node_link > "$WORK/link/link.txt"
  [ -s "$WORK/link/link.txt" ] || die "the node has no link yet: min-node log" "у узла ещё нет ссылки: min-node log" start
  "$BIN" serve --home "$WORK/link" --show-link
}

cmd_status() {
  need_installed
  local port role; port="$(link_port)"; role="$(conf_get ROLE)"
  if works; then
    say "The node works." "Узел работает."
  else
    say "The node does NOT work: min-node log" "Узел НЕ работает: min-node log"
  fi
  say "Version: $(version_of "$BIN")" "Версия: $(version_of "$BIN")"
  if [ "$role" = mail ]; then
    say "Role: relays and keeps messages for those offline" "Роль: пересылает и хранит сообщения для тех, кто не в сети"
  else
    say "Role: only relays" "Роль: только пересылает"
  fi
  say "Port: ${port:-?}" "Порт: ${port:-?}"
  say "Takes on disk: $(du -sh "$STATE_REAL" 2> /dev/null | cut -f1)" "Занято на диске: $(du -sh "$STATE_REAL" 2> /dev/null | cut -f1)"
}

# A setting changes, the node restarts; when it does not come up, the old
# setting returns.
change() { # change NAME VALUE
  local before; before="$(conf_get "$1")"
  conf_set "$1" "$2"
  write_args
  if ! start_node; then
    conf_set "$1" "$before"
    # An empty value is one `min serve` chose itself; name what it was.
    [ -n "$before" ] || [ "$1" != PORT ] || conf_set PORT "$3"
    write_args
    start_node || true
    die "the node did not start this way; the setting is back as it was" \
      "с такой настройкой узел не запустился; вернул прежнюю"
  fi
  open_port
}

cmd_role() {
  need_installed
  local role="${1:-}"
  if [ -z "$role" ]; then
    if [ "$(conf_get ROLE)" = mail ]; then role=relay; else role=mail; fi
  fi
  check_role "$role"
  change ROLE "$role"
  say "Done. The link has changed: give out the new one." "Готово. Ссылка изменилась: раздавайте новую."
  cmd_link
}

cmd_host() { need_installed; check_host "${1:-}"; change HOST "$1"; cmd_link; }

cmd_port() {
  need_installed
  check_port "${1:-}"
  change PORT "$1" "$(link_port)"
  say "The link has changed: people have to add the node again." "Ссылка изменилась: узел придётся добавить заново."
  cmd_link
}

cmd_update() {
  need_installed
  RELEASE_URL="${MIN_NODE_URL:-$(conf_get URL)}"; RELEASE_URL="${RELEASE_URL:-$DEFAULT_URL}"
  RELEASE_KEY="${MIN_NODE_KEY:-$(conf_get KEY)}"; RELEASE_KEY="${RELEASE_KEY:-$DEFAULT_KEY}"
  get_program
  local old new
  old="$(version_of "$BIN")"; new="$(version_of "$WORK/min")"
  if cmp -s "$WORK/min" "$BIN" && { [ ! -f "$WORK/install.sh" ] || cmp -s "$WORK/install.sh" "$CMD"; }; then
    [ -z "$RELEASE" ] || conf_set RELEASE "$RELEASE"
    say "The latest version is already here: $old." "Уже стоит последняя версия: $old."
    return
  fi
  # A file given by hand has no release number, only its version.
  if [ "$old" != "$new" ] && [ "$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -n 1)" = "$old" ]; then
    die "version $new is older than the installed $old" "версия $new старше установленной $old"
  fi
  cp -p "$BIN" "$WORK/min.before"
  cp -p "$CMD" "$WORK/cmd.before"
  put_program
  write_unit
  if ! start_node; then
    mv -f "$WORK/min.before" "$WORK/min"
    mv -f "$WORK/cmd.before" "$WORK/install.sh"
    put_program
    start_node || true
    die "the new version did not start; $old is back" "новая версия не запустилась; вернул $old"
  fi
  [ -z "$RELEASE" ] || conf_set RELEASE "$RELEASE"
  say "Updated: $old → $new. The link is the same." "Обновлено: $old → $new. Ссылка прежняя."
}

cmd_backup() {
  need_installed
  local out="${1:-/root/min-node-$(date +%Y%m%d-%H%M%S).tar.gz}"
  [ ! -e "$out" ] || die "$out already exists" "$out уже есть"
  # Stopped for the moment of copying: the database is copied whole.
  systemctl stop "$SERVICE"
  local ok=1
  (umask 077; tar -czf "$out" -C "$STATE_REAL" . ) || ok=0
  start_node || true
  [ $ok = 1 ] || die "the copy was not made" "копия не сделана"
  say "The copy: $out. Whoever has it has the node's keys: keep it private." \
    "Копия: $out. В ней ключи узла: никому её не давайте."
  say "On another server: install the node there, then min-node restore <file>." \
    "На другом сервере: установите там узел, затем min-node restore <файл>."
}

cmd_restore() {
  need_installed
  local from="${1:-}"
  [ -f "$from" ] || die "name the file of the copy" "укажите файл копии"
  tar -tzf "$from" 2> /dev/null | grep -x './node.identity' > /dev/null ||
    die "this is not a copy of a node" "это не копия узла"
  yes_no n "The keys of the node on this server will be replaced. Go on?" \
    "Ключи узла на этом сервере будут заменены. Продолжить?" || [ "$ASSUME_YES" = 1 ] || return 0
  mkdir "$WORK/state"
  tar -xzf "$from" --no-same-owner -C "$WORK/state"
  local role=relay
  # A copy made on a node taken over: its role may be a link or a FIFO too.
  ! { [ -f "$WORK/state/role" ] && [ ! -L "$WORK/state/role" ] && grep -qx mail "$WORK/state/role"; } || role=mail
  # The address is this server's own: the one in the copy may be the old server's.
  rm -f "$WORK/state/host"
  systemctl stop "$SERVICE"
  mv "$STATE_REAL" "$STATE_REAL.before"
  cp -r "$WORK/state" "$STATE_REAL"
  chown -R root:root "$STATE_REAL" # systemd gives it to the service's user
  chmod 700 "$STATE_REAL"
  conf_set ROLE "$role"
  conf_set PORT ""
  write_args
  if ! start_node; then
    systemctl stop "$SERVICE" || true
    rm -rf "$STATE_REAL"
    mv "$STATE_REAL.before" "$STATE_REAL"
    start_node || true
    die "the node did not start from the copy; the keys are back as they were" \
      "из копии узел не запустился; вернул прежние ключи"
  fi
  rm -rf "$STATE_REAL.before"
  open_port
  say "The node is restored." "Узел восстановлен."
  cmd_link
}

cmd_log() { need_installed; journalctl -u "$SERVICE" -n "${1:-50}" --no-pager >&2; }

cmd_remove() {
  need_installed
  if interactive; then
    yes_no n "Remove the node from this server?" "Удалить узел с этого сервера?" || return 0
    if yes_no n "Delete its keys too? The link will never work again." \
      "Удалить и ключи? Ссылка больше никогда не заработает."; then PURGE=1; fi
  elif [ "$ASSUME_YES" = 0 ]; then
    die "to remove without questions pass --yes" "чтобы удалить без вопросов, добавьте --yes"
  fi
  close_port
  remove_files
  if [ "$PURGE" = 1 ]; then
    rm -rf "$STATE_REAL"
    rm -f "$STATE"
    say "The node and its keys are removed." "Узел и его ключи удалены."
  else
    say "The node is removed. Its keys stay in $STATE_REAL: installed again, it has the same link." \
      "Узел удалён. Ключи остались в $STATE_REAL: после новой установки ссылка будет прежней."
  fi
}

# Advice only: a firewall switched on, or passwords switched off, by a script
# can lock the owner out of their own server.
cmd_protect() {
  local ssh_conf ssh_port pkg="" fw
  if command -v apt-get > /dev/null; then pkg="apt install"
  elif command -v dnf > /dev/null; then pkg="dnf install"; fi
  ssh_conf="$( (sshd -T || /usr/sbin/sshd -T) 2> /dev/null || true)"
  ssh_port="$(printf '%s\n' "$ssh_conf" | awk '$1 == "port" { print $2; exit }')"
  ssh_port="${ssh_port:-22}"
  good() { printf '  ✓ ' >&2; say "$1" "$2"; }
  bad() { printf '  ! ' >&2; say "$1" "$2"; }
  hint() { printf '      %s\n' "$1" >&2; }
  say "The protection of this server (nothing is changed, only advice):" \
    "Защита сервера (ничего не меняю, только советы):"

  if [ -z "$ssh_conf" ]; then
    event "advice ssh unknown"
    bad "SSH settings could not be read" "настройки SSH прочитать не удалось"
  elif printf '%s\n' "$ssh_conf" | grep -Ex '(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication) yes' > /dev/null; then
    event "advice ssh password"
    bad "SSH lets in by password: guessing robots try day and night. Set up a key, check that it lets you in, then:" \
      "SSH пускает по паролю: его круглосуточно подбирают роботы. Настройте вход по ключу, проверьте его, затем:"
    hint "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' > /etc/ssh/sshd_config.d/00-keys-only.conf && systemctl reload ssh || systemctl reload sshd"
    if systemctl is-active --quiet fail2ban || systemctl is-active --quiet crowdsec || systemctl is-active --quiet sshguard; then
      event "advice guessing blocked"
      good "password guessing is blocked (fail2ban or the like)" "подбор пароля блокируется (fail2ban или подобное)"
    else
      event "advice guessing open pkg=${pkg%% *}"
      bad "until then block the guessing with fail2ban:" "а до тех пор блокируйте подбор с fail2ban:"
      [ -z "$pkg" ] || hint "$pkg fail2ban && systemctl enable --now fail2ban"
    fi
  else
    event "advice ssh key"
    good "SSH lets in by key only" "SSH пускает только по ключу"
  fi

  fw="$(firewall)"
  if [ -n "$fw" ]; then
    event "advice firewall on"
    good "the firewall is on ($fw)" "файрвол включён ($fw)"
  else
    event "advice firewall off pkg=${pkg%% *} ssh_port=$ssh_port node_port=$(link_port)"
    bad "ufw and firewalld are off. First let SSH in, or you lock yourself out:" \
      "ufw и firewalld выключены. Сначала разрешите SSH, иначе закроете вход себе:"
    if [ "$pkg" = "dnf install" ]; then
      hint "dnf install firewalld && systemctl enable --now firewalld"
      hint "firewall-cmd --permanent --add-port=$ssh_port/tcp --add-port=$(link_port)/tcp && firewall-cmd --reload"
    else
      hint "${pkg:-apt install} ufw && ufw allow $ssh_port/tcp && ufw allow $(link_port)/tcp && ufw enable"
    fi
  fi

  if systemctl is-enabled --quiet unattended-upgrades 2> /dev/null || systemctl is-enabled --quiet dnf-automatic.timer 2> /dev/null; then
    event "advice updates auto"
    good "security updates install themselves" "обновления безопасности ставятся сами"
  else
    event "advice updates manual pkg=${pkg%% *}"
    bad "security updates do not install themselves:" "обновления безопасности сами не ставятся:"
    if [ "$pkg" = "dnf install" ]; then hint "dnf install dnf-automatic && systemctl enable --now dnf-automatic.timer"
    else hint "${pkg:-apt install} unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades"; fi
  fi
  if [ -e /var/run/reboot-required ]; then
    event "advice reboot needed"
    bad "an update waits for a reboot: reboot" "обновление ждёт перезагрузки: reboot"
  fi
}

cmd_menu() {
  need_installed
  if ! interactive; then usage; return; fi
  while :; do
    say "
Min node
 1) Link and QR
 2) Status
 3) Update
 4) Keep messages for those offline: switch on or off
 5) Backup copy of the keys
 6) How to protect the server
 7) Log
 8) Remove the node
 0) Exit" "
Узел Min
 1) Ссылка и QR
 2) Состояние
 3) Обновить
 4) Хранение сообщений для тех, кто не в сети: включить или выключить
 5) Копия ключей
 6) Как защитить сервер
 7) Журнал
 8) Удалить узел
 0) Выход"
    ask "> " "> "
    # Each choice in a process of its own: an error returns to the menu.
    case "$REPLY" in
      1) "$CMD" link || true ;;
      2) "$CMD" status || true ;;
      3) "$CMD" update || true ;;
      4) "$CMD" role || true ;;
      5) "$CMD" backup || true ;;
      6) "$CMD" protect || true ;;
      7) "$CMD" log || true ;;
      8) "$CMD" remove || true; installed || return 0 ;;
      0 | q | "") return 0 ;;
    esac
  done
}

usage() {
  say "Commands:
  install [--role relay|mail] [--host H] [--port P] [--file MIN [--sha256 SUM]]
  link | status | log [LINES] | protect
  update [--file MIN [--sha256 SUM]]
  role [relay|mail] | host ADDRESS | port PORT
  backup [FILE] | restore FILE
  remove [--purge]
  --yes: no questions, --lang en|ru
  --machine: install or protect started by a program: no questions, stdout has its lines" "Команды:
  install [--role relay|mail] [--host АДРЕС] [--port ПОРТ] [--file MIN [--sha256 СУММА]]
  link | status | log [СТРОК] | protect
  update [--file MIN [--sha256 СУММА]]
  role [relay|mail] | host АДРЕС | port ПОРТ
  backup [ФАЙЛ] | restore ФАЙЛ
  remove [--purge]
  --yes: без вопросов, --lang en|ru
  --machine: install или protect из программы: без вопросов, в stdout строки для неё"
}

# ---- start ------------------------------------------------------------

DEFAULT_URL="$RELEASE_URL"
DEFAULT_KEY="$RELEASE_KEY"

# The whole script is read before anything runs: a download cut short in the
# middle does nothing.
main() {
  local cmd="" lang="" words=()
  exec 8>&1
  while [ $# -gt 0 ]; do
    case "$1" in
      --yes | -y) ASSUME_YES=1 ;;
      --machine) MACHINE=1; ASSUME_YES=1; event "min-node 1" ;;
      --purge) PURGE=1 ;;
      --help | -h) cmd=help ;;
      --file | --sha256 | --role | --host | --port | --lang)
        [ $# -ge 2 ] || die "$1 needs a value" "$1: нужно значение" usage
        case "$1" in
          --file) FILE="$2" ;;
          --sha256) FILE_SHA256="$2" ;;
          --role) ROLE="$2" ;;
          --host) HOST="$2" ;;
          --port) PORT="$2" ;;
          --lang) lang="$2" ;;
        esac
        shift ;;
      -*) die "unknown option $1" "неизвестный ключ $1" usage ;;
      *) if [ -z "$cmd" ]; then cmd="$1"; else words+=("$1"); fi ;;
    esac
    shift
  done
  case "$lang" in "" | en | ru) ;; *) die "--lang is en or ru" "--lang: en или ru" usage ;; esac
  if [ -n "$lang" ]; then UI="$lang"; fi
  if [ "$cmd" = help ]; then usage; return; fi
  [ "$(id -u)" = 0 ] || die "run it as root: sudo" "запустите от root: sudo" root
  [ -d /run/systemd/system ] ||
    die "this server has no systemd; use Docker (deploy/README.md)" \
      "на этом сервере нет systemd; используйте Docker (deploy/README.ru.md)" systemd
  [ -n "$lang" ] || pick_language
  [ -n "$cmd" ] || { if installed; then cmd=menu; else cmd=install; fi; }
  WORK="$(mktemp -d)"
  trap finish EXIT
  case "$cmd" in
    install | link | status | update | protect | remove | menu) "cmd_$cmd" ;;
    role | host | port | backup | restore | log) "cmd_$cmd" "${words[0]:-}" ;;
    *) usage; exit 2 ;;
  esac
  event "done"
}

main "$@"
