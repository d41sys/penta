# Penta shell integration for bash. Penta starts bash as `bash --rcfile <this file>` (a non-login
# interactive bash reads only that file); this file reads the user's startup files the way the bash
# Penta would otherwise start (login or not) reads them, then adds the hooks. Every prompt reports
# OSC 133;D;<exit> (after a command), OSC 6973;prompt;<json>, OSC 7 and, inside PS1, OSC 133;A /
# 133;B around the prompt; each command reports OSC 133;C as it starts. Works with bash 3.2+.
# The drain secret stays in this shell, from before any user file runs: nothing they or the
# shell start (a tmux server, a direnv hook) may inherit it.
builtin export -n PENTA_DRAIN 2>/dev/null
if [ -n "${PENTA_BASH_INJECT-}" ]; then
  _penta_login=${PENTA_BASH_LOGIN-}
  builtin unset PENTA_BASH_INJECT PENTA_BASH_LOGIN
  if [ -n "$_penta_login" ]; then
    [ -r /etc/profile ] && builtin source /etc/profile
    if [ -r "$HOME/.bash_profile" ]; then
      builtin source "$HOME/.bash_profile"
    elif [ -r "$HOME/.bash_login" ]; then
      builtin source "$HOME/.bash_login"
    elif [ -r "$HOME/.profile" ]; then
      builtin source "$HOME/.profile"
    fi
  else
    [ -r /etc/bash.bashrc ] && builtin source /etc/bash.bashrc
    [ -r "$HOME/.bashrc" ] && builtin source "$HOME/.bashrc"
  fi
  builtin unset _penta_login
fi

if [[ $- == *i* && -z ${_penta_integrated-} ]]; then
_penta_integrated=1
_penta_dir=${BASH_SOURCE[0]%/*}
_penta_status=0
_penta_duration=0
_penta_running=
_penta_at_prompt=
_penta_started=0
_penta_ps1_a='\[\e]133;A\e\\\]'
_penta_ps1_b='\[\e]133;B\e\\\]'

_penta_now_ms() {
  if [[ -n ${EPOCHREALTIME-} ]]; then
    local t=${EPOCHREALTIME//[.,]/}
    REPLY=$((10#$t / 1000))
  else
    REPLY=$((SECONDS * 1000))
  fi
}

# REPLY = $1 as a JSON string literal; control characters become \uXXXX.
_penta_json_str() {
  local s=$1 out= c i
  case $s in
    *[\"\\[:cntrl:]]*) ;;
    *) REPLY="\"$s\""; return ;;
  esac
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    case $c in
      '"') out+='\"' ;;
      '\') out+='\\' ;;
      [[:cntrl:]]) builtin printf -v c '\\u%04x' "'$c"; out+=$c ;;
      *) out+=$c ;;
    esac
  done
  REPLY="\"$out\""
}

# REPLY = $1 percent-encoded for a file:// URL.
_penta_url_path() {
  local LC_ALL=C s=$1 out= c i
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    case $c in
      [a-zA-Z0-9/._~-]) out+=$c ;;
      *) builtin printf -v c '%%%02X' "'$c"; out+=${c: -3} ;;
    esac
  done
  REPLY=$out
}

# git for the prompt, which runs in folders the user merely visits: a repository's own config
# must not get to run commands, so no fsmonitor, no hooks, and nothing is fetched for a partial
# clone (no protocol is allowed either, for a git that does not know GIT_NO_LAZY_FETCH). No
# optional locks. LC_ALL: in a UTF-8 locale a pattern misses a name that is not UTF-8.
# Through `env`: under an inherited DEBUG trap bash 3.2 drops variables set before `command`.
_penta_run_git() {
  command env LC_ALL=C GIT_OPTIONAL_LOCKS=0 GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL= \
    git -c core.fsmonitor=false -c core.hooksPath=/dev/null "$@"
}

# REPLY = the git object for the prompt data, or null outside a repository. Git runs only
# inside a work tree; `dirty` is computed only for Penta's native prompt, and stays null unless
# git said that the repository's own config, the work tree's part included, names no command
# `git status` would run (fsmonitor, clean filters, extensions of git-lfs). An interrupted git
# said nothing.
_penta_git() {
  local d=$PWD branch dirty=null named code changes
  until [[ -e $d/.git ]]; do
    if [[ -z $d || $d == / ]]; then
      REPLY=null
      return
    fi
    d=${d%/*}
  done
  branch=$(_penta_run_git symbolic-ref --short -q HEAD 2>/dev/null) ||
    branch=$(_penta_run_git rev-parse --short -q HEAD 2>/dev/null) || {
    REPLY=null
    return
  }
  if [[ ${PENTA_NATIVE_PROMPT-} == 1 ]]; then
    named=$(_penta_run_git config --show-scope --name-only --includes --get-regexp \
      '^(core\.fsmonitor|(filter|lfs\.extension)\..*\.(clean|process))$' 2>/dev/null)
    code=$?
    # Always 0 when git answered: the fsmonitor setting above is listed too, as `command`. What
    # is left may be the user's own (git-lfs).
    case $code$'\n'$named in
      0*$'\n'local$'\t'* | 0*$'\n'worktree$'\t'*) ;;
      0$'\n'*)
        if changes=$(_penta_run_git status --porcelain --ignore-submodules=dirty 2>/dev/null); then
          if [[ -n $changes ]]; then dirty=true; else dirty=false; fi
        fi
        ;;
    esac
  fi
  _penta_json_str "$branch"
  REPLY="{\"branch\":$REPLY,\"dirty\":$dirty}"
}

_penta_report() {
  local json venv jobs
  jobs=$(builtin jobs -p | command wc -l)
  _penta_json_str "$PWD"; json="{\"cwd\":$REPLY"
  json+=",\"status\":$_penta_status,\"duration_ms\":$_penta_duration,\"jobs\":$((jobs))"
  venv=${VIRTUAL_ENV##*/}
  venv=${venv:-${CONDA_DEFAULT_ENV-}}
  if [[ -n $venv ]]; then _penta_json_str "$venv"; json+=",\"venv\":$REPLY"; else json+=',"venv":null'; fi
  _penta_json_str "${USER:-$(command id -un)}"; json+=",\"user\":$REPLY"
  _penta_json_str "${HOSTNAME%%.*}"; json+=",\"host\":$REPLY"
  _penta_git; json+=",\"git\":$REPLY}"
  builtin printf '\e]6973;prompt;%s\e\\' "$json"
  _penta_url_path "$PWD"
  builtin printf '\e]7;file://%s%s\e\\' "$HOSTNAME" "$REPLY"
}

# First PROMPT_COMMAND entry: sees the command's exit status (bash-preexec keeps it for us when
# it runs first).
_penta_precmd_start() {
  local ret=$?
  if [[ ${__bp_imported-} == defined && -n ${__bp_last_ret_value+x} ]]; then
    ret=$__bp_last_ret_value
  fi
  _penta_at_prompt=
  _penta_start_ran=1
  if [[ -n $_penta_cleanup ]]; then
    local fn
    _penta_cleanup=
    for fn in $(builtin compgen -A function); do
      [[ $_penta_fns == *$'\n'"$fn"$'\n'* ]] || builtin unset -f "$fn"
    done
  fi
  # The first thing the session hears from the shell, before any prompt data.
  if [[ -n $_penta_secret && -z $_penta_hello_sent ]]; then
    _penta_hello_sent=1
    builtin printf '\e]6973;hello;%s;shell=bash;bp=%s\e\\' "$_penta_secret" "$_penta_bp" >/dev/tty
  fi
  _penta_unchecked_check
  if [[ -n $_penta_running ]]; then
    _penta_now_ms
    _penta_status=$ret
    _penta_duration=$((REPLY - _penta_started))
    _penta_running=
    builtin printf '\e]133;D;%s;dur=%s;penta=%s\e\\' "$ret" "$_penta_duration" "$_penta_secret" >/dev/tty
  fi
  _penta_report
  return $ret
}

# REPLY = the next word of a pool of random hex words, refilled from the OS when empty. Fails
# (REPLY empty) unless the bytes are 16 hex digits each: no gate rather than a guessable one.
_penta_pool=()
_penta_random() {
  local IFS=$' \t\n' w n
  if ((${#_penta_pool[@]} == 0)); then
    _penta_pool=($(builtin command -p od -An -v -tx8 -N 512 /dev/urandom 2>/dev/null))
    n=0
    # od does not pad: 16 digits each. Anything but hex words is not random bytes.
    for w in "${_penta_pool[@]}"; do
      [[ $w =~ ^[0-9a-f]{1,16}$ ]] || { _penta_pool=(); break; }
      w=0000000000000000$w
      _penta_pool[n]=${w: -16}
      n=$((n + 1))
    done
    ((n >= 8)) || { _penta_pool=(); REPLY=; return 1; }
  fi
  n=$((${#_penta_pool[@]} - 1))
  REPLY=${_penta_pool[n]}
  builtin unset "_penta_pool[$n]"
  return 0
}

# Has Penta throw away input typed or pasted while a program ran, before the prompt is drawn:
# those keys never went through the check. The request carries the session secret; Penta
# flushes the terminal's input and answers with `: PENTA-DRAIN-ACK-<secret>` on a line. This
# reads and drops every line up to that one, and gives up after a second of silence, so a
# terminal that does not answer costs one second per prompt, not a hang. Needs only
# `read -t` with whole seconds, so bash 3.2 (macOS's /bin/bash) runs it too.
_penta_drain() {
  [[ -n $_penta_secret ]] || return 0
  local k nonce
  _penta_random || return 0
  nonce=$REPLY
  builtin printf '\e]6973;drain;%s;%s\e\\' "$_penta_secret" "$nonce" >/dev/tty
  while builtin read -rs -t 1 k 2>/dev/null </dev/tty; do
    [[ $k == *"PENTA-DRAIN-ACK-$nonce" ]] && break
  done
  return 0
}

# Last PROMPT_COMMAND entry: drains typeahead, wraps whatever
# PS1 the user's prompt just set in the prompt marks, and arms the check for the next line.
# The exit status is preserved.
_penta_cookie=
# Puts ours first and last in PROMPT_COMMAND (string, or array in bash 5.1+), the first with a
# new cookie for _penta_dbg to tell the return of the prompt from a typed line. What the user
# put in between stays; a PROMPT_COMMAND the user replaced outright gets ours back.
_penta_pc_rotate() {
  local first pc
  _penta_cookie=
  [[ -n $_penta_secret ]] && _penta_random && _penta_cookie=$REPLY
  first="_penta_precmd_start $_penta_cookie"
  if [[ $(builtin declare -p PROMPT_COMMAND 2>/dev/null) == "declare -a"* ]]; then
    if [[ ${PROMPT_COMMAND[0]-} == _penta_precmd_start* ]]; then
      PROMPT_COMMAND[0]=$first
    else
      PROMPT_COMMAND=("$first" "${PROMPT_COMMAND[@]}" _penta_precmd_end)
    fi
    return 0
  fi
  pc=${PROMPT_COMMAND-}
  [[ $pc != _penta_precmd_start* ]] || pc=${pc#_penta_precmd_start*$'\n'}
  if [[ $pc == *$'\n'_penta_precmd_end ]]; then
    pc=${pc%$'\n'_penta_precmd_end}
  elif [[ $pc == _penta_precmd_end ]]; then
    pc=
  fi
  PROMPT_COMMAND=$first$'\n'${pc:+$pc$'\n'}_penta_precmd_end
}

# Tells Penta the hook found itself changed (by the previous line). Detected, not prevented.
_penta_tamper() {
  _penta_json_str "$1"
  builtin printf '\e]6973;tamper;%s;%s\e\\' "$_penta_secret" "$REPLY" >/dev/tty
}

_penta_integrity() {
  [[ -n $_penta_secret ]] || return 0
  local fn current
  [[ -n $_penta_start_ran ]] || _penta_tamper 'the first prompt command did not run'
  _penta_start_ran=
  current=$(builtin trap -p DEBUG)
  [[ $current == *_penta_dbg* || -n $_penta_rested && $current == "trap -- '' DEBUG" ]] ||
    _penta_tamper 'the DEBUG trap was removed or replaced'
  builtin shopt -q extdebug || { _penta_tamper 'extdebug was turned off'; builtin shopt -s extdebug; }
  for fn in _penta_dbg _penta_gate_check _penta_read_line _penta_hist_last _penta_random _penta_json_str _penta_drain _penta_precmd_start _penta_precmd_end _penta_install_trap _penta_arm _penta_preexec; do
    builtin declare -F "$fn" >/dev/null || _penta_tamper "the function $fn was removed"
  done
}

_penta_precmd_end() {
  local ret=$?
  # The prompt calls this from the top: how deep that is. An interrupt that hits a function
  # leaves its name in FUNCNAME for good in bash 3.2, so the top is not always at 1.
  _penta_depth=${#FUNCNAME[@]}
  _penta_integrity
  _penta_drain
  _penta_pc_rotate
  _penta_install_trap
  # Interrupted while it runs a trap, bash never runs that trap again (see _penta_preexec).
  _penta_live=
  builtin :
  [[ -z $_penta_secret || -n $_penta_live ]] ||
    _penta_tamper 'bash stopped running the check after an interrupt; open a new terminal'
  PS1=${PS1//"$_penta_ps1_a"/}
  PS1=${PS1//"$_penta_ps1_b"/}
  PS1=$_penta_ps1_a$PS1$_penta_ps1_b
  _penta_arm
  # Last: this prompt's hook has run. The prompt's end mark without it means a line removed
  # the hook.
  [[ -z $_penta_secret ]] || builtin printf '\e]6973;ready;%s\e\\' "$_penta_secret" >/dev/tty
  return $ret
}

# --- The check at Enter -------------------------------------------------------------------

# The line is read back from history, so history must record it whatever the user's settings
# (ignorespace, ignoredups, HISTIGNORE): they are lifted until the line is read, and applied
# to it afterwards (see _penta_unrecord).
_penta_arm() {
  _penta_armed=1
  [[ -n $_penta_secret ]] || return 0
  _penta_user_hc=${HISTCONTROL-}
  _penta_user_hi=${HISTIGNORE-}
  HISTCONTROL=
  HISTIGNORE=
  _penta_lifted=1
  builtin set -o history
  # A history that holds nothing (HISTSIZE=0) would make every line look unentered.
  (( ${HISTSIZE:-0} > 0 )) 2>/dev/null || HISTSIZE=500
  _penta_hist_last
  _penta_hnum=$REPLY
  _penta_lnonce=
  _penta_random && _penta_lnonce=$REPLY
  # The functions that exist now: bash defines a function without asking the DEBUG trap, so
  # one defined by a refused line is removed at the next prompt.
  _penta_fns=$'\n'$(builtin compgen -A function)$'\n'
}

# REPLY = the number and _penta_htext = the text of the last history entry (0 and empty if
# there is none). bash 3.2's $HISTCMD does not move, so the number is read from `history 1`.
_penta_hist_last() {
  local IFS=$' \t\n' out
  local HISTTIMEFORMAT
  builtin unset HISTTIMEFORMAT
  out=$(builtin history 1)
  if [[ $out =~ ^[[:space:]]*([0-9]+)[*[:space:]][[:space:]](.*)$ ]]; then
    REPLY=${BASH_REMATCH[1]}
    _penta_htext=${BASH_REMATCH[2]}
  elif [[ -z $out ]]; then
    REPLY=0
    _penta_htext=
  else
    # Something there, but not in the form read: never taken for "nothing typed".
    REPLY=-1
    _penta_htext=
  fi
}

# At the next prompt: the user's history settings are back, and a line that was entered
# without the DEBUG trap seeing it (the trap was removed or replaced) is reported, and the
# trap put back. A comment-only line runs nothing, so the trap rightly did not fire for it.
_penta_unchecked_check() {
  [[ -n $_penta_secret ]] || return 0
  if [[ -n $_penta_lifted ]]; then
    HISTCONTROL=$_penta_user_hc
    HISTIGNORE=$_penta_user_hi
    _penta_lifted=
  fi
  [[ -n $_penta_armed ]] || return 0
  _penta_armed=
  _penta_hist_last
  [[ $REPLY != "$_penta_hnum" ]] || return 0
  [[ $_penta_htext =~ ^[[:space:]]*(#|$) ]] && return 0
  _penta_json_str "$_penta_htext"
  builtin printf '\e]6973;unchecked;%s;%s\e\\' "$_penta_secret" "$REPLY" >/dev/tty
}

# Deletes the line just recorded when the user's own history settings would not have kept it.
_penta_unrecord() {
  local IFS=$' \t\n' line=$1 number=$2 prev pat drop=
  case ":$_penta_user_hc:" in
    *:ignorespace:* | *:ignoreboth:*) [[ $line == [[:space:]]* ]] && drop=1 ;;
  esac
  case ":$_penta_user_hc:" in
    *:ignoredups:* | *:ignoreboth:*)
      prev=$(builtin history 2 | builtin command -p sed -n '1s/^ *[0-9]* *//p' 2>/dev/null)
      [[ -n $prev && $prev == "$line" ]] && drop=1
      ;;
  esac
  if [[ -n $_penta_user_hi ]]; then
    local patterns IFS=:
    patterns=($_penta_user_hi)
    IFS=$' \t\n'
    for pat in "${patterns[@]}"; do
      # shellcheck disable=SC2053
      [[ $line == $pat ]] && drop=1
    done
  fi
  [[ -n $drop ]] && builtin history -d "$number" 2>/dev/null
  return 0
}

# REPLY = the JSON members for the aliases the words of $1 may use (empty, or starting with a
# comma). `alias name` fails for a word that is not an alias, without a fork.
_penta_alias_members() {
  local IFS=$' \t\n' s=$1 w body json= sep= n=0 noglob= truncated=
  [[ $- == *f* ]] && noglob=1
  s=${s//[;&|()<>\`\$\"\'\\\{\}]/ }
  builtin set -f
  for w in $s; do
    if ((++n > 200)); then
      truncated=1
      break
    fi
    # `alias word=text` would define one: only names (no `=`) are looked up.
    [[ $w != *[!A-Za-z0-9_.:+@%,/-]* ]] || continue
    body=$(builtin alias -- "$w" 2>/dev/null) || continue
    # alias name='body', with ' written '\''
    body=${body#*=}
    body=${body#\'}
    body=${body%\'}
    body=${body//\'\\\'\'/\'}
    _penta_json_str "$w"; json+="$sep$REPLY"
    _penta_json_str "$body"; json+=":$REPLY"
    sep=,
  done
  [[ -n $noglob ]] || builtin set +f
  REPLY=
  [[ -n $json ]] && REPLY=",\"aliases\":{$json}"
  [[ -z $truncated ]] || REPLY+=',"truncated":true'
  return 0
}

# Asks Penta whether the shell may run the line $1: succeeds if it may. Prints why not.
_penta_gate_check() {
  local IFS=$' \t\n' line=$1 json k want id nonce t0=$SECONDS why='Penta did not answer, so the command was not run'
  if ((${#line} > 32768)); then
    builtin printf 'penta: not run: the command is too long to check\n' >&2
    return 1
  fi
  # The id is the line's number in the history and the nonce was made at the prompt, so a
  # forked child of the line (a subshell, a pipeline stage) asks with the same id and nonce
  # as the shell itself and any one of the answers does for any of them.
  id=$_penta_lnum
  nonce=$_penta_lnonce
  if [[ -z $nonce ]] || ((id <= 0)); then
    builtin printf 'penta: not run: no number or nonce for the check\n' >&2
    return 1
  fi
  _penta_json_str "$line"
  json="{\"line\":$REPLY"
  _penta_alias_members "$line"
  json+=$REPLY}
  want=": PENTA-GATE-$id-$nonce-"
  builtin printf '\e]6973;gate;%s;%s;%s;%s\e\\' "$_penta_secret" "$id" "$nonce" "$json" >/dev/tty
  while ((SECONDS - t0 <= _penta_wait)); do
    builtin read -rs -t 1 k 2>/dev/null </dev/tty || continue
    if [[ $k == "${want}A" ]]; then
      return 0
    elif [[ $k == "${want}R"* ]]; then
      why=${k#"${want}R"}
      why=${why# }
      break
    fi
  done
  if [[ $k != "${want}R"* ]]; then
    _penta_json_str "$line"
    builtin printf '\e]6973;timeout;%s;%s;%s\e\\' "$_penta_secret" "$id" "$REPLY" >/dev/tty
  fi
  builtin printf 'penta: not run: %s\n' "${why//[[:cntrl:]]/ }" >&2
  return 1
}

# Reads the line just entered from history (REPLY), after lifting what would hide it.
_penta_read_line() {
  HISTCONTROL=$_penta_user_hc
  HISTIGNORE=$_penta_user_hi
  _penta_lifted=
  _penta_hist_last
  local number=$REPLY
  REPLY=
  [[ $number != "$_penta_hnum" ]] || return 1
  _penta_lnum=$number
  REPLY=$_penta_htext
  _penta_unrecord "$REPLY" "$number"
  return 0
}

# DEBUG trap, with `extdebug`: a non-zero status skips the command. The first command of a line
# the user entered is where the line is checked; a refused line skips every command of it
# (functions and subshells included, as the trap is inherited) until the next prompt.
_penta_dbg() {
  _penta_live=1
  # The prompt is back: the first PROMPT_COMMAND entry carries a cookie made at the previous
  # prompt, which no line typed since could know, so a line cannot pass for it.
  if [[ -n $_penta_cookie && $BASH_COMMAND == "_penta_precmd_start $_penta_cookie" ]]; then
    # (the trap can see this command twice: the second time deny is already clear)
    [[ -z $_penta_deny ]] || _penta_cleanup=$_penta_deny
    _penta_deny=
    if [[ -n $_penta_armed && -z $_penta_cleanup && -n $_penta_secret ]]; then
      _penta_armed=
      # A line that only defines a function runs no command, so the trap never saw it: ask
      # now, before anything can call it. A refusal removes what the line defined.
      if _penta_read_line && [[ $REPLY == *'()'* || $REPLY == *function* ]]; then
        _penta_gate_check "$REPLY" || _penta_cleanup=1
      fi
    fi
    _penta_armed=
    return 0
  fi
  if [[ -z $_penta_secret ]]; then
    [[ -n $_penta_armed && ${#FUNCNAME[@]} -le $_penta_depth ]] || return 0
    _penta_armed=
    _penta_preexec
    return 0
  fi
  # The rest of a refused line: nothing of it runs, up to the prompt.
  [[ -z $_penta_deny ]] || return 1
  [[ -n $_penta_armed && ${#FUNCNAME[@]} -le $_penta_depth ]] || return 0
  _penta_armed=
  local line
  if _penta_read_line; then
    line=$REPLY
    # A comment line runs nothing. A blank one is no line that was entered (a failed read of
    # the history gives one), so it is refused with the rest.
    if [[ $line != *$'\n'* && $line =~ ^[[:space:]]*# ]]; then
      return 0
    fi
    if [[ -z ${line//[[:space:]]/} ]]; then
      builtin printf 'penta: not run: Penta could not read the command from history\n' >&2
    else
      _penta_gate_check "$line" && { _penta_preexec; return 0; }
    fi
  else
    builtin printf 'penta: not run: Penta reads the command from history, which did not record it\n' >&2
  fi
  _penta_deny=1
  return 1
}

# Puts the check on the DEBUG trap, in front of any trap the user (or bash-preexec) set. Also of
# one made out of ours: in `ours; theirs` it is their status that decides if the command runs.
_penta_alone=
_penta_rested=
_penta_trap=
_penta_install_trap() {
  local current
  _penta_rested=
  current=$(builtin trap -p DEBUG)
  [[ -n $current && $current == "$_penta_trap" ]] && return 0
  eval "set -- $current"
  if [[ -n ${3-} && $3 != _penta_dbg ]]; then
    _penta_alone=
    builtin trap "_penta_dbg && { $3
}" DEBUG
  else
    _penta_alone=1
    builtin trap '_penta_dbg' DEBUG
  fi
  _penta_trap=$(builtin trap -p DEBUG)
}

_penta_preexec() {
  _penta_at_prompt=
  # The line may run, so the trap has nothing left to do until the prompt puts it back. An
  # interrupt that hits a running trap would leave bash without it for good, and the next line
  # unchecked: a loop runs the trap before each of its commands.
  if [[ -n $_penta_alone ]]; then
    _penta_rested=1
    builtin trap '' DEBUG
  fi
  _penta_running=1
  _penta_now_ms
  _penta_started=$REPLY
  builtin printf '\e]133;C\e\\' >/dev/tty
}

if [[ ${PENTA_NATIVE_PROMPT-} == 1 && -r $_penta_dir/penta-prompt.bash ]]; then
  builtin source "$_penta_dir/penta-prompt.bash"
fi

# The session secret: 128 bits from the OS, held in this shell only. Without it nothing is
# checked and Penta is told so.
_penta_secret=
_penta_hello_sent=
_penta_armed=
_penta_deny=
_penta_cleanup=
_penta_depth=1
_penta_fns=
_penta_lifted=
_penta_lnum=0
_penta_lnonce=
_penta_hnum=0
_penta_user_hc=
_penta_user_hi=
_penta_bp=0
_penta_wait=${PENTA_GATE_WAIT:-21}
builtin unset PENTA_GATE_WAIT
if _penta_random; then
  _penta_secret=$REPLY
  _penta_random && _penta_secret+=$REPLY
else
  builtin printf '\e]6973;nohook;no random bytes from the system\e\\'
fi
if [[ $(builtin bind -v 2>/dev/null) == *"enable-bracketed-paste on"* ]]; then
  _penta_bp=1
fi

# What never changes after this point cannot be set by a later line.
builtin readonly _penta_secret _penta_wait _penta_bp

# PROMPT_COMMAND: ours first and last, the user's in between.
_penta_pc_rotate

# The check, and the command-start mark, ride on the DEBUG trap (see _penta_dbg).
if [[ -n $_penta_secret ]]; then
  builtin shopt -s extdebug
fi
_penta_install_trap
# The hook's functions cannot be redefined or removed by a later line.
if [[ -n $_penta_secret ]]; then
  for _penta_f in $(builtin compgen -A function _penta_); do
    builtin readonly -f "$_penta_f"
  done
  builtin unset _penta_f
fi
fi
