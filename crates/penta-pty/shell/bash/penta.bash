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
# must not get to run commands (fsmonitor, hooks), and git takes no optional locks.
_penta_run_git() {
  GIT_OPTIONAL_LOCKS=0 command git -c core.fsmonitor=false -c core.hooksPath=/dev/null "$@"
}

# REPLY = the git object for the prompt data, or null outside a repository. Git runs only
# inside a work tree; `dirty` is computed only for Penta's native prompt, and stays null in a
# repository whose config names commands `git status` would run (fsmonitor, clean filters).
_penta_git() {
  local d=$PWD branch dirty=null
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
  if [[ ${PENTA_NATIVE_PROMPT-} == 1 ]] &&
    ! _penta_run_git config --local --includes --get-regexp \
      '^(core\.fsmonitor|filter\..*\.(clean|process))$' >/dev/null 2>&1; then
    if [[ -n $(_penta_run_git status --porcelain --ignore-submodules=dirty 2>/dev/null) ]]; then
      dirty=true
    else
      dirty=false
    fi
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
  if [[ -n $_penta_running ]]; then
    _penta_now_ms
    _penta_status=$ret
    _penta_duration=$((REPLY - _penta_started))
    _penta_running=
    builtin printf '\e]133;D;%s\e\\' "$ret"
  fi
  _penta_report
  return $ret
}

# Has Penta throw away input typed or pasted while a program ran, before the prompt is drawn:
# the command line is checked before Penta sends it, and these keys never were. The request
# carries this session's secret (PENTA_DRAIN, kept out of the environment of everything the shell
# starts); Penta flushes the terminal's input and answers with `: PENTA-DRAIN-ACK-<secret>` on a
# line. This reads and drops every line up to that one, and gives up after a second of silence,
# so a terminal that does not answer costs one second per prompt, not a hang. Needs only
# `read -t` with whole seconds, so bash 3.2 (macOS's /bin/bash) runs it too.
_penta_drain() {
  [[ -n ${PENTA_DRAIN-} ]] || return 0
  local k
  builtin printf '\e]6973;drain;%s\e\\' "$PENTA_DRAIN"
  while builtin read -rs -t 1 k 2>/dev/null; do
    [[ $k == *"PENTA-DRAIN-ACK-$PENTA_DRAIN" ]] && break
  done
  return 0
}

# Last PROMPT_COMMAND entry: drains typeahead, then wraps whatever PS1 the user's prompt just set
# in the prompt marks. The exit status is preserved.
_penta_precmd_end() {
  local ret=$?
  _penta_drain
  PS1=${PS1//"$_penta_ps1_a"/}
  PS1=${PS1//"$_penta_ps1_b"/}
  PS1=$_penta_ps1_a$PS1$_penta_ps1_b
  _penta_at_prompt=1
  return $ret
}

_penta_preexec() {
  _penta_at_prompt=
  _penta_running=1
  _penta_now_ms
  _penta_started=$REPLY
  builtin printf '\e]133;C\e\\'
}

# DEBUG trap: the first command after a prompt is the user's (unless it is the next prompt's).
_penta_debug() {
  [[ -n $_penta_at_prompt && -z ${COMP_LINE-} ]] || return 0
  [[ $BASH_COMMAND == _penta_precmd_start* ]] && return 0
  _penta_preexec
}

if [[ ${PENTA_NATIVE_PROMPT-} == 1 && -r $_penta_dir/penta-prompt.bash ]]; then
  builtin source "$_penta_dir/penta-prompt.bash"
fi

# PROMPT_COMMAND as a string or (bash 5.1+) an array: ours first and last, the user's in between.
if [[ $(builtin declare -p PROMPT_COMMAND 2>/dev/null) == "declare -a"* ]]; then
  PROMPT_COMMAND=(_penta_precmd_start "${PROMPT_COMMAND[@]}" _penta_precmd_end)
else
  PROMPT_COMMAND=_penta_precmd_start$'\n'${PROMPT_COMMAND:+$PROMPT_COMMAND$'\n'}_penta_precmd_end
fi

# Command start: bash-preexec's hook when loaded, else our own DEBUG trap, else (a foreign DEBUG
# trap is set) PS0 on bash 4.4+; with none of those, commands get no 133;C and no 133;D.
if [[ ${__bp_imported-} == defined ]]; then
  preexec_functions+=(_penta_preexec)
elif [[ -z $(builtin trap -p DEBUG) ]]; then
  builtin trap '_penta_debug' DEBUG
elif ((BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4))); then
  PS0='\e]133;C\e\\${_penta_at_prompt:0:$((_penta_running = 1, _penta_started = SECONDS * 1000, 0))}'"${PS0-}"
fi
fi
