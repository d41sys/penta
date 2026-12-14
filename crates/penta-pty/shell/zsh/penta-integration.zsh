# Penta shell integration for zsh, loaded after the user's .zshrc. Every prompt reports
# OSC 133;D;<exit> (after a command), OSC 6973;prompt;<json>, OSC 7 and, inside PS1,
# OSC 133;A / 133;B around the prompt; each command reports OSC 133;C as it starts.
# Hooks are appended to precmd_functions/preexec_functions, never replacing the user's.
[[ -o interactive ]] || builtin return 0
(( ${+_penta_integrated} )) && builtin return 0
typeset -g _penta_integrated=1
builtin zmodload zsh/datetime 2>/dev/null
# The drain secret stays in this shell: programs it starts must not be able to read it.
builtin typeset +x PENTA_DRAIN 2>/dev/null

typeset -g _penta_dir=${${(%):-%x}:A:h}
typeset -g _penta_started= _penta_status=0 _penta_duration=0
typeset -g _penta_ps1_a=$'%{\e]133;A\e\\%}' _penta_ps1_b=$'%{\e]133;B\e\\%}'

# REPLY = $1 as a JSON string literal; control characters (C0, DEL, C1) become \uXXXX.
_penta_json_str() {
  builtin emulate -L zsh
  local s=$1 out= c
  if [[ $s != *[\"\\[:cntrl:]]* ]]; then
    REPLY="\"$s\""
    return
  fi
  for c in ${(s::)s}; do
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
  builtin emulate -L zsh -o extended_glob
  if [[ $1 == [[:alnum:]/._~-]# ]]; then
    REPLY=$1
    return
  fi
  local LC_ALL=C s=$1 out= c
  for c in ${(s::)s}; do
    if [[ $c == [a-zA-Z0-9/._~-] ]]; then
      out+=$c
    else
      builtin printf -v c '%%%02X' "'$c"
      out+=${c[-3,-1]}
    fi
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
  builtin emulate -L zsh
  local d=$PWD branch dirty=null
  until [[ -e $d/.git ]]; do
    if [[ $d == / || -z $d ]]; then
      REPLY=null
      return
    fi
    d=${d:h}
  done
  branch=$(_penta_run_git symbolic-ref --short -q HEAD 2>/dev/null) ||
    branch=$(_penta_run_git rev-parse --short -q HEAD 2>/dev/null) || {
    REPLY=null
    return
  }
  if [[ $PENTA_NATIVE_PROMPT == 1 ]] &&
    ! _penta_run_git config --local --includes --get-regexp \
      '^(core\.fsmonitor|filter\..*\.(clean|process))$' >/dev/null 2>&1; then
    if [[ -n $(_penta_run_git status --porcelain --ignore-submodules=dirty 2>/dev/null) ]]; then
      dirty=true
    else
      dirty=false
    fi
  fi
  _penta_json_str $branch
  REPLY="{\"branch\":$REPLY,\"dirty\":$dirty}"
}

_penta_report() {
  builtin emulate -L zsh
  local json venv
  _penta_json_str $PWD; json="{\"cwd\":$REPLY"
  json+=",\"status\":$_penta_status,\"duration_ms\":$_penta_duration,\"jobs\":${(%):-%j}"
  venv=${${VIRTUAL_ENV:t}:-$CONDA_DEFAULT_ENV}
  if [[ -n $venv ]]; then _penta_json_str $venv; json+=",\"venv\":$REPLY"; else json+=',"venv":null'; fi
  _penta_json_str ${USER:-${(%):-%n}}; json+=",\"user\":$REPLY"
  _penta_json_str ${(%):-%m}; json+=",\"host\":$REPLY"
  _penta_git; json+=",\"git\":$REPLY}"
  builtin print -rn -- $'\e]6973;prompt;'"$json"$'\e\\'
  _penta_url_path $PWD
  builtin print -rn -- $'\e]7;file://'"${HOST}${REPLY}"$'\e\\'
}

# First precmd hook: sees the command's exit status.
_penta_precmd() {
  local ret=$?
  if [[ -n $_penta_started ]]; then
    local -i ms
    (( ms = (EPOCHREALTIME - _penta_started) * 1000 ))
    _penta_status=$ret _penta_duration=$ms _penta_started=
    builtin print -rn -- $'\e]133;D;'"$ret"$'\e\\'
  fi
  _penta_report
  return ret
}

# Has Penta throw away input typed or pasted while a program ran, before the prompt is drawn:
# the command line is checked before Penta sends it, and these keys never were. The request
# carries this session's secret (PENTA_DRAIN, kept out of the environment of everything the shell
# starts); Penta flushes the terminal's input and answers with `: PENTA-DRAIN-ACK-<secret>` on a
# line. This reads and drops every line up to that one, and gives up after a second of silence,
# so a terminal that does not answer costs one second per prompt, not a hang.
_penta_drain() {
  [[ -n $PENTA_DRAIN ]] || return 0
  local k
  builtin print -rn -- $'\e]6973;drain;'"$PENTA_DRAIN"$'\e\\'
  while builtin read -rs -t 1 -u 0 k 2>/dev/null; do
    [[ $k == *"PENTA-DRAIN-ACK-$PENTA_DRAIN" ]] && break
  done
  return 0
}

# Last precmd hook: drains typeahead, then wraps whatever PS1 the user's theme just set in the
# prompt marks. The exit status is preserved.
_penta_mark() {
  local ret=$?
  _penta_drain
  PS1=${PS1//"$_penta_ps1_a"/}
  PS1=${PS1//"$_penta_ps1_b"/}
  PS1=$_penta_ps1_a$PS1$_penta_ps1_b
  return ret
}

_penta_preexec() {
  builtin emulate -L zsh
  builtin print -rn -- $'\e]133;C\e\\'
  _penta_started=${EPOCHREALTIME:-$SECONDS}
  # Hooks added later (by a plugin loaded lazily) must not run after the marks are placed.
  if [[ ${precmd_functions[-1]} != _penta_mark || ${precmd_functions[1]} != _penta_precmd ]]; then
    precmd_functions=(_penta_precmd ${precmd_functions:#_penta_(precmd|mark)} _penta_mark)
  fi
}

typeset -ga precmd_functions preexec_functions
() {
  builtin emulate -L zsh
  precmd_functions=(_penta_precmd ${precmd_functions:#_penta_precmd})
  preexec_functions=(_penta_preexec ${preexec_functions:#_penta_preexec})
}

if [[ $PENTA_NATIVE_PROMPT == 1 && -r $_penta_dir/penta-prompt.zsh ]]; then
  builtin source -- "$_penta_dir/penta-prompt.zsh"
fi
if [[ $PENTA_NATIVE_COMPLETION == 1 && -r $_penta_dir/penta-complete.zsh ]]; then
  builtin source -- "$_penta_dir/penta-complete.zsh"
fi

precmd_functions+=(_penta_mark)
