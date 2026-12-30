# Penta shell integration for zsh, loaded after the user's .zshrc. Every prompt reports
# OSC 133;D;<exit> (after a command), OSC 6973;prompt;<json>, OSC 7 and, inside PS1,
# OSC 133;A / 133;B around the prompt; each command reports OSC 133;C as it starts.
# Hooks are appended to precmd_functions/preexec_functions, never replacing the user's.
#
# Enter is checked here, before the shell runs the line: the accept-line widgets ask Penta
# (OSC 6973;gate) and run the line only on its exact answer. See session.rs in penta-pty for the
# exchange. The session secret is made here (never exported, never in the environment or a
# file) and reported once in a `hello`; nothing a program prints can ask Penta or answer for it.
[[ -o interactive ]] || builtin return 0
(( ${+_penta_integrated} )) && builtin return 0
typeset -g _penta_integrated=1
builtin zmodload zsh/datetime 2>/dev/null

typeset -g _penta_dir=${${(%):-%x}:A:h}
# The session secret (made below), the shell's request counter and the check's state.
typeset -g _penta_secret= _penta_hello_sent= _penta_ticket= _penta_ok=0 _penta_why= _penta_in_accept= _penta_bp=0
typeset -gi _penta_id=0 _penta_wait=${PENTA_GATE_WAIT:-21}
builtin unset PENTA_GATE_WAIT
typeset -ga _penta_stale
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
# must not get to run commands, so no fsmonitor, no hooks, and nothing is fetched for a partial
# clone (no protocol is allowed either, for a git that does not know GIT_NO_LAZY_FETCH). No
# optional locks. LC_ALL: in a UTF-8 locale a pattern misses a name that is not UTF-8.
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
  builtin emulate -L zsh
  local d=$PWD branch dirty=null named code changes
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
  if [[ $PENTA_NATIVE_PROMPT == 1 ]]; then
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
  # The first thing the session hears from the shell, before any prompt data.
  if [[ -n $_penta_secret && -z $_penta_hello_sent ]]; then
    _penta_hello_sent=1
    builtin print -rn -- $'\e]6973;hello;'"$_penta_secret;shell=zsh;bp=$_penta_bp"$'\e\\' >/dev/tty
  fi
  if [[ -n $_penta_started ]]; then
    local -i ms
    (( ms = (EPOCHREALTIME - _penta_started) * 1000 ))
    _penta_status=$ret _penta_duration=$ms _penta_started=
    builtin print -rn -- $'\e]133;D;'"$ret;dur=$ms;penta=$_penta_secret"$'\e\\' >/dev/tty
  fi
  _penta_report
  return ret
}

# The next word of the pool of random hex words (REPLY), refilled from the OS when empty.
typeset -ga _penta_pool
_penta_random() {
  if (( ! $#_penta_pool )); then
    local w
    local -a raw padded
    raw=( $(builtin command -p od -An -v -tx8 -N 512 /dev/urandom 2>/dev/null) )
    # od does not pad: 16 digits each. Anything but hex words is not random bytes: no gate
    # rather than a guessable one.
    (( $#raw >= 8 )) || { REPLY=; return 1; }
    for w in $raw; do
      [[ -n $w && $w != *[^0-9a-f]* && $#w -le 16 ]] || { REPLY=; return 1; }
      padded+=( ${(l:16::0:)w} )
    done
    _penta_pool=( $padded )
  fi
  REPLY=${_penta_pool[-1]}
  _penta_pool[-1]=()
  return 0
}

# Has Penta throw away input typed or pasted while a program ran, before the prompt is drawn:
# those keys never went through the check. The request carries the session secret; Penta
# flushes the terminal's input and answers with `: PENTA-DRAIN-ACK-<nonce>` on a line. This
# reads and drops every line up to that one, and gives up after a second of silence, so a
# terminal that does not answer costs one second per prompt, not a hang.
_penta_drain() {
  [[ -n $_penta_secret ]] || return 0
  local k nonce
  _penta_random || return 0
  nonce=$REPLY
  builtin print -rn -- $'\e]6973;drain;'"$_penta_secret;$nonce"$'\e\\' >/dev/tty
  while builtin read -rs -t 1 -u 0 k 2>/dev/null; do
    [[ $k == *"PENTA-DRAIN-ACK-$nonce" ]] && break
  done
  return 0
}

# Last precmd hook: drains typeahead, then wraps whatever PS1
# the user's theme just set in the prompt marks. The exit status is preserved.
_penta_mark() {
  local ret=$?
  # Only the accept widget sets this, for the length of one accept: nothing a line left stays.
  _penta_in_accept=
  _penta_drain
  _penta_assert_widgets
  PS1=${PS1//"$_penta_ps1_a"/}
  PS1=${PS1//"$_penta_ps1_b"/}
  PS1=$_penta_ps1_a$PS1$_penta_ps1_b
  # Last: this prompt's hook has run. The prompt's end mark without it means a line removed
  # the hook.
  # The line count is only the shell's own while no other shell's history is read in
  # (SHARE_HISTORY renumbers it between prompts).
  local lines=$HISTCMD
  [[ -o sharehistory ]] && lines=
  [[ -z $_penta_secret ]] || builtin print -rn -- $'\e]6973;ready;'"$_penta_secret;$lines"$'\e\\' >/dev/tty
  return ret
}

# --- The check at Enter -------------------------------------------------------------------

# The alias definitions the words of $1 may use, as the JSON members the request carries
# (REPLY, empty or starting with a comma).
_penta_alias_members() {
  builtin emulate -L zsh
  local w kind name text json sep out= truncated=
  local -A seen
  local -i n=0
  for w in ${(z)1}; do
    (( ${+seen[$w]} )) && continue
    seen[$w]=1
    if (( ++n > 200 )); then
      truncated=1
      break
    fi
  done
  for kind in aliases galiases saliases; do
    json= sep=
    for w in ${(k)seen}; do
      name=$w
      case $kind in
        aliases) (( ${+aliases[$w]} )) || continue; text=${aliases[$w]} ;;
        galiases) (( ${+galiases[$w]} )) || continue; text=${galiases[$w]} ;;
        saliases) [[ -n ${w:e} ]] && (( ${+saliases[${w:e}]} )) || continue
          name=${w:e}; text=${saliases[$name]} ;;
      esac
      _penta_json_str $name; json+="$sep$REPLY"
      _penta_json_str $text; json+=":$REPLY"
      sep=,
    done
    [[ -n $json ]] && out+=",\"$kind\":{$json}"
  done
  [[ -z $truncated ]] || out+=',"truncated":true'
  REPLY=$out
}

# Asks Penta whether the shell may run the line $1: _penta_ok is 1 for yes, 0 for no, and
# _penta_why says why not. No answer in time is a no.
_penta_gate_check() {
  builtin emulate -L zsh
  local line=$1 json want id nonce t0=$SECONDS
  typeset -g _penta_ok=0 _penta_why='Penta did not answer, so the command was not run'
  if [[ -z $_penta_secret ]]; then
    _penta_why='the Penta hook has no session secret'
    return
  fi
  if (( $#line > 32768 )); then
    _penta_why='the command is too long to check'
    return
  fi
  (( _penta_id++ ))
  id=$_penta_id
  _penta_random || { _penta_why='no random bytes for the check'; return; }
  nonce=$REPLY
  _penta_json_str $line
  json="{\"line\":$REPLY"
  _penta_alias_members $line
  json+=$REPLY}
  want=": PENTA-GATE-$id-$nonce-"
  builtin print -rn -- $'\e]6973;gate;'"$_penta_secret;$id;$nonce;$json"$'\e\\' >/dev/tty
  # Inside a widget only `read -k` takes input from the line editor's terminal, a character at
  # a time; a line is what ends in a newline. Typeahead lines are dropped, like any other
  # line that is not this request's answer.
  local c answer=
  while (( SECONDS - t0 < _penta_wait )); do
    builtin read -rsk 1 -t 1 c 2>/dev/null || continue
    if [[ $c != $'\n' ]]; then
      (( $#answer < 1000 )) && answer+=$c
      continue
    fi
    if [[ $answer == "${want}A" ]]; then
      _penta_ok=1 _penta_why=
      return
    elif [[ $answer == "${want}R"* ]]; then
      _penta_why=${${answer#"${want}R"}## #}
      return
    fi
    answer=
  done
  # The answer may still come, and would be typed into the command line: remember its start
  # so the Enter that ends it is not taken for the user's.
  _penta_stale=( ${_penta_stale[-7,-1]} $want )
  _penta_json_str $line
  builtin print -rn -- $'\e]6973;timeout;'"$_penta_secret;$id;$REPLY"$'\e\\' >/dev/tty
}

# Shows why the line was not run, below it, and leaves it on the command line to edit.
_penta_refuse() {
  zle -I
  builtin print -r -- "penta: not run: ${1//[[:cntrl:]]/ }" >/dev/tty
  zle reset-prompt
}

# The gate in front of an accept widget; $1 is the builtin widget to run when the line passes.
_penta_accept() {
  builtin emulate -L zsh
  local real=$1 before w
  local -i i changed=0
  # The late answer to an earlier request, typed in after its timeout: take it out, do nothing.
  for w in $_penta_stale; do
    if [[ $BUFFER == *"$w"* ]]; then
      BUFFER=${BUFFER%%"$w"*}
      CURSOR=$#BUFFER
      _penta_stale=( ${_penta_stale:#"$w"} )
      return
    fi
  done
  # Already inside a gated accept (a plugin wrapped ours): the outer one checked the line.
  if [[ -n $_penta_in_accept || -z ${BUFFER//[[:space:]]/} ]]; then
    _penta_ticket=-1
    zle $real
    return
  fi
  # History expansion happens after Enter, on the text the shell reads: do it now, and run
  # only a line that stays as it is when expanded again.
  for (( i = 0; i < 3 && $#BUFFER; i++ )); do
    [[ $BUFFER == *'!'* ]] || break
    before=$BUFFER
    zle expand-history 2>/dev/null
    [[ $BUFFER == "$before" ]] && break
    changed=1
  done
  if (( changed )); then
    _penta_refuse 'history expansion changed the line; check it and press Enter again'
    return
  fi
  _penta_gate_check $BUFFER
  if (( _penta_ok )); then
    _penta_ticket=$_penta_id
    # From the first line that ran on Penta's word, the accept widgets must stay as they were.
    (( _penta_frozen )) || typeset -gi _penta_frozen=1
    typeset -g _penta_in_accept=1
    { zle $real } always { unset _penta_in_accept }
  else
    _penta_refuse $_penta_why
  fi
}

_penta_accept_line() { _penta_accept ${_penta_inner_accept_line:-.accept-line} }
# The other widgets that accept the line, each with its own function: a plugin that wraps one
# calls ours under an alias of its own, where $WIDGET would not name the builtin.
_penta_accept_down() { _penta_accept .accept-line-and-down-history }
_penta_accept_hold() { _penta_accept .accept-and-hold }
_penta_accept_infer() { _penta_accept .accept-and-infer-next-history }
typeset -gA _penta_other_widgets=(
  accept-line-and-down-history _penta_accept_down
  accept-and-hold _penta_accept_hold
  accept-and-infer-next-history _penta_accept_infer
)

# Puts the check in front of the widgets that run the line, again before each prompt, so a
# plugin that replaced one without chaining to it does not silently take the check away.
_penta_assert_widgets() {
  builtin emulate -L zsh
  [[ -n $_penta_secret ]] || return 0
  local w k v km out fn
  local -a maps
  local state
  if (( _penta_frozen == 2 )); then
    # Frozen: the plugins' wrappers were all in place by the second prompt. Any later change to
    # the widgets that accept a line is not taken for a plugin.
    _penta_widget_state
    if [[ $REPLY != "$_penta_widget_snap" ]]; then
      _penta_tamper 'the widgets that accept a line were changed'
      typeset -g _penta_inner_accept_line=
      zle -N accept-line _penta_accept_line
      for w fn in ${(kv)_penta_other_widgets}; do
        (( ${+widgets[$w]} )) && zle -N $w $fn
      done
    fi
  else
    (( _penta_frozen )) && _penta_frozen=2
    # Plugins (zsh-autosuggestions, zsh-syntax-highlighting) wrap accept-line by aliasing it to
    # a name of their own and registering their wrapper under `accept-line`: another widget then
    # refers to ours, the chain ends in ours, and it is left alone. Wrapping it again would loop.
    local chained=
    for k v in ${(kv)widgets}; do
      if [[ $k != accept-line && $v == user:_penta_accept_line ]]; then
        chained=1
        break
      fi
    done
    # A plugin that wrapped ours replaces what ours calls: calling the widget it wrapped before
    # would loop back through the plugin.
    [[ -z $chained ]] || typeset -g _penta_inner_accept_line=
    if [[ ${widgets[accept-line]-} != user:_penta_accept_line && -z $chained ]]; then
      # First time (the user's rc and the plugins' first prompt are done): ours goes in front of
      # whatever is there. Later: something replaced ours, and the line ran, if it runs, under
      # a widget that never asks.
      [[ -z $_penta_widgets_set ]] || _penta_tamper 'accept-line was replaced by another widget'
      zle -A accept-line _penta_inner_accept_line_w
      typeset -g _penta_inner_accept_line=_penta_inner_accept_line_w
      zle -N accept-line _penta_accept_line
    fi
    local chain
    for w fn in ${(kv)_penta_other_widgets}; do
      (( ${+widgets[$w]} )) || continue
      [[ ${widgets[$w]} == user:$fn ]] && continue
      # Wrapped by a plugin that calls ours: left alone, like accept-line.
      chain=
      for k v in ${(kv)widgets}; do
        if [[ $k != $w && $v == user:$fn ]]; then
          chain=1
          break
        fi
      done
      [[ -z $chain ]] || continue
      [[ -z $_penta_widgets_set ]] || _penta_tamper "$w was replaced"
      zle -N $w $fn
    done
  fi
  _penta_widget_state
  typeset -g _penta_widget_snap=$REPLY
  # Enter bound straight to a builtin accept widget skips the check.
  maps=(main emacs viins)
  for km in $maps; do
    for k in '^M' '^J'; do
      out=$(builtin bindkey -M $km $k 2>/dev/null) || continue
      if [[ $out == *' .accept-line'* || $out == *' .accept-'* || $out == *' accept-line-and-down-history'* && ${widgets[accept-line-and-down-history]-} == builtin:* ]]; then
        _penta_tamper "$k was bound to a widget that skips the check"
        builtin bindkey -M $km $k accept-line
      fi
    done
  done
  for fn in _penta_accept_line _penta_accept_down _penta_accept_hold _penta_accept_infer _penta_accept _penta_gate_check _penta_refuse \
      _penta_random _penta_json_str _penta_drain _penta_precmd _penta_preexec _penta_mark _penta_widget_state _penta_tamper _penta_assert_widgets _penta_alias_members; do
    if (( ! ${+functions[$fn]} )); then
      _penta_tamper "the function $fn was removed"
    elif (( ${+_penta_src[$fn]} )) && [[ ${functions[$fn]} != "${_penta_src[$fn]}" ]]; then
      _penta_tamper "the function $fn was changed"
    fi
  done
  if (( ${preexec_functions[(Ie)_penta_preexec]} == 0 )); then
    _penta_tamper 'the preexec hook was removed'
    preexec_functions=(_penta_preexec $preexec_functions)
  fi
  typeset -g _penta_widgets_set=1
}

# The accept widgets and every widget that points at ours, as one string (REPLY).
_penta_widget_state() {
  builtin emulate -L zsh
  local k
  REPLY=
  for k in ${(ko)widgets}; do
    [[ ${widgets[$k]} == user:_penta_accept* ]] && REPLY+="$k=${widgets[$k]};"
  done
  for k in accept-line accept-and-hold accept-line-and-down-history accept-and-infer-next-history; do
    REPLY+="$k=${widgets[$k]-};"
  done
}

# Tells Penta the hook found itself changed (by the previous line). Detected, not prevented.
_penta_tamper() {
  _penta_json_str $1
  builtin print -rn -- $'\e]6973;tamper;'"$_penta_secret;$REPLY"$'\e\\' >/dev/tty
}

_penta_preexec() {
  builtin emulate -L zsh
  # A line that reaches the shell without having passed the check (a widget that bypasses ours,
  # `zle .accept-line`): it runs, but Penta is told, so the terminal stops claiming a check.
  if [[ -n $_penta_secret && -z $_penta_ticket ]]; then
    _penta_json_str $1
    builtin print -rn -- $'\e]6973;unchecked;'"$_penta_secret;$REPLY"$'\e\\' >/dev/tty
  fi
  _penta_ticket=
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

# The session secret: 128 bits from the OS, held in this shell only. Without it, or without
# a line editor to put the check in, nothing is checked and Penta is told so.
if ! [[ -o zle ]]; then
  builtin print -rn -- $'\e]6973;nohook;zle is off in this shell\e\\'
elif _penta_random; then
  _penta_secret=$REPLY
  _penta_random && _penta_secret+=$REPLY
  (( ${+widgets[bracketed-paste]} && (! ${+zle_bracketed_paste} || ${#zle_bracketed_paste}) )) && _penta_bp=1
else
  builtin print -rn -- $'\e]6973;nohook;no random bytes from the system\e\\'
fi
# What never changes after this point cannot be set by a later line.
builtin typeset -r _penta_secret _penta_wait _penta_bp

precmd_functions+=(_penta_mark)

# What the hook's functions say, as installed, in a readonly table the check compares them
# with at each prompt: a function replaced by a line is told by its text, not its existence.
if [[ -n $_penta_secret ]]; then
  () {
    builtin emulate -L zsh
    local fn
    local -A src
    for fn in _penta_accept_line _penta_accept_down _penta_accept_hold _penta_accept_infer \
        _penta_accept _penta_gate_check _penta_refuse _penta_random _penta_json_str _penta_drain \
        _penta_precmd _penta_preexec _penta_mark _penta_widget_state _penta_tamper \
        _penta_assert_widgets _penta_alias_members; do
      src[$fn]=${functions[$fn]-}
    done
    typeset -gAr _penta_src=("${(@kv)src}")
  }
fi
