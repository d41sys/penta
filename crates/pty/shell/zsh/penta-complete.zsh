# Penta native completion (sourced by Penta's zsh integration when PENTA_NATIVE_COMPLETION=1).
#
# Tab runs the user's own completion system (compsys) once with `compadd` wrapped, so it only
# records the candidates (the fzf-tab / zsh-capture-completion technique). Then:
#   0 or 1 candidates  the original Tab widget runs: zsh beeps, expands or inserts as usual;
#   2 or more          `OSC 6973;complete;{"token": ..., "prefix": ..., "items": [{"word": ...,
#                      "desc": ...}]}` goes to the terminal and the line stays as it is. `prefix`
#                      is the text before the cursor that a choice replaces; `word` is the whole
#                      replacement as it goes on the line (quoted, with its suffix).
# `token` is $PENTA_COMPLETE_TOKEN, the nonce Penta gave this shell: Penta ignores payloads
# without it, so other programs' output cannot open a popover that types. It is unexported
# here so commands run from this shell never see it; without it Tab stays zsh's.
# Penta types the chosen word itself. When the choice does not extend the prefix it first sends
# `ESC [6973;1~`, bound here to delete the prefix.
#
# Tab is taken only where it is bound to one of zsh's own completion widgets; a plugin that
# owns Tab (fzf-tab, ...) keeps it, and menu selection keeps its own keymap.

[[ -o interactive ]] || return 0
typeset -g _penta_complete_token=${PENTA_COMPLETE_TOKEN-}
unset PENTA_COMPLETE_TOKEN
[[ -n $_penta_complete_token && $_penta_complete_token != *[^A-Za-z0-9_-]* ]] || return 0
zmodload zsh/zle 2>/dev/null || return 0

typeset -gi _penta_complete_max_items=200 _penta_complete_max_word=512 _penta_complete_max_desc=160
typeset -ga _penta_complete_words _penta_complete_descs
typeset -g _penta_complete_prefix='' _penta_complete_widget=''

# REPLY = $1 as a JSON string literal. Control characters (ESC, BEL, C1 ST, ...) go, so the
# payload can never end the escape sequence it travels in.
_penta_complete_json() {
  local s=$1
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//[[:space:]]/ }
  s=${s//[[:cntrl:]]/}
  s=${s//[$'\u0080'-$'\u009f']/}
  REPLY="\"$s\""
}

# Stands in for `compadd` during the capture pass: records what it would add, adds nothing.
_penta_complete_compadd() {
  local -A apre hpre asuf hsuf dscrs oad wdir
  local -a opts isfile noquote expl
  zparseopts -E -a opts P:=apre p:=hpre S:=asuf s:=hsuf d:=dscrs X+:=expl O:=oad A:=oad D:=oad \
    f=isfile Q=noquote i: I: x: r: R: W:=wdir F: M+: E: q e n U C J+: V+: a l k o:: 1 2
  # -O/-A/-D only filter matches for the completion function; nothing is added.
  if (( $#oad )); then
    builtin compadd "$@"
    return
  fi
  local -a hits dscr
  (( $#dscrs )) && dscr=("${(@P)${(v)dscrs}}")
  builtin compadd -A hits -D dscr "$@"
  local ret=$?
  (( $#hits )) || return ret

  local pre=$IPREFIX${(v)apre}${(v)hpre} dir='' suffix
  if (( $#isfile )); then
    dir=${(Q)${${(v)wdir}:-${(v)hpre}}}
    [[ $dir == '~'/* ]] && dir=$HOME${dir#\~}
  fi
  local i hit word desc
  for (( i = 1; i <= $#hits; i++ )); do
    hit=$hits[i]
    desc=${dscr[i]-}
    if (( $#noquote )) || [[ -n $compstate[quote] ]]; then
      word=$hit
    else
      word=${(q)hit}
    fi
    # -s is part of the match; -S replaces the space or slash zsh adds after a whole word.
    suffix=${(v)hsuf}
    if (( $#asuf )); then
      suffix+=${(v)asuf}
    elif (( $#isfile )) && [[ -d $dir${(Q)hit} ]]; then
      suffix+=/
    elif [[ -n $compstate[quote] ]]; then
      suffix+=$compstate[quote]' '
    else
      suffix+=' '
    fi
    word=$pre$word$suffix
    # A candidate holding a control character could run a command when typed: never offer it.
    [[ $word == *[[:cntrl:]]* || $#word -gt _penta_complete_max_word ]] && continue
    (( ${_penta_complete_words[(Ie)$word]} )) && continue
    (( $#_penta_complete_words >= _penta_complete_max_items )) && break
    # `_describe` shows "word  -- description": keep the description.
    desc=${${desc#$hit}##[[:space:]]#}
    desc=${desc#-- }
    [[ $desc == $hit ]] && desc=''
    _penta_complete_words+=("$word")
    _penta_complete_descs+=("$desc")
  done
  return ret
}

# Completion widget of the capture pass.
_penta_complete_capture() {
  _penta_complete_words=() _penta_complete_descs=()
  _penta_complete_prefix=$IPREFIX$PREFIX
  local saved=${functions[compadd]-}
  {
    functions[compadd]=$functions[_penta_complete_compadd]
    _main_complete "$@"
  } always {
    if [[ -n $saved ]]; then
      functions[compadd]=$saved
    else
      unfunction compadd 2>/dev/null
    fi
  }
  compstate[insert]=''
  compstate[list]=''
  return 0
}

_penta_complete_tab() {
  emulate -L zsh
  setopt extendedglob
  # Without compsys, or for words zsh would expand rather than complete, Tab is zsh's.
  local word=${LBUFFER##*[[:space:]]}
  if (( ! $+functions[_main_complete] )) || [[ $word == *[\$\*\?\[\`]* ]]; then
    zle $_penta_complete_widget
    return
  fi
  zle _penta_complete_capture
  if (( $#_penta_complete_words < 2 )); then
    zle $_penta_complete_widget
    return
  fi
  local REPLY json i
  _penta_complete_json $_penta_complete_prefix
  json="{\"token\":\"$_penta_complete_token\",\"prefix\":$REPLY,\"items\":["
  for (( i = 1; i <= $#_penta_complete_words; i++ )); do
    (( i > 1 )) && json+=,
    _penta_complete_json $_penta_complete_words[i]
    json+="{\"word\":$REPLY"
    _penta_complete_json ${_penta_complete_descs[i][1,_penta_complete_max_desc]}
    json+=",\"desc\":$REPLY}"
  done
  json+=']}'
  print -rn -- $'\e]6973;complete;'$json$'\e\\' >/dev/tty
}

# Deletes the prefix the last popover replaces, when it is still right before the cursor.
_penta_complete_kill_prefix() {
  [[ -n $_penta_complete_prefix && $LBUFFER == *$_penta_complete_prefix ]] &&
    LBUFFER=${LBUFFER%$_penta_complete_prefix}
  return 0
}

() {
  local keymap bound
  local -a taken
  for keymap in emacs viins; do
    bound=${${(z)"$(bindkey -M $keymap '^I')"}[2]}
    case $bound in
      (expand-or-complete|expand-or-complete-prefix|complete-word|menu-complete|menu-expand-or-complete)
        _penta_complete_widget=$bound
        taken+=($keymap)
        ;;
    esac
  done
  (( $#taken )) || return 0
  zle -C _penta_complete_capture complete-word _penta_complete_capture
  zle -N _penta_complete_tab
  zle -N _penta_complete_kill_prefix
  for keymap in $taken; do
    bindkey -M $keymap '^I' _penta_complete_tab
    bindkey -M $keymap '^[[6973;1~' _penta_complete_kill_prefix
  done
}
