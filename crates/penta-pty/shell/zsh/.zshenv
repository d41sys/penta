# Penta shell integration. Penta starts zsh with ZDOTDIR pointing at this folder; each startup file
# here sources the user's own one (from their ZDOTDIR, else HOME) at top level, as zsh would, and
# the hooks are added after the user's .zshrc. ZDOTDIR goes back to the user's value before the
# first prompt.
# The drain secret stays in this shell, from before any user file runs: nothing they or the
# shell start (a tmux server, a direnv hook) may inherit it.
builtin typeset +x PENTA_DRAIN 2>/dev/null
_penta_zdotdir=$ZDOTDIR
# The user's .zshenv sees ZDOTDIR as the shell would have: their value, or unset.
if [[ -n ${PENTA_USER_ZDOTDIR+x} ]]; then
  ZDOTDIR=$PENTA_USER_ZDOTDIR
else
  builtin unset ZDOTDIR
fi
builtin unset PENTA_USER_ZDOTDIR
[[ -r ${ZDOTDIR-$HOME}/.zshenv ]] && builtin source -- "${ZDOTDIR-$HOME}/.zshenv"
if (( ${+ZDOTDIR} )); then
  _penta_user_zdotdir=${ZDOTDIR:-$HOME}
  _penta_user_zdotdir_set=1
else
  _penta_user_zdotdir=$HOME
  _penta_user_zdotdir_set=
fi

if [[ -o interactive ]]; then
  ZDOTDIR=$_penta_zdotdir
else
  builtin source -- "$_penta_zdotdir/penta-restore.zsh"
fi
