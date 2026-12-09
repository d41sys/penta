# Penta shell integration: the user's .zprofile, read as zsh would (see .zshenv).
ZDOTDIR=$_penta_user_zdotdir
[[ -r $ZDOTDIR/.zprofile ]] && builtin source -- "$ZDOTDIR/.zprofile"
if [[ $ZDOTDIR != "$_penta_user_zdotdir" ]]; then
  _penta_user_zdotdir=${ZDOTDIR:-$HOME}
  _penta_user_zdotdir_set=${ZDOTDIR:+1}
fi
ZDOTDIR=$_penta_zdotdir
