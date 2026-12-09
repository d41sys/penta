# Penta shell integration: the user's .zshrc, read as zsh would (see .zshenv).
ZDOTDIR=$_penta_user_zdotdir
[[ -r $ZDOTDIR/.zshrc ]] && builtin source -- "$ZDOTDIR/.zshrc"
if [[ $ZDOTDIR != "$_penta_user_zdotdir" ]]; then
  _penta_user_zdotdir=${ZDOTDIR:-$HOME}
  _penta_user_zdotdir_set=${ZDOTDIR:+1}
fi
ZDOTDIR=$_penta_zdotdir

builtin source -- "$_penta_zdotdir/penta-integration.zsh"
# A login shell reads .zlogin next, which restores ZDOTDIR.
[[ -o login ]] || builtin source -- "$_penta_zdotdir/penta-restore.zsh"
