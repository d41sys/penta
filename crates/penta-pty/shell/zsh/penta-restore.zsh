# Penta shell integration: give the user back their ZDOTDIR so nested shells read their own files.
if [[ -n $_penta_user_zdotdir_set ]]; then
  builtin export ZDOTDIR=$_penta_user_zdotdir
else
  builtin unset ZDOTDIR
fi
builtin unset _penta_zdotdir _penta_user_zdotdir _penta_user_zdotdir_set
